package updater

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"wiretire/internal/buildinfo"
)

const (
	CurrentManifestSchema = 1
	MaxManifestBytes      = 256 * 1024
	DefaultCheckInterval  = 6 * time.Hour
	DefaultInitialDelay   = 8 * time.Second
	DefaultPostponeWindow = 24 * time.Hour
	defaultHTTPTimeout    = 10 * time.Second
	stateFileName         = "updater.json"
)

// PackageAsset describes a single downloadable distribution artifact in release.json.
type PackageAsset struct {
	Version  string        `json:"version,omitempty"`
	Filename string        `json:"filename"`
	URL      string        `json:"url"`
	SHA256   string        `json:"sha256"`
	Size     int64         `json:"size,omitempty"`
	DMG      *PackageAsset `json:"dmg,omitempty"`
}

// Manifest represents the static release.json hosted on GitHub Pages (or a fork's mirror).
type Manifest struct {
	SchemaVersion  int                     `json:"schema_version"`
	Version        string                  `json:"version"`
	Tag            string                  `json:"tag"`
	PublishedAt    string                  `json:"published_at"`
	ReleasePageURL string                  `json:"release_page_url,omitempty"`
	Notes          string                  `json:"notes,omitempty"`
	Packages       map[string]PackageAsset `json:"packages"`
}

// StatusDTO is returned to desktop UIs (macOS, Windows, bridge) over local IPC.
type StatusDTO struct {
	Supported        bool   `json:"supported"`
	CurrentVersion   string `json:"current_version"`
	DefaultSourceURL string `json:"default_source_url"`
	SourceURL        string `json:"source_url"`
	IsCustomSource   bool   `json:"is_custom_source"`
	Available        bool   `json:"available"`
	Postponed        bool   `json:"postponed"`
	ShowBanner       bool   `json:"show_banner"`
	LatestVersion    string `json:"latest_version,omitempty"`
	Filename         string `json:"filename,omitempty"`
	DownloadURL      string `json:"download_url,omitempty"`
	ReleasePageURL   string `json:"release_page_url,omitempty"`
	SHA256           string `json:"sha256,omitempty"`
	SizeBytes        int64  `json:"size_bytes,omitempty"`
	Notes            string `json:"notes,omitempty"`
	PublishedAt      string `json:"published_at,omitempty"`
	LastCheckedAt    string `json:"last_checked_at,omitempty"`
	LastError        string `json:"last_error,omitempty"`
}

type persistedState struct {
	SourceURL        string    `json:"source_url,omitempty"`
	PostponedVersion string    `json:"postponed_version,omitempty"`
	PostponedUntil   time.Time `json:"postponed_until,omitempty"`
	LastCheckedAt    time.Time `json:"last_checked_at,omitempty"`
	LastError        string    `json:"last_error,omitempty"`
	CachedManifest   *Manifest `json:"cached_manifest,omitempty"`
}

// IsSupportedOS reports whether in-app update checks are enabled for goos.
// Linux is intentionally excluded because Linux installations use .deb packages.
func IsSupportedOS(goos string) bool {
	switch goos {
	case "darwin", "windows", "android":
		return true
	default:
		return false
	}
}

// PlatformKey maps (GOOS, GOARCH) to the canonical package key in release.json.
func PlatformKey(goos, goarch string) string {
	switch goos {
	case "darwin":
		if goarch == "amd64" {
			return "macos-amd64"
		}
		return "macos-arm64"
	case "windows":
		return "windows-amd64"
	case "android":
		return "android"
	default:
		return ""
	}
}

func isLoopbackHost(host string) bool {
	h := host
	if sh, _, err := net.SplitHostPort(host); err == nil {
		h = sh
	}
	h = strings.Trim(h, "[]")
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// ValidateHTTPSOrLoopbackURL ensures URLs use HTTPS (or loopback HTTP strictly for local testing)
// and have no embedded user credentials or unsafe schemes.
func ValidateHTTPSOrLoopbackURL(raw string, allowLoopbackHTTP bool) (string, bool, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", false, errors.New("пустой URL источника обновлений")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", false, fmt.Errorf("некорректный URL: %w", err)
	}
	if u.User != nil {
		return "", false, errors.New("URL не должен содержать логин или пароль")
	}
	if u.Host == "" {
		return "", false, errors.New("в URL отсутствует имя хоста")
	}
	scheme := strings.ToLower(u.Scheme)
	loopback := isLoopbackHost(u.Host)
	switch scheme {
	case "https":
		return u.String(), loopback, nil
	case "http":
		if allowLoopbackHTTP && loopback {
			return u.String(), true, nil
		}
		return "", false, errors.New("источник обновлений должен использовать HTTPS")
	default:
		return "", false, fmt.Errorf("недопустимая схема URL %q (требуется https://)", u.Scheme)
	}
}

// IsValidSHA256Hex verifies that s is a 64-character hexadecimal SHA-256 digest.
func IsValidSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// Options configures Checker.
type Options struct {
	ConfigDir        string
	GOOS             string
	GOARCH           string
	CurrentVersion   string
	DefaultSourceURL string
	HTTPClient       *http.Client
	Now              func() time.Time
	InitialDelay     time.Duration
	CheckInterval    time.Duration
	PostponeWindow   time.Duration
}

// Checker manages periodic release.json polling, custom update source configuration, and 24h snooze state.
type Checker struct {
	opts Options

	mu       sync.Mutex
	st       persistedState
	stopCh   chan struct{}
	stopOnce sync.Once
}

func NewChecker(opts Options) *Checker {
	if opts.GOOS == "" {
		opts.GOOS = runtime.GOOS
	}
	if opts.GOARCH == "" {
		opts.GOARCH = runtime.GOARCH
	}
	if opts.CurrentVersion == "" {
		opts.CurrentVersion = buildinfo.Version
	}
	if opts.DefaultSourceURL == "" {
		opts.DefaultSourceURL = buildinfo.DefaultUpdateURL
	}
	if opts.HTTPClient == nil {
		opts.HTTPClient = &http.Client{Timeout: defaultHTTPTimeout}
	}
	if opts.Now == nil {
		opts.Now = func() time.Time { return time.Now().UTC() }
	}
	if opts.InitialDelay <= 0 {
		opts.InitialDelay = DefaultInitialDelay
	}
	if opts.CheckInterval <= 0 {
		opts.CheckInterval = DefaultCheckInterval
	}
	if opts.PostponeWindow <= 0 {
		opts.PostponeWindow = DefaultPostponeWindow
	}

	c := &Checker{
		opts:   opts,
		stopCh: make(chan struct{}),
	}
	c.loadFromDisk()
	return c
}

// StartBackground launches periodic update checks on supported operating systems (macOS & Windows).
// On Linux this is a complete no-op.
func (c *Checker) StartBackground() {
	if !IsSupportedOS(c.opts.GOOS) {
		return
	}
	go func() {
		timer := time.NewTimer(c.opts.InitialDelay)
		defer timer.Stop()
		select {
		case <-c.stopCh:
			return
		case <-timer.C:
		}
		ctx, cancel := context.WithTimeout(context.Background(), defaultHTTPTimeout+2*time.Second)
		_, _ = c.CheckNow(ctx, false)
		cancel()

		ticker := time.NewTicker(c.opts.CheckInterval)
		defer ticker.Stop()
		for {
			select {
			case <-c.stopCh:
				return
			case <-ticker.C:
				cctx, ccancel := context.WithTimeout(context.Background(), defaultHTTPTimeout+2*time.Second)
				_, _ = c.CheckNow(cctx, false)
				ccancel()
			}
		}
	}()
}

func (c *Checker) Stop() {
	c.stopOnce.Do(func() {
		close(c.stopCh)
	})
}

func (c *Checker) stateFilePath() string {
	if strings.TrimSpace(c.opts.ConfigDir) == "" {
		return ""
	}
	return filepath.Join(c.opts.ConfigDir, stateFileName)
}

func (c *Checker) loadFromDisk() {
	p := c.stateFilePath()
	if p == "" {
		return
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return
	}
	var loaded persistedState
	if err := json.Unmarshal(raw, &loaded); err == nil {
		c.st = loaded
	}
}

func (c *Checker) saveToDiskLocked() {
	p := c.stateFilePath()
	if p == "" {
		return
	}
	_ = os.MkdirAll(filepath.Dir(p), 0o700)
	raw, err := json.MarshalIndent(c.st, "", "  ")
	if err != nil {
		return
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err == nil {
		_ = os.Rename(tmp, p)
	}
}

func (c *Checker) effectiveSourceURLLocked() (urlStr string, isCustom bool) {
	if custom := strings.TrimSpace(c.st.SourceURL); custom != "" && custom != c.opts.DefaultSourceURL {
		return custom, true
	}
	return c.opts.DefaultSourceURL, false
}

// SetSourceURL updates or resets (when rawURL == "") the release.json URL.
func (c *Checker) SetSourceURL(rawURL string) (StatusDTO, error) {
	trimmed := strings.TrimSpace(rawURL)
	var normalized string
	if trimmed != "" && trimmed != c.opts.DefaultSourceURL {
		u, _, err := ValidateHTTPSOrLoopbackURL(trimmed, true)
		if err != nil {
			return c.Status(), err
		}
		normalized = u
	}

	c.mu.Lock()
	c.st.SourceURL = normalized
	c.st.CachedManifest = nil
	c.st.LastError = ""
	c.st.PostponedVersion = ""
	c.st.PostponedUntil = time.Time{}
	c.saveToDiskLocked()
	dto := c.buildStatusLocked()
	c.mu.Unlock()
	return dto, nil
}

// SetPostponed snoozes or un-snoozes the bottom update banner for the currently detected version.
func (c *Checker) SetPostponed(postponed bool) StatusDTO {
	c.mu.Lock()
	defer c.mu.Unlock()

	dto := c.buildStatusLocked()
	if postponed && dto.LatestVersion != "" {
		c.st.PostponedVersion = dto.LatestVersion
		c.st.PostponedUntil = c.opts.Now().Add(c.opts.PostponeWindow)
	} else {
		c.st.PostponedVersion = ""
		c.st.PostponedUntil = time.Time{}
	}
	c.saveToDiskLocked()
	return c.buildStatusLocked()
}

// Status returns the current cached update status without performing network I/O.
func (c *Checker) Status() StatusDTO {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buildStatusLocked()
}

// CheckNow fetches release.json immediately. When clearPostpone is true (manual check from UI),
// any active snooze is cleared so the user immediately sees the available update.
func (c *Checker) CheckNow(ctx context.Context, clearPostpone bool) (StatusDTO, error) {
	if !IsSupportedOS(c.opts.GOOS) {
		return c.Status(), nil
	}

	c.mu.Lock()
	srcURL, _ := c.effectiveSourceURLLocked()
	c.mu.Unlock()

	validSrc, srcIsLoopback, err := ValidateHTTPSOrLoopbackURL(srcURL, true)
	if err != nil {
		c.mu.Lock()
		c.st.LastCheckedAt = c.opts.Now()
		c.st.LastError = err.Error()
		c.saveToDiskLocked()
		dto := c.buildStatusLocked()
		c.mu.Unlock()
		return dto, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, validSrc, nil)
	if err != nil {
		return c.Status(), err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-cache")
	req.Header.Set("User-Agent", "WireTire-Updater/"+c.opts.CurrentVersion)

	resp, err := c.opts.HTTPClient.Do(req)
	if err != nil {
		c.mu.Lock()
		c.st.LastCheckedAt = c.opts.Now()
		c.st.LastError = fmt.Sprintf("не удалось проверить обновления: %v", err)
		c.saveToDiskLocked()
		dto := c.buildStatusLocked()
		c.mu.Unlock()
		return dto, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		checkErr := fmt.Errorf("сервер обновлений вернул HTTP %d", resp.StatusCode)
		c.mu.Lock()
		c.st.LastCheckedAt = c.opts.Now()
		c.st.LastError = checkErr.Error()
		c.saveToDiskLocked()
		dto := c.buildStatusLocked()
		c.mu.Unlock()
		return dto, checkErr
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxManifestBytes+1))
	if err != nil {
		return c.Status(), err
	}
	if len(body) > MaxManifestBytes {
		checkErr := errors.New("манифест release.json превышает допустимый размер 256 КиБ")
		c.mu.Lock()
		c.st.LastCheckedAt = c.opts.Now()
		c.st.LastError = checkErr.Error()
		c.saveToDiskLocked()
		dto := c.buildStatusLocked()
		c.mu.Unlock()
		return dto, checkErr
	}

	mf, err := ParseAndValidateManifest(body, srcIsLoopback)
	if err != nil {
		c.mu.Lock()
		c.st.LastCheckedAt = c.opts.Now()
		c.st.LastError = err.Error()
		c.saveToDiskLocked()
		dto := c.buildStatusLocked()
		c.mu.Unlock()
		return dto, err
	}

	c.mu.Lock()
	c.st.LastCheckedAt = c.opts.Now()
	c.st.LastError = ""
	c.st.CachedManifest = &mf
	if clearPostpone {
		c.st.PostponedVersion = ""
		c.st.PostponedUntil = time.Time{}
	}
	c.saveToDiskLocked()
	dto := c.buildStatusLocked()
	c.mu.Unlock()
	return dto, nil
}

// ParseAndValidateManifest parses release.json and validates version, URLs, and SHA-256 digests.
func ParseAndValidateManifest(raw []byte, allowLoopbackHTTP bool) (Manifest, error) {
	var mf Manifest
	if err := json.Unmarshal(raw, &mf); err != nil {
		return Manifest{}, fmt.Errorf("некорректный JSON в release.json: %w", err)
	}
	if mf.Version == "" {
		return Manifest{}, errors.New("в release.json отсутствует поле version")
	}
	if _, err := buildinfo.ParseSemVer(mf.Version); err != nil {
		return Manifest{}, fmt.Errorf("некорректная версия в release.json (%q): %w", mf.Version, err)
	}
	if mf.ReleasePageURL != "" {
		cleanPage, _, err := ValidateHTTPSOrLoopbackURL(mf.ReleasePageURL, allowLoopbackHTTP)
		if err != nil {
			return Manifest{}, fmt.Errorf("некорректный release_page_url: %w", err)
		}
		mf.ReleasePageURL = cleanPage
	}
	for k, pkg := range mf.Packages {
		ver := strings.TrimSpace(pkg.Version)
		if ver == "" {
			ver = mf.Version
		}
		if _, err := buildinfo.ParseSemVer(ver); err != nil {
			return Manifest{}, fmt.Errorf("пакет %s имеет некорректную версию %q: %w", k, ver, err)
		}
		cleanURL, _, err := ValidateHTTPSOrLoopbackURL(pkg.URL, allowLoopbackHTTP)
		if err != nil {
			return Manifest{}, fmt.Errorf("пакет %s имеет некорректный URL: %w", k, err)
		}
		pkg.Version = ver
		pkg.URL = cleanURL
		pkg.SHA256 = strings.ToLower(strings.TrimSpace(pkg.SHA256))
		if !IsValidSHA256Hex(pkg.SHA256) {
			return Manifest{}, fmt.Errorf("пакет %s имеет некорректный SHA-256", k)
		}
		mf.Packages[k] = pkg
	}
	return mf, nil
}

func (c *Checker) buildStatusLocked() StatusDTO {
	supported := IsSupportedOS(c.opts.GOOS)
	srcURL, isCustom := c.effectiveSourceURLLocked()
	dto := StatusDTO{
		Supported:        supported,
		CurrentVersion:   c.opts.CurrentVersion,
		DefaultSourceURL: c.opts.DefaultSourceURL,
		SourceURL:        srcURL,
		IsCustomSource:   isCustom,
		LastError:        c.st.LastError,
	}
	if !c.st.LastCheckedAt.IsZero() {
		dto.LastCheckedAt = c.st.LastCheckedAt.UTC().Format(time.RFC3339)
	}
	if !supported || c.st.CachedManifest == nil {
		return dto
	}

	mf := c.st.CachedManifest
	pkey := PlatformKey(c.opts.GOOS, c.opts.GOARCH)
	pkg, ok := mf.Packages[pkey]
	if !ok {
		return dto
	}
	candVer := pkg.Version
	if candVer == "" {
		candVer = mf.Version
	}
	_, srcLoopback, urlErr := ValidateHTTPSOrLoopbackURL(srcURL, true)
	if urlErr != nil {
		return dto
	}
	dlURL, _, dlErr := ValidateHTTPSOrLoopbackURL(pkg.URL, srcLoopback)
	if dlErr != nil || !IsValidSHA256Hex(pkg.SHA256) {
		return dto
	}

	dto.LatestVersion = candVer
	if !buildinfo.IsNewerVersion(candVer, c.opts.CurrentVersion) {
		return dto
	}

	dto.Available = true
	dto.Filename = pkg.Filename
	dto.DownloadURL = dlURL
	dto.ReleasePageURL = mf.ReleasePageURL
	dto.SHA256 = pkg.SHA256
	dto.SizeBytes = pkg.Size
	dto.Notes = mf.Notes
	dto.PublishedAt = mf.PublishedAt

	now := c.opts.Now()
	if c.st.PostponedVersion == candVer && now.Before(c.st.PostponedUntil) {
		dto.Postponed = true
	}
	dto.ShowBanner = dto.Available && !dto.Postponed
	return dto
}
