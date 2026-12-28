package updater

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const sampleSHA = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

func TestCheckerDetectsUpdatePostponesAndResumes(t *testing.T) {
	now := time.Date(2026, 12, 28, 18, 0, 0, 0, time.UTC)
	currentManifest := Manifest{
		SchemaVersion:  1,
		Version:        "0.3.0",
		Tag:            "v0.3.0",
		PublishedAt:    "2026-12-28T17:00:00Z",
		ReleasePageURL: "https://example.test/releases/tag/v0.3.0",
		Notes:          "Обновление безопасности и стабильности",
		Packages: map[string]PackageAsset{
			"macos-arm64": {
				Version:  "0.3.0",
				Filename: "wiretire-macos-0.3.0-arm64.pkg",
				URL:      "https://example.test/releases/download/v0.3.0/wiretire-macos-0.3.0-arm64.pkg",
				SHA256:   sampleSHA,
				Size:     40123456,
			},
			"windows-amd64": {
				Version:  "0.3.0",
				Filename: "wiretire-windows-0.3.0-amd64.msi",
				URL:      "https://example.test/releases/download/v0.3.0/wiretire-windows-0.3.0-amd64.msi",
				SHA256:   sampleSHA,
				Size:     30123456,
			},
		},
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(currentManifest)
	}))
	defer srv.Close()

	cfgDir := t.TempDir()
	chk := NewChecker(Options{
		ConfigDir:        cfgDir,
		GOOS:             "darwin",
		GOARCH:           "arm64",
		CurrentVersion:   "0.2.0",
		DefaultSourceURL: srv.URL + "/release.json",
		Now:              func() time.Time { return now },
	})

	st, err := chk.CheckNow(context.Background(), false)
	if err != nil {
		t.Fatalf("CheckNow: %v", err)
	}
	if !st.Available || !st.ShowBanner || st.LatestVersion != "0.3.0" {
		t.Fatalf("expected available banner for 0.3.0, got %+v", st)
	}
	if st.Filename != "wiretire-macos-0.3.0-arm64.pkg" || st.SHA256 != sampleSHA {
		t.Fatalf("unexpected package details: %+v", st)
	}

	// Postpone ("Отложить") hides the banner for 24h and persists across reloads.
	st = chk.SetPostponed(true)
	if !st.Available || !st.Postponed || st.ShowBanner {
		t.Fatalf("expected banner postponed, got %+v", st)
	}

	reloaded := NewChecker(Options{
		ConfigDir:        cfgDir,
		GOOS:             "darwin",
		GOARCH:           "arm64",
		CurrentVersion:   "0.2.0",
		DefaultSourceURL: srv.URL + "/release.json",
		Now:              func() time.Time { return now.Add(2 * time.Hour) },
	})
	st2 := reloaded.Status()
	if !st2.Available || !st2.Postponed || st2.ShowBanner {
		t.Fatalf("expected persisted postpone after 2h, got %+v", st2)
	}

	// After 25h, snooze expires and banner reappears.
	now = now.Add(25 * time.Hour)
	st3 := chk.Status()
	if !st3.Available || st3.Postponed || !st3.ShowBanner {
		t.Fatalf("expected banner to reappear after 24h snooze, got %+v", st3)
	}

	// Re-postpone 0.3.0, then manual check (clearPostpone=true) immediately unhides it.
	chk.SetPostponed(true)
	st4, err := chk.CheckNow(context.Background(), true)
	if err != nil {
		t.Fatalf("manual CheckNow: %v", err)
	}
	if st4.Postponed || !st4.ShowBanner {
		t.Fatalf("expected manual check to clear postpone, got %+v", st4)
	}
}

func TestLinuxIsDisabledByDesign(t *testing.T) {
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	chk := NewChecker(Options{
		ConfigDir:        t.TempDir(),
		GOOS:             "linux",
		GOARCH:           "amd64",
		CurrentVersion:   "0.1.0",
		DefaultSourceURL: srv.URL + "/release.json",
	})
	st, err := chk.CheckNow(context.Background(), true)
	if err != nil {
		t.Fatalf("Linux CheckNow should be a no-op without error, got %v", err)
	}
	if called || st.Supported || st.Available || st.ShowBanner {
		t.Fatalf("Linux must not poll release.json or show banner: called=%v st=%+v", called, st)
	}
}

func TestCustomSourceValidationRejectsInsecureURLsAndBadChecksums(t *testing.T) {
	chk := NewChecker(Options{
		ConfigDir:        t.TempDir(),
		GOOS:             "windows",
		GOARCH:           "amd64",
		CurrentVersion:   "0.2.0",
		DefaultSourceURL: "https://example.test/wiretire/release.json",
	})

	// Reject plain remote HTTP, file://, javascript:, embedded credentials.
	for _, bad := range []string{
		"http://example.test/release.json",
		"file:///C:/Windows/System32/calc.exe",
		"javascript:alert(1)",
		"https://user:pass@example.test/release.json",
	} {
		if _, err := chk.SetSourceURL(bad); err == nil {
			t.Errorf("SetSourceURL(%q) succeeded, expected security rejection", bad)
		}
	}

	// Valid fork HTTPS URL is accepted and persisted, and "" resets back to default.
	st, err := chk.SetSourceURL("https://fork-owner.github.io/wiretire/release.json")
	if err != nil {
		t.Fatalf("valid fork HTTPS source rejected: %v", err)
	}
	if !st.IsCustomSource || st.SourceURL != "https://fork-owner.github.io/wiretire/release.json" {
		t.Fatalf("unexpected custom source status: %+v", st)
	}
	st, err = chk.SetSourceURL("")
	if err != nil || st.IsCustomSource || st.SourceURL != "https://example.test/wiretire/release.json" {
		t.Fatalf("reset to default failed: err=%v st=%+v", err, st)
	}

	// Reject manifest containing non-HTTPS download URL or malformed SHA-256.
	badDL := `{"schema_version":1,"version":"0.3.0","tag":"v0.3.0","published_at":"2026-12-28T00:00:00Z","packages":{"windows-amd64":{"filename":"x.msi","url":"http://evil.test/x.msi","sha256":"` + sampleSHA + `"}}}`
	if _, err := ParseAndValidateManifest([]byte(badDL), false); err == nil || !strings.Contains(err.Error(), "HTTPS") {
		t.Fatalf("expected non-HTTPS download URL rejection, got %v", err)
	}

	badHash := `{"schema_version":1,"version":"0.3.0","tag":"v0.3.0","published_at":"2026-12-28T00:00:00Z","packages":{"windows-amd64":{"filename":"x.msi","url":"https://example.test/x.msi","sha256":"not-a-sha256"}}}`
	if _, err := ParseAndValidateManifest([]byte(badHash), false); err == nil {
		t.Fatalf("expected malformed SHA-256 rejection")
	}
}
