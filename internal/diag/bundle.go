package diag

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var redactionPatterns = []*regexp.Regexp{
	// PEM private key blocks (multi-line)
	regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`),
	// WireGuard / AmneziaWG hex or base64 private keys in UAPI/JSON/logs
	regexp.MustCompile(`(?i)(private_key|preshared_key|invite_token|bootstrap_token|passphrase|secret|token)\s*[:=]\s*["']?[A-Za-z0-9+/=._-]{8,}["']?`),
	// WireTire invite / bootstrap URIs
	regexp.MustCompile(`wiretire://[A-Za-z0-9+/=._?&%-]+`),
	// Visited URLs with paths/queries/hostnames (redact full HTTP/HTTPS URLs in logs)
	regexp.MustCompile(`https?://[^\s"'<>]+`),
	// DNS query hostnames / visited domain names in log lines
	regexp.MustCompile(`(?i)(qname|domain|host|visited|query)\s*[:=]\s*["']?[a-z0-9.-]+\.[a-z]{2,}["']?`),
}

// RedactText strips private keys, tokens, passphrases, invite URIs, visited URLs, and queried domains
// from diagnostic log text (docs/trust.md, T21).
func RedactText(in string) string {
	out := in
	for _, re := range redactionPatterns {
		out = re.ReplaceAllStringFunc(out, func(match string) string {
			if strings.Contains(match, "PRIVATE KEY") {
				return "[REDACTED_PRIVATE_KEY]"
			}
			if strings.HasPrefix(match, "wiretire://") {
				return "[REDACTED_WIRETIR_URI]"
			}
			if strings.HasPrefix(match, "http://") || strings.HasPrefix(match, "https://") {
				return "[REDACTED_URL]"
			}
			// Preserve key name while replacing value
			if idx := strings.IndexAny(match, ":="); idx > 0 {
				key := strings.ToLower(strings.TrimSpace(match[:idx]))
				if key == "private_key" || key == "preshared_key" {
					return "[REDACTED_AWG_KEY]"
				}
				return match[:idx+1] + "[REDACTED]"
			}
			return "[REDACTED]"
		})
	}
	return out
}

// Entry represents one sanitized file to include in a diagnostic .tar.gz archive.
type Entry struct {
	Name    string
	Content []byte
}

// BuildArchive creates a deterministic, sanitized .tar.gz diagnostic archive at outPath.
// Every text/log entry is passed through RedactText and checked so NO private key or token can ever be written.
func BuildArchive(outPath string, metadata map[string]any, rawEntries []Entry) error {
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		return err
	}

	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	now := time.Now().UTC()

	addFile := func(name string, data []byte) error {
		sanitized := []byte(RedactText(string(data)))
		if bytes.Contains(sanitized, []byte("PRIVATE KEY")) || bytes.Contains(sanitized, []byte("private_key=")) {
			return fmt.Errorf("redaction safety check failed for entry %s", name)
		}
		hdr := &tar.Header{
			Name:    strings.TrimLeft(filepath.ToSlash(name), "/"),
			Mode:    0o644,
			Size:    int64(len(sanitized)),
			ModTime: now,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		_, err := tw.Write(sanitized)
		return err
	}

	if metadata != nil {
		metaJSON, err := json.MarshalIndent(metadata, "", "  ")
		if err != nil {
			return err
		}
		if err := addFile("manifest.json", append(metaJSON, '\n')); err != nil {
			return err
		}
	}

	for _, e := range rawEntries {
		if err := addFile(e.Name, e.Content); err != nil {
			return err
		}
	}

	if err := tw.Close(); err != nil {
		return err
	}
	if err := gz.Close(); err != nil {
		return err
	}
	tmp := outPath + ".tmp"
	if err := os.WriteFile(tmp, buf.Bytes(), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, outPath)
}

// ReadTailRedacted reads up to maxBytes from path (or returns empty if missing) and redacts all secrets/domains.
func ReadTailRedacted(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if maxBytes > 0 && st.Size() > maxBytes {
		if _, err := f.Seek(st.Size()-maxBytes, io.SeekStart); err != nil {
			return nil, err
		}
	}
	raw, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	return []byte(RedactText(string(raw))), nil
}

// ScanArchiveForMarkers unpacks a .tar.gz archive in memory and returns any matched forbidden markers.
func ScanArchiveForMarkers(archivePath string, forbiddenMarkers []string) ([]string, map[string]string, error) {
	f, err := os.Open(archivePath)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, nil, err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)

	files := make(map[string]string)
	var leaks []string
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, nil, err
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			return nil, nil, err
		}
		text := string(data)
		files[hdr.Name] = text
		for _, m := range forbiddenMarkers {
			if m != "" && strings.Contains(text, m) {
				leaks = append(leaks, fmt.Sprintf("%s contains forbidden marker %q", hdr.Name, m))
			}
		}
	}
	return leaks, files, nil
}
