package buildinfo

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVersionMatchesVERSIONFile(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "VERSION"))
	if err != nil {
		t.Fatalf("read root VERSION file: %v", err)
	}
	want := strings.TrimSpace(string(raw))
	if _, err := ParseSemVer(want); err != nil {
		t.Fatalf("VERSION file %q is not valid SemVer: %v", want, err)
	}
	if Version != want {
		t.Fatalf("buildinfo.Version = %q, want %q (keep internal/buildinfo.Version in sync with VERSION)", Version, want)
	}
}

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"0.2.0", "0.1.0", 1},
		{"v0.2.0", "0.2.0", 0},
		{"0.1.0", "0.2.0", -1},
		{"0.2.0", "0.2.0-rc.1", 1},
		{"0.2.0-rc.2", "0.2.0-rc.1", 1},
		{"0.2.0-dev", "0.2.0-rc.1", -1},
		{"1.0.0", "0.99.99", 1},
		{"0.10.0", "0.2.9", 1},
		{"0.2.0+git.abc", "0.2.0", 0},
	}
	for _, tc := range cases {
		got, err := CompareVersions(tc.a, tc.b)
		if err != nil {
			t.Fatalf("CompareVersions(%q, %q) unexpected error: %v", tc.a, tc.b, err)
		}
		if got != tc.want {
			t.Errorf("CompareVersions(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}

	for _, bad := range []string{"", "1.2", "01.2.3", "a.b.c", "1.2.3-"} {
		if _, err := ParseSemVer(bad); err == nil {
			t.Errorf("ParseSemVer(%q) succeeded, expected error", bad)
		}
	}
}
