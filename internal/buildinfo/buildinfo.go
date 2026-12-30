package buildinfo

import (
	"fmt"
	"strconv"
	"strings"
)

// Build-time variables overridden via -ldflags:
//
//	-X wiretire/internal/buildinfo.Version=X.Y.Z
//	-X wiretire/internal/buildinfo.DefaultUpdateURL=https://<owner>.github.io/<repo>/release.json
var (
	Version          = "1.0.2"
	DefaultUpdateURL = "https://yuriytaranov.github.io/wiretire/release.json"
)

// SemVer represents a parsed Semantic Version (MAJOR.MINOR.PATCH[-PRERELEASE]).
type SemVer struct {
	Major      int
	Minor      int
	Patch      int
	PreRelease string
}

func (v SemVer) String() string {
	base := fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch)
	if v.PreRelease != "" {
		return base + "-" + v.PreRelease
	}
	return base
}

// ParseSemVer parses a semantic version string (with optional leading "v" or "V" and optional +build metadata).
func ParseSemVer(raw string) (SemVer, error) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(strings.TrimPrefix(s, "v"), "V")
	if s == "" {
		return SemVer{}, fmt.Errorf("empty version")
	}
	// Strip optional SemVer build metadata (+...)
	if plus := strings.IndexByte(s, '+'); plus >= 0 {
		s = s[:plus]
	}
	var pre string
	if dash := strings.IndexByte(s, '-'); dash >= 0 {
		pre = s[dash+1:]
		s = s[:dash]
		if pre == "" {
			return SemVer{}, fmt.Errorf("invalid empty pre-release in %q", raw)
		}
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return SemVer{}, fmt.Errorf("version %q must have MAJOR.MINOR.PATCH format", raw)
	}
	maj, err := parseNonNegInt(parts[0])
	if err != nil {
		return SemVer{}, fmt.Errorf("invalid major version in %q: %w", raw, err)
	}
	min, err := parseNonNegInt(parts[1])
	if err != nil {
		return SemVer{}, fmt.Errorf("invalid minor version in %q: %w", raw, err)
	}
	pat, err := parseNonNegInt(parts[2])
	if err != nil {
		return SemVer{}, fmt.Errorf("invalid patch version in %q: %w", raw, err)
	}
	return SemVer{Major: maj, Minor: min, Patch: pat, PreRelease: pre}, nil
}

func parseNonNegInt(s string) (int, error) {
	if s == "" {
		return 0, fmt.Errorf("empty number")
	}
	if len(s) > 1 && s[0] == '0' {
		return 0, fmt.Errorf("leading zero in %q", s)
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("non-digit in %q", s)
		}
	}
	return strconv.Atoi(s)
}

// CompareVersions compares two SemVer strings according to SemVer 2.0.0 rules:
// returns -1 if a < b, 0 if a == b, +1 if a > b.
func CompareVersions(a, b string) (int, error) {
	va, err := ParseSemVer(a)
	if err != nil {
		return 0, err
	}
	vb, err := ParseSemVer(b)
	if err != nil {
		return 0, err
	}
	if va.Major != vb.Major {
		if va.Major < vb.Major {
			return -1, nil
		}
		return 1, nil
	}
	if va.Minor != vb.Minor {
		if va.Minor < vb.Minor {
			return -1, nil
		}
		return 1, nil
	}
	if va.Patch != vb.Patch {
		if va.Patch < vb.Patch {
			return -1, nil
		}
		return 1, nil
	}
	// Release without pre-release has higher precedence than pre-release of the same MAJOR.MINOR.PATCH.
	if va.PreRelease == "" && vb.PreRelease == "" {
		return 0, nil
	}
	if va.PreRelease == "" {
		return 1, nil
	}
	if vb.PreRelease == "" {
		return -1, nil
	}
	return comparePreRelease(va.PreRelease, vb.PreRelease), nil
}

func comparePreRelease(a, b string) int {
	pa := strings.Split(a, ".")
	pb := strings.Split(b, ".")
	n := len(pa)
	if len(pb) < n {
		n = len(pb)
	}
	for i := 0; i < n; i++ {
		na, errA := parseNonNegInt(pa[i])
		nb, errB := parseNonNegInt(pb[i])
		switch {
		case errA == nil && errB == nil:
			if na < nb {
				return -1
			}
			if na > nb {
				return 1
			}
		case errA == nil && errB != nil:
			// Numeric identifiers have lower precedence than non-numeric per SemVer 2.0.0.
			return -1
		case errA != nil && errB == nil:
			return 1
		default:
			if pa[i] < pb[i] {
				return -1
			}
			if pa[i] > pb[i] {
				return 1
			}
		}
	}
	if len(pa) < len(pb) {
		return -1
	}
	if len(pa) > len(pb) {
		return 1
	}
	return 0
}

// IsNewerVersion reports whether candidate is a valid SemVer strictly newer than current.
func IsNewerVersion(candidate, current string) bool {
	cmp, err := CompareVersions(candidate, current)
	return err == nil && cmp > 0
}
