package awg

import (
	"fmt"
	"strings"
)

// Profile holds AmneziaWG obfuscation parameters that must match on client and exit.
// Header fields H1..H4 use single integer values compatible with both AWG 1.x and AWG 2.0/v3.
type Profile struct {
	Name string `json:"name" yaml:"name"`
	Jc   int    `json:"jc" yaml:"jc"`
	Jmin int    `json:"jmin" yaml:"jmin"`
	Jmax int    `json:"jmax" yaml:"jmax"`
	S1   int    `json:"s1" yaml:"s1"`
	S2   int    `json:"s2" yaml:"s2"`
	S3   int    `json:"s3,omitempty" yaml:"s3,omitempty"`
	S4   int    `json:"s4,omitempty" yaml:"s4,omitempty"`
	H1   uint32 `json:"h1" yaml:"h1"`
	H2   uint32 `json:"h2" yaml:"h2"`
	H3   uint32 `json:"h3" yaml:"h3"`
	H4   uint32 `json:"h4" yaml:"h4"`
}

// DefaultProfile returns a real non-zero AmneziaWG obfuscation profile for testing and baseline use.
// Using non-zero Jc/S1/S2/H1..H4 ensures tests validate actual AmneziaWG framing rather than plain WireGuard.
func DefaultProfile() Profile {
	return Profile{
		Name: "awg-v1-default",
		Jc:   4,
		Jmin: 40,
		Jmax: 70,
		S1:   32,
		S2:   48,
		S3:   0,
		S4:   0,
		H1:   104857601,
		H2:   209715202,
		H3:   314572803,
		H4:   419430404,
	}
}

// Validate checks AmneziaWG profile invariants per amneziawg-go rules.
func (p Profile) Validate() error {
	if p.Jc < 0 || p.Jc > 128 {
		return fmt.Errorf("invalid jc %d: must be in [0, 128]", p.Jc)
	}
	if p.Jmin < 0 || p.Jmax < 0 {
		return fmt.Errorf("jmin/jmax must be non-negative")
	}
	if p.Jc > 0 {
		if p.Jmin == 0 || p.Jmax == 0 || p.Jmin > p.Jmax || p.Jmax > 1280 {
			return fmt.Errorf("invalid junk size range [%d, %d]: require 1 <= jmin <= jmax <= 1280 when jc > 0", p.Jmin, p.Jmax)
		}
	}
	if p.S1 < 0 || p.S1 > 1132 {
		return fmt.Errorf("invalid s1 %d: must be in [0, 1132]", p.S1)
	}
	if p.S2 < 0 || p.S2 > 1188 {
		return fmt.Errorf("invalid s2 %d: must be in [0, 1188]", p.S2)
	}
	if p.S3 < 0 || p.S3 > 1216 {
		return fmt.Errorf("invalid s3 %d: must be in [0, 1216]", p.S3)
	}
	if p.S4 < 0 || p.S4 > 32 {
		return fmt.Errorf("invalid s4 %d: must be in [0, 32]", p.S4)
	}
	// AmneziaWG forbids S1 + 56 == S2 because handshake init (148) and response (92) would collide in size.
	if p.S1+56 == p.S2 {
		return fmt.Errorf("invalid s1=%d, s2=%d: s1+56 must not equal s2", p.S1, p.S2)
	}
	headers := []uint32{p.H1, p.H2, p.H3, p.H4}
	seen := make(map[uint32]struct{}, 4)
	for i, h := range headers {
		if h == 0 {
			return fmt.Errorf("h%d must be non-zero", i+1)
		}
		if _, dup := seen[h]; dup {
			return fmt.Errorf("header h%d=%d duplicates another header", i+1, h)
		}
		seen[h] = struct{}{}
	}
	return nil
}

// WriteUAPI appends the AmneziaWG obfuscation parameters in UAPI key=value format.
func (p Profile) WriteUAPI(b *strings.Builder) {
	fmt.Fprintf(b, "jc=%d\n", p.Jc)
	fmt.Fprintf(b, "jmin=%d\n", p.Jmin)
	fmt.Fprintf(b, "jmax=%d\n", p.Jmax)
	fmt.Fprintf(b, "s1=%d\n", p.S1)
	fmt.Fprintf(b, "s2=%d\n", p.S2)
	if p.S3 > 0 {
		fmt.Fprintf(b, "s3=%d\n", p.S3)
	}
	if p.S4 > 0 {
		fmt.Fprintf(b, "s4=%d\n", p.S4)
	}
	fmt.Fprintf(b, "h1=%d\n", p.H1)
	fmt.Fprintf(b, "h2=%d\n", p.H2)
	fmt.Fprintf(b, "h3=%d\n", p.H3)
	fmt.Fprintf(b, "h4=%d\n", p.H4)
}
