package qrcode

import (
	"strings"
	"testing"
	"time"

	"wiretire/internal/pki"
)

func TestAllVersionSpecsExactModuleAccounting(t *testing.T) {
	// Mathematical ISO/IEC 18004 invariant: for EVERY version 1..20, the number of
	// non-function modules MUST equal totalCW*8 + remainderBitCount(version).
	for _, spec := range levelLSpecs {
		size := 17 + 4*spec.version
		modules := make([][]bool, size)
		isFunc := make([][]bool, size)
		for y := 0; y < size; y++ {
			modules[y] = make([]bool, size)
			isFunc[y] = make([]bool, size)
		}
		drawFunctionPatterns(modules, isFunc, spec)
		free := 0
		for y := 0; y < size; y++ {
			for x := 0; x < size; x++ {
				if !isFunc[y][x] {
					free++
				}
			}
		}
		want := spec.totalCW*8 + remainderBitCount(spec.version)
		if free != want {
			t.Fatalf("version %d (%dx%d): free modules=%d, want %d (totalCW=%d rem=%d)",
				spec.version, size, size, free, want, spec.totalCW, remainderBitCount(spec.version))
		}
	}
}

func TestEncodeInviteBundleSVGAndTerminal(t *testing.T) {
	inv := pki.InviteBundle{
		Version:           1,
		NetworkID:         "wt-qr-test.test",
		InviteID:          "inv-0123456789abcdef",
		InviteToken:       "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		Kind:              "device",
		TargetUserID:      "owner",
		Endpoint:          "198.51.100.10:7443",
		ServerFingerprint: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		ExpiresAt:         time.Date(2026, 12, 26, 18, 0, 0, 0, time.UTC),
	}
	uri, err := inv.EncodeQRPayload()
	if err != nil {
		t.Fatalf("EncodeQRPayload: %v", err)
	}
	svg, err := EncodeSVG(uri, 4)
	if err != nil {
		t.Fatalf("EncodeSVG: %v", err)
	}
	if !strings.HasPrefix(svg, "<svg ") || !strings.HasSuffix(svg, "</svg>") {
		t.Fatalf("unexpected SVG output")
	}
	term, err := EncodeTerminalUTF8(uri)
	if err != nil {
		t.Fatalf("EncodeTerminalUTF8: %v", err)
	}
	if len(strings.Split(strings.TrimSpace(term), "\n")) < 20 {
		t.Fatalf("unexpected terminal QR height")
	}
}
