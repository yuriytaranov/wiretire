package brandicon

import (
	"bytes"
	"encoding/binary"
	"image/png"
	"strings"
	"testing"
)

func TestRenderAppIconAndICO(t *testing.T) {
	if !strings.Contains(AppIconSVG, "M34,42 L43,63 L54,46 L65,63 L74,42") {
		t.Fatal("AppIconSVG missing canonical Android multi-hop W path")
	}
	if !strings.Contains(TraySymbolicSVG, "M5.3,9.1 L8.6,16.4 L12,10.9 L15.4,16.4 L18.7,9.1") || !strings.Contains(TraySymbolicSVG, `opacity="0.45"`) {
		t.Fatal("TraySymbolicSVG missing monochrome muted-gray capsule W path")
	}
	if !strings.Contains(TrayActiveSVG, `mask="url(#wt-active-cutout)"`) {
		t.Fatal("TrayActiveSVG missing monochrome solid capsule cutout mask")
	}

	pngBytes, err := RenderAppIconPNG(64)
	if err != nil {
		t.Fatalf("RenderAppIconPNG: %v", err)
	}
	img, err := png.Decode(bytes.NewReader(pngBytes))
	if err != nil {
		t.Fatalf("png.Decode: %v", err)
	}
	if img.Bounds().Dx() != 64 || img.Bounds().Dy() != 64 {
		t.Fatalf("unexpected bounds: %v", img.Bounds())
	}
	// Corners outside squircle radius must be transparent, center pixel must be opaque.
	_, _, _, cornerA := img.At(0, 0).RGBA()
	if cornerA != 0 {
		t.Fatalf("expected transparent squircle corner (0,0), got alpha=%d", cornerA)
	}
	_, _, _, centerA := img.At(32, 32).RGBA()
	if centerA != 0xffff {
		t.Fatalf("expected opaque center pixel, got alpha=%d", centerA)
	}

	icoBytes, err := BuildWindowsICO()
	if err != nil {
		t.Fatalf("BuildWindowsICO: %v", err)
	}
	if len(icoBytes) < 1024 {
		t.Fatalf("ICO unexpectedly small: %d", len(icoBytes))
	}
	if typ := binary.LittleEndian.Uint16(icoBytes[2:4]); typ != 1 {
		t.Fatalf("expected ICO type=1, got %d", typ)
	}
	if count := binary.LittleEndian.Uint16(icoBytes[4:6]); count != 7 {
		t.Fatalf("expected 7 ICO frames, got %d", count)
	}
}
