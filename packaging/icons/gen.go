// Command gen generates WireTire icon assets across Linux (.svg + PNGs), Windows (.ico),
// and macOS (.iconset directory for iconutil -> AppIcon.icns) from the canonical Android icon definition.
package main

import (
	"bytes"
	"encoding/binary"
	"flag"
	"fmt"
	"image"
	"image/color"
	"image/draw"
	"image/png"
	"os"
	"path/filepath"

	"wiretire/internal/brandicon"
)

func main() {
	var (
		linuxDir      = flag.String("linux-dir", "", "Output directory for wiretire.svg, wiretire-symbolic.svg, wiretire-active.svg, and PNGs")
		winICO        = flag.String("windows-ico", "", "Output path for multi-size wiretire.ico")
		winMSIBitmaps = flag.String("windows-msi-bitmaps", "", "Output directory for MSI wizard bannrbmp.bmp and dlgbmp.bmp")
		macIconset    = flag.String("macos-iconset", "", "Output .iconset directory for macOS iconutil")
	)
	flag.Parse()

	if *linuxDir != "" {
		if err := os.MkdirAll(*linuxDir, 0o755); err != nil {
			fatalf("mkdir linux-dir: %v", err)
		}
		mustWrite(filepath.Join(*linuxDir, "wiretire.svg"), []byte(brandicon.AppIconSVG))
		mustWrite(filepath.Join(*linuxDir, "wiretire-symbolic.svg"), []byte(brandicon.TraySymbolicSVG))
		mustWrite(filepath.Join(*linuxDir, "wiretire-active.svg"), []byte(brandicon.TrayActiveSVG))
		mustWrite(filepath.Join(*linuxDir, "wiretire-active-symbolic.svg"), []byte(brandicon.TrayActiveSVG))
		for _, sz := range []int{48, 128, 256} {
			pngBytes, err := brandicon.RenderAppIconPNG(sz)
			if err != nil {
				fatalf("render linux png %d: %v", sz, err)
			}
			mustWrite(filepath.Join(*linuxDir, fmt.Sprintf("wiretire-%d.png", sz)), pngBytes)
		}
	}

	if *winICO != "" {
		if err := os.MkdirAll(filepath.Dir(*winICO), 0o755); err != nil {
			fatalf("mkdir windows-ico dir: %v", err)
		}
		ico, err := brandicon.BuildWindowsICO()
		if err != nil {
			fatalf("BuildWindowsICO: %v", err)
		}
		mustWrite(*winICO, ico)
	}

	if *winMSIBitmaps != "" {
		if err := os.MkdirAll(*winMSIBitmaps, 0o755); err != nil {
			fatalf("mkdir windows-msi-bitmaps: %v", err)
		}
		bannerBMP, dialogBMP, err := buildWindowsMSIBitmaps()
		if err != nil {
			fatalf("buildWindowsMSIBitmaps: %v", err)
		}
		mustWrite(filepath.Join(*winMSIBitmaps, "bannrbmp.bmp"), bannerBMP)
		mustWrite(filepath.Join(*winMSIBitmaps, "dlgbmp.bmp"), dialogBMP)
	}

	if *macIconset != "" {
		if err := os.MkdirAll(*macIconset, 0o755); err != nil {
			fatalf("mkdir macos-iconset: %v", err)
		}
		entries := []struct {
			name string
			size int
		}{
			{"icon_16x16.png", 16},
			{"icon_16x16@2x.png", 32},
			{"icon_32x32.png", 32},
			{"icon_32x32@2x.png", 64},
			{"icon_128x128.png", 128},
			{"icon_128x128@2x.png", 256},
			{"icon_256x256.png", 256},
			{"icon_256x256@2x.png", 512},
			{"icon_512x512.png", 512},
			{"icon_512x512@2x.png", 1024},
		}
		cache := map[int][]byte{}
		for _, e := range entries {
			data, ok := cache[e.size]
			if !ok {
				var err error
				data, err = brandicon.RenderAppIconPNG(e.size)
				if err != nil {
					fatalf("render macos png %d: %v", e.size, err)
				}
				cache[e.size] = data
			}
			mustWrite(filepath.Join(*macIconset, e.name), data)
		}
	}
}

func mustWrite(path string, data []byte) {
	if err := os.WriteFile(path, data, 0o644); err != nil {
		fatalf("write %s: %v", path, err)
	}
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "icongen: "+format+"\n", args...)
	os.Exit(1)
}

func buildWindowsMSIBitmaps() (bannerBMP []byte, dialogBMP []byte, err error) {
	// 1. Header banner (493 x 58): crisp white header background with WireTire app icon on the right
	const bw, bh = 493, 58
	banner := image.NewRGBA(image.Rect(0, 0, bw, bh))
	draw.Draw(banner, banner.Bounds(), &image.Uniform{C: color.RGBA{R: 255, G: 255, B: 255, A: 255}}, image.Point{}, draw.Src)
	// Subtle top accent bar (#0F1B29) and bottom divider (#DCE3EC)
	for x := 0; x < bw; x++ {
		banner.SetRGBA(x, bh-1, color.RGBA{R: 220, G: 227, B: 236, A: 255})
	}
	icon42PNG, err := brandicon.RenderAppIconPNG(42)
	if err != nil {
		return nil, nil, err
	}
	icon42, err := png.Decode(bytes.NewReader(icon42PNG))
	if err != nil {
		return nil, nil, err
	}
	draw.Draw(banner, image.Rect(bw-54, 8, bw-12, 50), icon42, image.Point{}, draw.Over)

	// 2. Welcome/Exit full dialog background (493 x 312):
	// Left 164px branded WireTire obsidian-slate gradient sidebar + centered 96x96 WireTire icon;
	// Right 329px clean white background behind Windows Installer text controls.
	const dw, dh, sideW = 493, 312, 164
	dialog := image.NewRGBA(image.Rect(0, 0, dw, dh))
	draw.Draw(dialog, dialog.Bounds(), &image.Uniform{C: color.RGBA{R: 255, G: 255, B: 255, A: 255}}, image.Point{}, draw.Src)
	for y := 0; y < dh; y++ {
		t := float64(y) / float64(dh-1)
		r := uint8(8 + t*13)   // #08 -> #15
		g := uint8(13 + t*24)  // #0D -> #25
		b := uint8(20 + t*36)  // #14 -> #38
		for x := 0; x < sideW; x++ {
			dialog.SetRGBA(x, y, color.RGBA{R: r, G: g, B: b, A: 255})
		}
		// Subtle cyan-mint border line at x = sideW-1
		dialog.SetRGBA(sideW-1, y, color.RGBA{R: 46, G: 112, B: 148, A: 255})
	}
	icon96PNG, err := brandicon.RenderAppIconPNG(96)
	if err != nil {
		return nil, nil, err
	}
	icon96, err := png.Decode(bytes.NewReader(icon96PNG))
	if err != nil {
		return nil, nil, err
	}
	iconX := (sideW - 96) / 2
	iconY := 44
	draw.Draw(dialog, image.Rect(iconX, iconY, iconX+96, iconY+96), icon96, image.Point{}, draw.Over)

	return encode24BitBMP(banner), encode24BitBMP(dialog), nil
}

func encode24BitBMP(img *image.RGBA) []byte {
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	rowStride := (w*3 + 3) &^ 3
	pixelBytes := rowStride * h
	fileSize := 14 + 40 + pixelBytes

	buf := make([]byte, fileSize)
	// BITMAPFILEHEADER (14 bytes)
	buf[0] = 'B'
	buf[1] = 'M'
	binary.LittleEndian.PutUint32(buf[2:6], uint32(fileSize))
	binary.LittleEndian.PutUint32(buf[10:14], 14+40)

	// BITMAPINFOHEADER (40 bytes)
	binary.LittleEndian.PutUint32(buf[14:18], 40)
	binary.LittleEndian.PutUint32(buf[18:22], uint32(w))
	binary.LittleEndian.PutUint32(buf[22:26], uint32(h)) // bottom-up DIB
	binary.LittleEndian.PutUint16(buf[26:28], 1)         // planes
	binary.LittleEndian.PutUint16(buf[28:30], 24)        // 24 bpp BGR
	binary.LittleEndian.PutUint32(buf[34:38], uint32(pixelBytes))
	binary.LittleEndian.PutUint32(buf[38:42], 2835) // 72 DPI
	binary.LittleEndian.PutUint32(buf[42:46], 2835)

	for y := 0; y < h; y++ {
		srcY := b.Max.Y - 1 - y
		dstOff := 54 + y*rowStride
		for x := 0; x < w; x++ {
			c := img.RGBAAt(b.Min.X+x, srcY)
			buf[dstOff+x*3+0] = c.B
			buf[dstOff+x*3+1] = c.G
			buf[dstOff+x*3+2] = c.R
		}
	}
	return buf
}
