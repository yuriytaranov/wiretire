package brandicon

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math"
)

// AppIconSVG is the exact vector SVG equivalent of the Android WireTire adaptive launcher icon
// (ic_launcher_background.xml + ic_launcher_foreground.xml) framed to the 80x80 [14..94] tile
// around center (54, 54) with a 22.5% squircle radius (rx=18).
const AppIconSVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="14 14 80 80" width="256" height="256">
  <defs>
    <clipPath id="wt-clip">
      <rect x="14" y="14" width="80" height="80" rx="18" ry="18"/>
    </clipPath>
    <linearGradient id="wt-bg" gradientUnits="userSpaceOnUse" x1="10" y1="6" x2="98" y2="102">
      <stop offset="0%" stop-color="#080D14"/>
      <stop offset="55%" stop-color="#0E1723"/>
      <stop offset="100%" stop-color="#152538"/>
    </linearGradient>
    <radialGradient id="wt-glow" gradientUnits="userSpaceOnUse" cx="54" cy="52" r="46">
      <stop offset="0%" stop-color="#69D4FF" stop-opacity="0.161"/>
      <stop offset="58%" stop-color="#60E1B8" stop-opacity="0.063"/>
      <stop offset="100%" stop-color="#0E1723" stop-opacity="0"/>
    </radialGradient>
    <linearGradient id="wt-arc" gradientUnits="userSpaceOnUse" x1="32" y1="66" x2="76" y2="66">
      <stop offset="0%" stop-color="#69D4FF" stop-opacity="0.302"/>
      <stop offset="50%" stop-color="#69D4FF" stop-opacity="0.180"/>
      <stop offset="100%" stop-color="#60E1B8" stop-opacity="0.349"/>
    </linearGradient>
    <linearGradient id="wt-route" gradientUnits="userSpaceOnUse" x1="33" y1="43" x2="75" y2="41">
      <stop offset="0%" stop-color="#69D4FF"/>
      <stop offset="55%" stop-color="#5CE0DC"/>
      <stop offset="100%" stop-color="#60E1B8"/>
    </linearGradient>
  </defs>
  <g clip-path="url(#wt-clip)">
    <rect x="0" y="0" width="108" height="108" fill="url(#wt-bg)"/>
    <rect x="0" y="0" width="108" height="108" fill="url(#wt-glow)"/>
    <circle cx="54" cy="54" r="32" fill="none" stroke="#69D4FF" stroke-opacity="0.118" stroke-width="0.9"/>
    <path d="M33.2,42 A24,24 0 1,0 74.8,42" fill="none" stroke="url(#wt-arc)" stroke-width="2.2" stroke-linecap="round"/>
    <path d="M38.6,35.6 A24,24 0 0,1 69.4,35.6" fill="none" stroke="#69D4FF" stroke-opacity="0.20" stroke-width="1.8" stroke-linecap="round"/>
    <path d="M34,42 L43,63 L54,46 L65,63 L74,42" fill="none" stroke="#69D4FF" stroke-opacity="0.15" stroke-width="9.2" stroke-linecap="round" stroke-linejoin="round"/>
    <path d="M34,42 L43,63 L54,46 L65,63 L74,42" fill="none" stroke="url(#wt-route)" stroke-width="5.2" stroke-linecap="round" stroke-linejoin="round"/>
    <circle cx="34" cy="42" r="4.1" fill="#69D4FF"/>
    <circle cx="34" cy="42" r="1.8" fill="#0E1723"/>
    <circle cx="54" cy="46" r="3.4" fill="#64DCDC"/>
    <circle cx="54" cy="46" r="1.4" fill="#0E1723"/>
    <circle cx="74" cy="42" r="6.8" fill="#60E1B8" fill-opacity="0.212"/>
    <circle cx="74" cy="42" r="4.2" fill="#60E1B8"/>
  </g>
</svg>
`

// TraySymbolicSVG is the 24x24 Apple-HIG-inspired monochrome symbolic tray icon for inactive state:
// muted translucent (`opacity="0.45"`) rounded capsule outline + multi-hop W route inside,
// using `currentColor` / `ColorScheme-Text` so GNOME Shell, KDE Plasma, and XDG StatusNotifier panels
// automatically recolor it to muted gray on both dark and light system bars.
const TraySymbolicSVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="24" height="24">
  <style id="current-color-scheme" type="text/css">.ColorScheme-Text { color: #F3F6FA; }</style>
  <g class="ColorScheme-Text" opacity="0.45">
    <rect x="1.6" y="4.2" width="20.8" height="15.6" rx="4.2" ry="4.2" fill="none" stroke="currentColor" stroke-width="1.5"/>
    <path d="M5.3,9.1 L8.6,16.4 L12,10.9 L15.4,16.4 L18.7,9.1" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"/>
    <circle cx="5.3" cy="9.1" r="1.45" fill="currentColor"/>
    <circle cx="18.7" cy="9.1" r="1.55" fill="currentColor"/>
  </g>
</svg>
`

// TrayActiveSVG is the 24x24 Apple-HIG-inspired monochrome symbolic tray icon for active System VPN state:
// full-opacity (`1.0`, crisp bright white on dark bars / crisp ink on light bars) solid rounded capsule badge
// with knocked-out transparent multi-hop W route glyph, matching Apple's native `[VPN]` menu bar badge.
const TrayActiveSVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="24" height="24">
  <style id="current-color-scheme" type="text/css">.ColorScheme-Text { color: #FFFFFF; }</style>
  <defs>
    <mask id="wt-active-cutout">
      <rect x="0" y="0" width="24" height="24" fill="#FFFFFF"/>
      <path d="M5.3,9.1 L8.6,16.4 L12,10.9 L15.4,16.4 L18.7,9.1" fill="none" stroke="#000000" stroke-width="2.05" stroke-linecap="round" stroke-linejoin="round"/>
      <circle cx="5.3" cy="9.1" r="1.55" fill="#000000"/>
      <circle cx="18.7" cy="9.1" r="1.65" fill="#000000"/>
    </mask>
  </defs>
  <rect class="ColorScheme-Text" x="1.2" y="3.8" width="21.6" height="16.4" rx="4.5" ry="4.5" fill="currentColor" mask="url(#wt-active-cutout)"/>
</svg>
`

type vec4 struct {
	r, g, b, a float64 // non-premultiplied 0..1
}

func rgbHex(rr, gg, bb uint8, a float64) vec4 {
	return vec4{float64(rr) / 255.0, float64(gg) / 255.0, float64(bb) / 255.0, a}
}

func lerpColor(c0, c1 vec4, t float64) vec4 {
	if t <= 0 {
		return c0
	}
	if t >= 1 {
		return c1
	}
	return vec4{
		r: c0.r + (c1.r-c0.r)*t,
		g: c0.g + (c1.g-c0.g)*t,
		b: c0.b + (c1.b-c0.b)*t,
		a: c0.a + (c1.a-c0.a)*t,
	}
}

func stops3(c0 vec4, p1 float64, c1 vec4, c2 vec4, t float64) vec4 {
	if t <= 0 {
		return c0
	}
	if t >= 1 {
		return c2
	}
	if t < p1 {
		return lerpColor(c0, c1, t/p1)
	}
	return lerpColor(c1, c2, (t-p1)/(1.0-p1))
}

// blendOver composites src over opaque/translucent dst (straight alpha).
func blendOver(dst, src vec4) vec4 {
	if src.a <= 0 {
		return dst
	}
	if src.a >= 1 {
		return src
	}
	outA := src.a + dst.a*(1.0-src.a)
	if outA <= 1e-9 {
		return vec4{}
	}
	inv := 1.0 / outA
	return vec4{
		r: (src.r*src.a + dst.r*dst.a*(1.0-src.a)) * inv,
		g: (src.g*src.a + dst.g*dst.a*(1.0-src.a)) * inv,
		b: (src.b*src.a + dst.b*dst.a*(1.0-src.a)) * inv,
		a: outA,
	}
}

func clamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

func linearGradT(x, y, x0, y0, x1, y1 float64) float64 {
	dx, dy := x1-x0, y1-y0
	den := dx*dx + dy*dy
	if den <= 1e-9 {
		return 0
	}
	return clamp01(((x-x0)*dx + (y-y0)*dy) / den)
}

func distToSegment(px, py, ax, ay, bx, by float64) float64 {
	vx, vy := bx-ax, by-ay
	wx, wy := px-ax, py-ay
	len2 := vx*vx + vy*vy
	t := 0.0
	if len2 > 1e-9 {
		t = clamp01((wx*vx + wy*vy) / len2)
	}
	cx := ax + t*vx
	cy := ay + t*vy
	return math.Hypot(px-cx, py-cy)
}

var wPoints = [5][2]float64{
	{34, 42},
	{43, 63},
	{54, 46},
	{65, 63},
	{74, 42},
}

func distToWRoute(x, y float64) float64 {
	best := 1e9
	for i := 0; i < len(wPoints)-1; i++ {
		d := distToSegment(x, y, wPoints[i][0], wPoints[i][1], wPoints[i+1][0], wPoints[i+1][1])
		if d < best {
			best = d
		}
	}
	return best
}

// sampleAppIcon evaluates one point (x, y) in the 108x108 Android icon coordinate space.
func sampleAppIcon(x, y float64, rounded bool) vec4 {
	if rounded {
		// Rounded square [14..94] (half-size 40 around (54, 54)) with corner radius 18.
		qx := math.Max(math.Abs(x-54.0)-(40.0-18.0), 0)
		qy := math.Max(math.Abs(y-54.0)-(40.0-18.0), 0)
		if math.Hypot(qx, qy) > 18.0 {
			return vec4{}
		}
	}

	// 1. Base linear gradient (10,6) -> (98,102)
	tBg := linearGradT(x, y, 10, 6, 98, 102)
	col := stops3(
		rgbHex(0x08, 0x0D, 0x14, 1.0),
		0.55,
		rgbHex(0x0E, 0x17, 0x23, 1.0),
		rgbHex(0x15, 0x25, 0x38, 1.0),
		tBg,
	)

	// 2. Ambient radial glow at (54, 52), r=46
	tGlow := math.Hypot(x-54.0, y-52.0) / 46.0
	if tGlow < 1.0 {
		glow := stops3(
			rgbHex(0x69, 0xD4, 0xFF, 0x29/255.0),
			0.58,
			rgbHex(0x60, 0xE1, 0xB8, 0x10/255.0),
			rgbHex(0x0E, 0x17, 0x23, 0.0),
			tGlow,
		)
		col = blendOver(col, glow)
	}

	// 3. Outer contour ring cx=54, cy=54, r=32, strokeWidth=0.9
	rCenter := math.Hypot(x-54.0, y-54.0)
	if math.Abs(rCenter-32.0) <= 0.45 {
		col = blendOver(col, rgbHex(0x69, 0xD4, 0xFF, 0x1E/255.0))
	}

	// Angle around (54, 54) in degrees (-180..180], where -90 is top (54, 30) and +90 is bottom (54, 78).
	angDeg := math.Atan2(y-54.0, x-54.0) * (180.0 / math.Pi)

	// 4a. Bottom/side tire arc: M33.2,42 A24,24 0 1,0 74.8,42 (covers angles outside (-150, -30))
	var dBottomArc float64
	if angDeg <= -150.0 || angDeg >= -30.0 {
		dBottomArc = math.Abs(rCenter - 24.0)
	} else {
		dBottomArc = math.Min(math.Hypot(x-33.2, y-42.0), math.Hypot(x-74.8, y-42.0))
	}
	if dBottomArc <= 1.1 {
		tArc := linearGradT(x, y, 32, 66, 76, 66)
		arcCol := stops3(
			rgbHex(0x69, 0xD4, 0xFF, 0x4D/255.0),
			0.50,
			rgbHex(0x69, 0xD4, 0xFF, 0x2E/255.0),
			rgbHex(0x60, 0xE1, 0xB8, 0x59/255.0),
			tArc,
		)
		col = blendOver(col, arcCol)
	}

	// 4b. Top arc: M38.6,35.6 A24,24 0 0,1 69.4,35.6 (covers [-129.93, -50.07])
	var dTopArc float64
	if angDeg >= -129.93 && angDeg <= -50.07 {
		dTopArc = math.Abs(rCenter - 24.0)
	} else {
		dTopArc = math.Min(math.Hypot(x-38.6, y-35.6), math.Hypot(x-69.4, y-35.6))
	}
	if dTopArc <= 0.9 {
		col = blendOver(col, rgbHex(0x69, 0xD4, 0xFF, 0x33/255.0))
	}

	// 5. Soft glow behind W route (width 9.2 -> half-width 4.6)
	dW := distToWRoute(x, y)
	if dW <= 4.6 {
		col = blendOver(col, rgbHex(0x69, 0xD4, 0xFF, 0x26/255.0))
	}

	// 6. Main geometric multi-hop W route (width 5.2 -> half-width 2.6)
	if dW <= 2.6 {
		tRoute := linearGradT(x, y, 33, 43, 75, 41)
		routeCol := stops3(
			rgbHex(0x69, 0xD4, 0xFF, 1.0),
			0.55,
			rgbHex(0x5C, 0xE0, 0xDC, 1.0),
			rgbHex(0x60, 0xE1, 0xB8, 1.0),
			tRoute,
		)
		col = blendOver(col, routeCol)
	}

	// 7a. Entry hop ring node (34, 42)
	dEntry := math.Hypot(x-34.0, y-42.0)
	if dEntry <= 4.1 {
		if dEntry <= 1.8 {
			col = rgbHex(0x0E, 0x17, 0x23, 1.0)
		} else {
			col = rgbHex(0x69, 0xD4, 0xFF, 1.0)
		}
	}

	// 7b. Center relay apex node (54, 46)
	dRelay := math.Hypot(x-54.0, y-46.0)
	if dRelay <= 3.4 {
		if dRelay <= 1.4 {
			col = rgbHex(0x0E, 0x17, 0x23, 1.0)
		} else {
			col = rgbHex(0x64, 0xDC, 0xDC, 1.0)
		}
	}

	// 7c. Verified Exit beacon halo + mint core (74, 42)
	dExit := math.Hypot(x-74.0, y-42.0)
	if dExit <= 6.8 {
		col = blendOver(col, rgbHex(0x60, 0xE1, 0xB8, 0x36/255.0))
	}
	if dExit <= 4.2 {
		col = rgbHex(0x60, 0xE1, 0xB8, 1.0)
	}

	return col
}

// RenderAppIconRGBA renders a supersampled anti-aliased RGBA image of the Android WireTire app icon.
func RenderAppIconRGBA(size int) *image.RGBA {
	if size < 8 {
		size = 8
	}
	img := image.NewRGBA(image.Rect(0, 0, size, size))
	samples := 4
	if size >= 512 {
		samples = 2
	}
	invSamples2 := 1.0 / float64(samples*samples)
	invSize := 80.0 / float64(size)

	for py := 0; py < size; py++ {
		for px := 0; px < size; px++ {
			var sumR, sumG, sumB, sumA float64
			for sy := 0; sy < samples; sy++ {
				y := 14.0 + (float64(py)+(float64(sy)+0.5)/float64(samples))*invSize
				for sx := 0; sx < samples; sx++ {
					x := 14.0 + (float64(px)+(float64(sx)+0.5)/float64(samples))*invSize
					c := sampleAppIcon(x, y, true)
					// Accumulate premultiplied for proper edge anti-aliasing.
					sumR += c.r * c.a
					sumG += c.g * c.a
					sumB += c.b * c.a
					sumA += c.a
				}
			}
			pr := uint8(math.Round(clamp01(sumR*invSamples2) * 255.0))
			pg := uint8(math.Round(clamp01(sumG*invSamples2) * 255.0))
			pb := uint8(math.Round(clamp01(sumB*invSamples2) * 255.0))
			pa := uint8(math.Round(clamp01(sumA*invSamples2) * 255.0))
			img.SetRGBA(px, py, color.RGBA{R: pr, G: pg, B: pb, A: pa})
		}
	}
	return img
}

// RenderAppIconPNG returns a PNG-encoded WireTire app icon at the given pixel dimension.
func RenderAppIconPNG(size int) ([]byte, error) {
	img := RenderAppIconRGBA(size)
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// EncodeWin32DIBIconResource encodes an RGBA icon into a 32-bit BGRA BITMAPINFOHEADER + XOR + AND
// resource buffer suitable for both .ico entries and Win32 CreateIconFromResourceEx.
func EncodeWin32DIBIconResource(img *image.RGBA) []byte {
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	andStride := ((w + 31) / 32) * 4
	xorBytes := w * h * 4
	andBytes := andStride * h

	buf := make([]byte, 40+xorBytes+andBytes)
	// BITMAPINFOHEADER (40 bytes)
	binary.LittleEndian.PutUint32(buf[0:4], 40)
	binary.LittleEndian.PutUint32(buf[4:8], uint32(w))
	binary.LittleEndian.PutUint32(buf[8:12], uint32(h*2)) // height includes XOR + AND masks
	binary.LittleEndian.PutUint16(buf[12:14], 1)          // biPlanes
	binary.LittleEndian.PutUint16(buf[14:16], 32)         // biBitCount (32-bit BGRA)
	binary.LittleEndian.PutUint32(buf[16:20], 0)          // BI_RGB
	binary.LittleEndian.PutUint32(buf[20:24], uint32(xorBytes+andBytes))

	xorOff := 40
	andOff := 40 + xorBytes

	// Bottom-up scanlines
	for y := 0; y < h; y++ {
		srcY := h - 1 - y
		for x := 0; x < w; x++ {
			c := img.RGBAAt(x, srcY)
			// Convert premultiplied image.RGBA back to straight BGRA for Win32 alpha icon blending.
			var sr, sg, sb uint8
			if c.A > 0 {
				sr = uint8(minInt(255, int(c.R)*255/int(c.A)))
				sg = uint8(minInt(255, int(c.G)*255/int(c.A)))
				sb = uint8(minInt(255, int(c.B)*255/int(c.A)))
			}
			p := xorOff + (y*w+x)*4
			buf[p+0] = sb
			buf[p+1] = sg
			buf[p+2] = sr
			buf[p+3] = c.A
			if c.A == 0 {
				byteIdx := andOff + y*andStride + (x / 8)
				bitIdx := uint(7 - (x % 8))
				buf[byteIdx] |= 1 << bitIdx
			}
		}
	}
	return buf
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// BuildWindowsICO builds a multi-resolution Windows .ico file (16, 24, 32, 48 as 32-bit DIB + 64, 128, 256 as PNG).
func BuildWindowsICO() ([]byte, error) {
	sizes := []int{16, 24, 32, 48, 64, 128, 256}
	payloads := make([][]byte, len(sizes))
	for i, sz := range sizes {
		if sz <= 48 {
			payloads[i] = EncodeWin32DIBIconResource(RenderAppIconRGBA(sz))
		} else {
			p, err := RenderAppIconPNG(sz)
			if err != nil {
				return nil, fmt.Errorf("render png %d: %w", sz, err)
			}
			payloads[i] = p
		}
	}

	var out bytes.Buffer
	// ICONDIR header: Reserved=0, Type=1 (ICO), Count=len(sizes)
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))
	_ = binary.Write(&out, binary.LittleEndian, uint16(1))
	_ = binary.Write(&out, binary.LittleEndian, uint16(len(sizes)))

	offset := uint32(6 + 16*len(sizes))
	for i, sz := range sizes {
		var wByte, hByte uint8
		if sz < 256 {
			wByte = uint8(sz)
			hByte = uint8(sz)
		}
		out.WriteByte(wByte)
		out.WriteByte(hByte)
		out.WriteByte(0) // palette colors
		out.WriteByte(0) // reserved
		_ = binary.Write(&out, binary.LittleEndian, uint16(1))  // color planes
		_ = binary.Write(&out, binary.LittleEndian, uint16(32)) // bits per pixel
		_ = binary.Write(&out, binary.LittleEndian, uint32(len(payloads[i])))
		_ = binary.Write(&out, binary.LittleEndian, offset)
		offset += uint32(len(payloads[i]))
	}
	for _, p := range payloads {
		out.Write(p)
	}
	return out.Bytes(), nil
}
