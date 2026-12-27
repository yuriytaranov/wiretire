package qrcode

import (
	"bytes"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"strings"
)

// Matrix represents a square QR code symbol (true = dark module, false = light module).
type Matrix struct {
	Version int
	Size    int
	Modules [][]bool
}

type versionSpec struct {
	version    int
	totalCW    int
	ecPerBlock int
	g1Blocks   int
	g1DataCW   int
	g2Blocks   int
	g2DataCW   int
	align      []int
}

// ISO/IEC 18004 ECC Level L specification for Versions 1..20 (up to 858 UTF-8/raw bytes).
var levelLSpecs = []versionSpec{
	{1, 26, 7, 1, 19, 0, 0, nil},
	{2, 44, 10, 1, 34, 0, 0, []int{6, 18}},
	{3, 70, 15, 1, 55, 0, 0, []int{6, 22}},
	{4, 100, 20, 1, 80, 0, 0, []int{6, 26}},
	{5, 134, 26, 1, 108, 0, 0, []int{6, 30}},
	{6, 172, 18, 2, 68, 0, 0, []int{6, 34}},
	{7, 196, 20, 2, 78, 0, 0, []int{6, 22, 38}},
	{8, 242, 24, 2, 97, 0, 0, []int{6, 24, 42}},
	{9, 292, 30, 2, 116, 0, 0, []int{6, 26, 46}},
	{10, 346, 18, 2, 68, 2, 69, []int{6, 28, 50}},
	{11, 404, 20, 4, 81, 0, 0, []int{6, 30, 54}},
	{12, 466, 24, 2, 92, 2, 93, []int{6, 32, 58}},
	{13, 532, 26, 4, 107, 0, 0, []int{6, 34, 62}},
	{14, 581, 30, 3, 115, 1, 116, []int{6, 26, 46, 66}},
	{15, 655, 22, 5, 87, 1, 88, []int{6, 26, 48, 70}},
	{16, 733, 24, 5, 98, 1, 99, []int{6, 26, 50, 74}},
	{17, 815, 28, 1, 107, 5, 108, []int{6, 30, 54, 78}},
	{18, 901, 30, 5, 120, 1, 121, []int{6, 30, 56, 82}},
	{19, 991, 28, 3, 113, 4, 114, []int{6, 30, 58, 86}},
	{20, 1085, 28, 3, 107, 5, 108, []int{6, 34, 62, 90}},
}

func (s versionSpec) dataCodewords() int {
	return s.g1Blocks*s.g1DataCW + s.g2Blocks*s.g2DataCW
}

func (s versionSpec) countBits() int {
	if s.version <= 9 {
		return 8
	}
	return 16
}

// Encode encodes arbitrary UTF-8 / binary payload into an ISO/IEC 18004 QR Code (ECC Level L).
func Encode(payload string) (*Matrix, error) {
	data := []byte(payload)
	if len(data) == 0 {
		return nil, errors.New("qrcode: empty payload")
	}

	var spec *versionSpec
	for i := range levelLSpecs {
		s := &levelLSpecs[i]
		// 4-bit mode indicator (0100) + 8/16-bit byte count + 8*len(data) <= 8*dataCodewords
		neededBits := 4 + s.countBits() + len(data)*8
		if neededBits <= s.dataCodewords()*8 {
			spec = s
			break
		}
	}
	if spec == nil {
		return nil, fmt.Errorf("qrcode: payload length %d exceeds Version 20-L capacity", len(data))
	}

	dataCW := encodeDataCodewords(data, *spec)
	finalBits := interleaveAndRemainder(dataCW, *spec)

	size := 17 + 4*spec.version
	modules := make([][]bool, size)
	isFunc := make([][]bool, size)
	for y := 0; y < size; y++ {
		modules[y] = make([]bool, size)
		isFunc[y] = make([]bool, size)
	}

	drawFunctionPatterns(modules, isFunc, *spec)
	placeCodewordBits(modules, isFunc, finalBits)

	// Evaluate all 8 standard masks and pick the lowest ISO penalty score.
	bestMask := 0
	bestPenalty := int(^uint(0) >> 1)
	var bestGrid [][]bool

	for mask := 0; mask < 8; mask++ {
		cand := cloneGrid(modules)
		applyMask(cand, isFunc, mask)
		drawFormatBits(cand, mask)
		if spec.version >= 7 {
			drawVersionBits(cand, spec.version)
		}
		p := computePenalty(cand)
		if p < bestPenalty {
			bestPenalty = p
			bestMask = mask
			bestGrid = cand
		}
	}
	_ = bestMask
	return &Matrix{
		Version: spec.version,
		Size:    size,
		Modules: bestGrid,
	}, nil
}

// EncodeSVG renders a crisp high-contrast SVG QR code with a standard 4-module white quiet zone.
func EncodeSVG(payload string, modulePx int) (string, error) {
	m, err := Encode(payload)
	if err != nil {
		return "", err
	}
	if modulePx <= 0 {
		modulePx = 4
	}
	const quiet = 4
	total := m.Size + quiet*2
	pxSize := total * modulePx

	var b strings.Builder
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="%d" height="%d" shape-rendering="crispEdges">`,
		total, total, pxSize, pxSize)
	fmt.Fprintf(&b, `<rect width="%d" height="%d" fill="#FFFFFF"/>`, total, total)
	b.WriteString(`<path fill="#000000" d="`)
	for y := 0; y < m.Size; y++ {
		for x := 0; x < m.Size; x++ {
			if m.Modules[y][x] {
				fmt.Fprintf(&b, "M%d,%dh1v1h-1z", x+quiet, y+quiet)
			}
		}
	}
	b.WriteString(`"/></svg>`)
	return b.String(), nil
}

// EncodePNG renders a crisp black-on-white PNG QR code image with a 4-module quiet zone.
func EncodePNG(payload string, modulePx int) ([]byte, error) {
	m, err := Encode(payload)
	if err != nil {
		return nil, err
	}
	if modulePx <= 0 {
		modulePx = 6
	}
	const quiet = 4
	total := (m.Size + quiet*2) * modulePx
	img := image.NewGray(image.Rect(0, 0, total, total))
	for i := range img.Pix {
		img.Pix[i] = 255
	}
	for y := 0; y < m.Size; y++ {
		for x := 0; x < m.Size; x++ {
			if !m.Modules[y][x] {
				continue
			}
			px0 := (x + quiet) * modulePx
			py0 := (y + quiet) * modulePx
			for dy := 0; dy < modulePx; dy++ {
				for dx := 0; dx < modulePx; dx++ {
					img.SetGray(px0+dx, py0+dy, color.Gray{Y: 0})
				}
			}
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// EncodeTerminalUTF8 renders a compact scannable QR code for terminal stdout using Unicode half-blocks.
func EncodeTerminalUTF8(payload string) (string, error) {
	m, err := Encode(payload)
	if err != nil {
		return "", err
	}
	const quiet = 2
	total := m.Size + quiet*2
	isDark := func(x, y int) bool {
		mx, my := x-quiet, y-quiet
		if mx < 0 || my < 0 || mx >= m.Size || my >= m.Size {
			return false // quiet zone is light
		}
		return m.Modules[my][mx]
	}

	// Render light modules as solid white blocks on dark terminals (or invert-friendly high contrast:
	// dark background = light quiet zone drawn with full block █, QR dark module drawn as space ' '!).
	// Standard qrencode UTF8i / ANSIUTF8 style: white paper = █, black ink = space, 2 rows per character!
	var b bytes.Buffer
	for y := 0; y < total; y += 2 {
		for x := 0; x < total; x++ {
			topDark := isDark(x, y)
			botDark := false
			if y+1 < total {
				botDark = isDark(x, y+1)
			} else {
				botDark = false // bottom padding is light paper
			}
			// Paper (light) = foreground block, Ink (dark) = background/empty:
			switch {
			case !topDark && !botDark:
				b.WriteString("█")
			case !topDark && botDark:
				b.WriteString("▀")
			case topDark && !botDark:
				b.WriteString("▄")
			default:
				b.WriteString(" ")
			}
		}
		b.WriteByte('\n')
	}
	return b.String(), nil
}

// --- Bitstream & Reed-Solomon GF(256) ---

type bitBuffer struct {
	bits []uint8 // each element 0 or 1
}

func (bb *bitBuffer) appendBits(val uint32, length int) {
	for i := length - 1; i >= 0; i-- {
		bb.bits = append(bb.bits, uint8((val>>uint(i))&1))
	}
}

func encodeDataCodewords(data []byte, spec versionSpec) []byte {
	var bb bitBuffer
	bb.appendBits(0b0100, 4) // Byte mode
	bb.appendBits(uint32(len(data)), spec.countBits())
	for _, b := range data {
		bb.appendBits(uint32(b), 8)
	}
	capBits := spec.dataCodewords() * 8
	term := 4
	if capBits-len(bb.bits) < term {
		term = capBits - len(bb.bits)
	}
	bb.appendBits(0, term)
	for len(bb.bits)%8 != 0 {
		bb.appendBits(0, 1)
	}
	padBytes := []uint32{0xEC, 0x11}
	for idx := 0; len(bb.bits) < capBits; idx++ {
		bb.appendBits(padBytes[idx%2], 8)
	}

	out := make([]byte, spec.dataCodewords())
	for i := range out {
		var v byte
		for b := 0; b < 8; b++ {
			v = (v << 1) | bb.bits[i*8+b]
		}
		out[i] = v
	}
	return out
}

func interleaveAndRemainder(dataCW []byte, spec versionSpec) []uint8 {
	numBlocks := spec.g1Blocks + spec.g2Blocks
	dataBlocks := make([][]byte, numBlocks)
	ecBlocks := make([][]byte, numBlocks)
	gen := rsGeneratorPoly(spec.ecPerBlock)

	offset := 0
	maxDataLen := spec.g1DataCW
	if spec.g2DataCW > maxDataLen {
		maxDataLen = spec.g2DataCW
	}
	for i := 0; i < numBlocks; i++ {
		dLen := spec.g1DataCW
		if i >= spec.g1Blocks {
			dLen = spec.g2DataCW
		}
		blk := dataCW[offset : offset+dLen]
		offset += dLen
		dataBlocks[i] = blk
		ecBlocks[i] = rsComputeRemainder(blk, gen)
	}

	var interleaved []byte
	for col := 0; col < maxDataLen; col++ {
		for b := 0; b < numBlocks; b++ {
			if col < len(dataBlocks[b]) {
				interleaved = append(interleaved, dataBlocks[b][col])
			}
		}
	}
	for col := 0; col < spec.ecPerBlock; col++ {
		for b := 0; b < numBlocks; b++ {
			interleaved = append(interleaved, ecBlocks[b][col])
		}
	}

	var bb bitBuffer
	for _, cw := range interleaved {
		bb.appendBits(uint32(cw), 8)
	}
	remBits := remainderBitCount(spec.version)
	bb.appendBits(0, remBits)
	return bb.bits
}

func remainderBitCount(ver int) int {
	switch {
	case ver >= 2 && ver <= 6:
		return 7
	case ver >= 14 && ver <= 20:
		return 3
	default:
		return 0
	}
}

func gfMul(x, y byte) byte {
	var z byte
	for i := 7; i >= 0; i-- {
		z = (z << 1) ^ ((z >> 7) * 0x1D)
		z ^= ((y >> uint(i)) & 1) * x
	}
	return z
}

func rsGeneratorPoly(degree int) []byte {
	res := make([]byte, degree)
	res[degree-1] = 1
	root := byte(1)
	for i := 0; i < degree; i++ {
		for j := 0; j < degree; j++ {
			res[j] = gfMul(res[j], root)
			if j+1 < degree {
				res[j] ^= res[j+1]
			}
		}
		root = gfMul(root, 0x02)
	}
	return res
}

func rsComputeRemainder(data, gen []byte) []byte {
	rem := make([]byte, len(gen))
	for _, b := range data {
		factor := b ^ rem[0]
		copy(rem, rem[1:])
		rem[len(rem)-1] = 0
		for i, g := range gen {
			rem[i] ^= gfMul(g, factor)
		}
	}
	return rem
}

// --- Function Patterns, Masking & BCH Format/Version ---

func setFuncModule(modules, isFunc [][]bool, x, y int, dark bool) {
	modules[y][x] = dark
	isFunc[y][x] = true
}

func drawFinderPattern(modules, isFunc [][]bool, cx, cy int) {
	size := len(modules)
	for dy := -4; dy <= 4; dy++ {
		for dx := -4; dx <= 4; dx++ {
			xx, yy := cx+dx, cy+dy
			if xx >= 0 && xx < size && yy >= 0 && yy < size {
				dist := absInt(dx)
				if absInt(dy) > dist {
					dist = absInt(dy)
				}
				dark := dist != 2 && dist != 4
				setFuncModule(modules, isFunc, xx, yy, dark)
			}
		}
	}
}

func drawAlignmentPattern(modules, isFunc [][]bool, cx, cy int) {
	for dy := -2; dy <= 2; dy++ {
		for dx := -2; dx <= 2; dx++ {
			dist := absInt(dx)
			if absInt(dy) > dist {
				dist = absInt(dy)
			}
			setFuncModule(modules, isFunc, cx+dx, cy+dy, dist != 1)
		}
	}
}

func drawFunctionPatterns(modules, isFunc [][]bool, spec versionSpec) {
	size := len(modules)

	// Timing patterns
	for i := 0; i < size; i++ {
		setFuncModule(modules, isFunc, 6, i, i%2 == 0)
		setFuncModule(modules, isFunc, i, 6, i%2 == 0)
	}

	// 3 Finder patterns + separators
	drawFinderPattern(modules, isFunc, 3, 3)
	drawFinderPattern(modules, isFunc, size-4, 3)
	drawFinderPattern(modules, isFunc, 3, size-4)

	// Alignment patterns (skip the 3 corners overlapping finder patterns)
	nAlign := len(spec.align)
	for i := 0; i < nAlign; i++ {
		for j := 0; j < nAlign; j++ {
			if (i == 0 && j == 0) || (i == 0 && j == nAlign-1) || (i == nAlign-1 && j == 0) {
				continue
			}
			drawAlignmentPattern(modules, isFunc, spec.align[i], spec.align[j])
		}
	}

	// Reserve format bits + dark module
	for i := 0; i <= 5; i++ {
		setFuncModule(modules, isFunc, 8, i, false)
	}
	setFuncModule(modules, isFunc, 8, 7, false)
	setFuncModule(modules, isFunc, 8, 8, false)
	setFuncModule(modules, isFunc, 7, 8, false)
	for i := 9; i < 15; i++ {
		setFuncModule(modules, isFunc, 14-i, 8, false)
	}
	for i := 0; i < 8; i++ {
		setFuncModule(modules, isFunc, size-1-i, 8, false)
	}
	for i := 8; i < 15; i++ {
		setFuncModule(modules, isFunc, 8, size-15+i, false)
	}
	setFuncModule(modules, isFunc, 8, size-8, true) // fixed dark module

	// Reserve version info (2 x 6x3 blocks) for Version >= 7
	if spec.version >= 7 {
		for i := 0; i < 18; i++ {
			a := size - 11 + i%3
			b := i / 3
			setFuncModule(modules, isFunc, a, b, false)
			setFuncModule(modules, isFunc, b, a, false)
		}
	}
}

func placeCodewordBits(modules, isFunc [][]bool, bits []uint8) {
	size := len(modules)
	bitIdx := 0
	for right := size - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		for vert := 0; vert < size; vert++ {
			for j := 0; j < 2; j++ {
				x := right - j
				upward := ((right + 1) & 2) == 0
				y := vert
				if upward {
					y = size - 1 - vert
				}
				if !isFunc[y][x] && bitIdx < len(bits) {
					modules[y][x] = bits[bitIdx] == 1
					bitIdx++
				}
			}
		}
	}
}

func applyMask(modules, isFunc [][]bool, mask int) {
	size := len(modules)
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			if isFunc[y][x] {
				continue
			}
			var invert bool
			switch mask {
			case 0:
				invert = (x+y)%2 == 0
			case 1:
				invert = y%2 == 0
			case 2:
				invert = x%3 == 0
			case 3:
				invert = (x+y)%3 == 0
			case 4:
				invert = (y/2+x/3)%2 == 0
			case 5:
				invert = (x*y)%2+(x*y)%3 == 0
			case 6:
				invert = ((x*y)%2+(x*y)%3)%2 == 0
			case 7:
				invert = ((x+y)%2+(x*y)%3)%2 == 0
			}
			if invert {
				modules[y][x] = !modules[y][x]
			}
		}
	}
}

// drawFormatBits writes 15-bit BCH format info for ECC Level L (format ECC bits = 01) and mask 0..7.
func drawFormatBits(modules [][]bool, mask int) {
	size := len(modules)
	data := (0b01 << 3) | mask // Level L = 01
	rem := data
	for i := 0; i < 10; i++ {
		rem = (rem << 1) ^ ((rem >> 9) * 0x537)
	}
	bits := ((data << 10) | rem) ^ 0x5412

	getBit := func(i int) bool { return ((bits >> uint(i)) & 1) != 0 }

	// First copy around top-left finder
	for i := 0; i <= 5; i++ {
		modules[i][8] = getBit(i)
	}
	modules[7][8] = getBit(6)
	modules[8][8] = getBit(7)
	modules[8][7] = getBit(8)
	for i := 9; i < 15; i++ {
		modules[8][14-i] = getBit(i)
	}

	// Second copy split between top-right and bottom-left
	for i := 0; i < 8; i++ {
		modules[8][size-1-i] = getBit(i)
	}
	for i := 8; i < 15; i++ {
		modules[size-15+i][8] = getBit(i)
	}
	modules[size-8][8] = true
}

func drawVersionBits(modules [][]bool, ver int) {
	if ver < 7 {
		return
	}
	size := len(modules)
	rem := ver
	for i := 0; i < 12; i++ {
		rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
	}
	bits := (ver << 12) | rem
	for i := 0; i < 18; i++ {
		dark := ((bits >> uint(i)) & 1) != 0
		a := size - 11 + i%3
		b := i / 3
		modules[b][a] = dark
		modules[a][b] = dark
	}
}

func computePenalty(modules [][]bool) int {
	size := len(modules)
	penalty := 0

	// N1: adjacent runs >= 5 in rows & columns
	for y := 0; y < size; y++ {
		runColor := modules[y][0]
		runLen := 1
		for x := 1; x < size; x++ {
			if modules[y][x] == runColor {
				runLen++
				if runLen == 5 {
					penalty += 3
				} else if runLen > 5 {
					penalty++
				}
			} else {
				runColor = modules[y][x]
				runLen = 1
			}
		}
	}
	for x := 0; x < size; x++ {
		runColor := modules[0][x]
		runLen := 1
		for y := 1; y < size; y++ {
			if modules[y][x] == runColor {
				runLen++
				if runLen == 5 {
					penalty += 3
				} else if runLen > 5 {
					penalty++
				}
			} else {
				runColor = modules[y][x]
				runLen = 1
			}
		}
	}

	// N2: 2x2 blocks of identical color
	for y := 0; y < size-1; y++ {
		for x := 0; x < size-1; x++ {
			c := modules[y][x]
			if c == modules[y][x+1] && c == modules[y+1][x] && c == modules[y+1][x+1] {
				penalty += 3
			}
		}
	}

	// N4: dark/light balance
	dark := 0
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			if modules[y][x] {
				dark++
			}
		}
	}
	total := size * size
	k := (absInt(dark*20-total*10) + total - 1) / total
	if k > 0 {
		penalty += (k - 1) * 10
	}
	return penalty
}

func cloneGrid(src [][]bool) [][]bool {
	out := make([][]bool, len(src))
	for i := range src {
		row := make([]bool, len(src[i]))
		copy(row, src[i])
		out[i] = row
	}
	return out
}

func absInt(v int) int {
	if v < 0 {
		return -v
	}
	return v
}
