// Package qr encodes bytes as a QR code (ISO/IEC 18004): byte mode, error
// correction level M, versions 1 to 15. It is just enough for an otpauth://
// URI, and renders the code as SVG with no script, so a page under a strict
// Content-Security-Policy can show it inline.
package qr

import (
	"errors"
	"fmt"
	"strings"
)

// MaxVersion is the largest version Encode uses: 33 to 41 modules a side
// cover any otpauth URI.
const MaxVersion = 15

// ErrTooLong means the data does not fit in MaxVersion at level M.
var ErrTooLong = errors.New("qr: data too long")

// block layout at level M for a version: error correction codewords per
// block, then the count and data codewords of the short blocks and of the
// long ones.
type layout struct {
	ec             int
	short, shortCW int
	long, longCW   int
}

var levelM = [MaxVersion + 1]layout{
	1:  {10, 1, 16, 0, 0},
	2:  {16, 1, 28, 0, 0},
	3:  {26, 1, 44, 0, 0},
	4:  {18, 2, 32, 0, 0},
	5:  {24, 2, 43, 0, 0},
	6:  {16, 4, 27, 0, 0},
	7:  {18, 4, 31, 0, 0},
	8:  {22, 2, 38, 2, 39},
	9:  {22, 3, 36, 2, 37},
	10: {26, 4, 43, 1, 44},
	11: {30, 1, 50, 4, 51},
	12: {22, 6, 36, 2, 37},
	13: {22, 8, 37, 1, 38},
	14: {24, 4, 40, 5, 41},
	15: {24, 5, 41, 5, 42},
}

// alignment holds the row and column centers of the alignment patterns.
var alignment = [MaxVersion + 1][]int{
	2: {6, 18}, 3: {6, 22}, 4: {6, 26}, 5: {6, 30}, 6: {6, 34},
	7: {6, 22, 38}, 8: {6, 24, 42}, 9: {6, 26, 46}, 10: {6, 28, 50},
	11: {6, 30, 54}, 12: {6, 32, 58}, 13: {6, 34, 62},
	14: {6, 26, 46, 66}, 15: {6, 26, 48, 70},
}

func (l layout) dataCodewords() int { return l.short*l.shortCW + l.long*l.longCW }

// countBits is the width of the byte-mode character count.
func countBits(version int) int {
	if version <= 9 {
		return 8
	}
	return 16
}

// Code is an encoded symbol: Size modules a side, dark where Dark says.
type Code struct {
	Size    int
	Version int
	Mask    int
	dark    []bool
	fixed   []bool // function patterns, which masks leave alone
}

// Dark reports whether the module at column x, row y is dark.
func (c *Code) Dark(x, y int) bool { return c.dark[y*c.Size+x] }

// Encode makes the smallest code that holds data, with the mask that scores
// lowest under the standard's penalty rules.
func Encode(data []byte) (*Code, error) { return encode(data, -1) }

// encode uses mask, or the best one when mask is -1.
func encode(data []byte, mask int) (*Code, error) {
	version := 0
	for v := 1; v <= MaxVersion; v++ {
		if 4+countBits(v)+8*len(data) <= 8*levelM[v].dataCodewords() {
			version = v
			break
		}
	}
	if version == 0 {
		return nil, fmt.Errorf("%w: %d bytes", ErrTooLong, len(data))
	}
	codewords := addECC(dataCodewords(data, version), levelM[version])

	c := newCode(version)
	c.functionPatterns()
	c.place(codewords)
	if mask >= 0 {
		c.finish(mask)
		return c, nil
	}
	best, bestScore := 0, -1
	for m := range 8 {
		c.applyMask(m)
		c.drawFormat(m)
		if s := c.penalty(); bestScore < 0 || s < bestScore {
			best, bestScore = m, s
		}
		c.applyMask(m) // a mask is its own inverse
	}
	c.finish(best)
	return c, nil
}

func (c *Code) finish(mask int) {
	c.applyMask(mask)
	c.drawFormat(mask)
	c.Mask = mask
}

// dataCodewords is the bit stream: mode, count, the bytes, a terminator,
// then pad codewords up to the version's capacity.
func dataCodewords(data []byte, version int) []byte {
	capacity := levelM[version].dataCodewords()
	var b bitBuffer
	b.put(0b0100, 4)
	b.put(len(data), countBits(version))
	for _, d := range data {
		b.put(int(d), 8)
	}
	b.put(0, min(4, capacity*8-b.n))
	b.put(0, (8-b.n%8)%8)
	out := b.bytes
	for pad := byte(0xEC); len(out) < capacity; pad ^= 0xEC ^ 0x11 {
		out = append(out, pad)
	}
	return out
}

type bitBuffer struct {
	bytes []byte
	n     int
}

func (b *bitBuffer) put(v, bits int) {
	for i := bits - 1; i >= 0; i-- {
		if b.n%8 == 0 {
			b.bytes = append(b.bytes, 0)
		}
		if v>>i&1 == 1 {
			b.bytes[b.n/8] |= 0x80 >> (b.n % 8)
		}
		b.n++
	}
}

// addECC splits data into blocks, appends each block's Reed-Solomon
// codewords, and interleaves the result.
func addECC(data []byte, l layout) []byte {
	div := rsDivisor(l.ec)
	var blocks, ecs [][]byte
	for i := range l.short + l.long {
		n := l.shortCW
		if i >= l.short {
			n = l.longCW
		}
		blocks = append(blocks, data[:n])
		ecs = append(ecs, rsRemainder(data[:n], div))
		data = data[n:]
	}
	var out []byte
	for i := range max(l.shortCW, l.longCW) {
		for _, b := range blocks {
			if i < len(b) {
				out = append(out, b[i])
			}
		}
	}
	for i := range l.ec {
		for _, e := range ecs {
			out = append(out, e[i])
		}
	}
	return out
}

// gfMul multiplies in GF(2^8) modulo x^8+x^4+x^3+x^2+1.
func gfMul(x, y byte) byte {
	var z int
	for i := 7; i >= 0; i-- {
		z = z<<1 ^ (z>>7)*0x11D
		z ^= int(y>>i&1) * int(x)
	}
	return byte(z)
}

// rsDivisor is the generator polynomial of the given degree, highest term
// first and the leading 1 left out.
func rsDivisor(degree int) []byte {
	out := make([]byte, degree)
	out[degree-1] = 1
	root := byte(1)
	for range degree {
		for j := range out {
			out[j] = gfMul(out[j], root)
			if j+1 < len(out) {
				out[j] ^= out[j+1]
			}
		}
		root = gfMul(root, 2)
	}
	return out
}

func rsRemainder(data, divisor []byte) []byte {
	out := make([]byte, len(divisor))
	for _, b := range data {
		factor := b ^ out[0]
		copy(out, out[1:])
		out[len(out)-1] = 0
		for i, d := range divisor {
			out[i] ^= gfMul(d, factor)
		}
	}
	return out
}

func newCode(version int) *Code {
	size := 17 + 4*version
	return &Code{Size: size, Version: version, dark: make([]bool, size*size), fixed: make([]bool, size*size)}
}

func (c *Code) set(x, y int, dark bool) {
	c.dark[y*c.Size+x] = dark
	c.fixed[y*c.Size+x] = true
}

// functionPatterns draws the timing, finder and alignment patterns, the
// version information, and reserves the format areas.
func (c *Code) functionPatterns() {
	for i := range c.Size {
		c.set(6, i, i%2 == 0)
		c.set(i, 6, i%2 == 0)
	}
	for _, p := range [][2]int{{3, 3}, {c.Size - 4, 3}, {3, c.Size - 4}} {
		for dy := -4; dy <= 4; dy++ {
			for dx := -4; dx <= 4; dx++ {
				x, y := p[0]+dx, p[1]+dy
				if x < 0 || y < 0 || x >= c.Size || y >= c.Size {
					continue
				}
				d := max(abs(dx), abs(dy))
				c.set(x, y, d != 2 && d != 4)
			}
		}
	}
	pos := alignment[c.Version]
	last := len(pos) - 1
	for i, cy := range pos {
		for j, cx := range pos {
			if (i == 0 && j == 0) || (i == 0 && j == last) || (i == last && j == 0) {
				continue
			}
			for dy := -2; dy <= 2; dy++ {
				for dx := -2; dx <= 2; dx++ {
					c.set(cx+dx, cy+dy, max(abs(dx), abs(dy)) != 1)
				}
			}
		}
	}
	c.drawFormat(0)
	c.drawVersion()
}

// drawFormat writes the level and mask, BCH-protected, in both copies.
func (c *Code) drawFormat(mask int) {
	const levelMBits = 0b00
	data := levelMBits<<3 | mask
	rem := data
	for range 10 {
		rem = rem<<1 ^ (rem>>9)*0x537
	}
	bits := (data<<10 | rem) ^ 0x5412
	bit := func(i int) bool { return bits>>i&1 == 1 }
	for i := 0; i <= 5; i++ {
		c.set(8, i, bit(i))
	}
	c.set(8, 7, bit(6))
	c.set(8, 8, bit(7))
	c.set(7, 8, bit(8))
	for i := 9; i < 15; i++ {
		c.set(14-i, 8, bit(i))
	}
	for i := range 8 {
		c.set(c.Size-1-i, 8, bit(i))
	}
	for i := 8; i < 15; i++ {
		c.set(8, c.Size-15+i, bit(i))
	}
	c.set(8, c.Size-8, true)
}

// drawVersion writes the version, BCH-protected, from version 7 up.
func (c *Code) drawVersion() {
	if c.Version < 7 {
		return
	}
	rem := c.Version
	for range 12 {
		rem = rem<<1 ^ (rem>>11)*0x1F25
	}
	bits := c.Version<<12 | rem
	for i := range 18 {
		dark := bits>>i&1 == 1
		a, b := c.Size-11+i%3, i/3
		c.set(a, b, dark)
		c.set(b, a, dark)
	}
}

// place lays the codewords in the zigzag of column pairs from the right,
// skipping the vertical timing column. Leftover modules stay light.
func (c *Code) place(codewords []byte) {
	i := 0
	for right := c.Size - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		upward := (right+1)&2 == 0
		for vert := range c.Size {
			y := vert
			if upward {
				y = c.Size - 1 - vert
			}
			for j := range 2 {
				x := right - j
				if c.fixed[y*c.Size+x] || i >= len(codewords)*8 {
					continue
				}
				c.dark[y*c.Size+x] = codewords[i/8]>>(7-i%8)&1 == 1
				i++
			}
		}
	}
}

func (c *Code) applyMask(mask int) {
	for y := range c.Size {
		for x := range c.Size {
			if c.fixed[y*c.Size+x] {
				continue
			}
			var flip bool
			switch mask {
			case 0:
				flip = (x+y)%2 == 0
			case 1:
				flip = y%2 == 0
			case 2:
				flip = x%3 == 0
			case 3:
				flip = (x+y)%3 == 0
			case 4:
				flip = (x/3+y/2)%2 == 0
			case 5:
				flip = x*y%2+x*y%3 == 0
			case 6:
				flip = (x*y%2+x*y%3)%2 == 0
			case 7:
				flip = ((x+y)%2+x*y%3)%2 == 0
			}
			if flip {
				c.dark[y*c.Size+x] = !c.dark[y*c.Size+x]
			}
		}
	}
}

// penalty scores the symbol by the four rules of ISO/IEC 18004 section 7.8.3:
// runs, 2x2 blocks, finder-like patterns, and the balance of dark modules.
func (c *Code) penalty() int {
	n := c.Size
	at := func(x, y int, transpose bool) bool {
		if transpose {
			x, y = y, x
		}
		return c.dark[y*n+x]
	}
	score := 0
	for _, t := range []bool{false, true} {
		for y := range n {
			run := 1
			for x := 1; x <= n; x++ {
				if x < n && at(x, y, t) == at(x-1, y, t) {
					run++
					continue
				}
				if run >= 5 {
					score += 3 + run - 5
				}
				run = 1
			}
			// 1:1:3:1:1 with four light modules on one side; outside the
			// symbol counts as light.
			for x := -4; x < n; x++ {
				if finderLike(func(i int) bool {
					if x+i < 0 || x+i >= n {
						return false
					}
					return at(x+i, y, t)
				}) {
					score += 40
				}
			}
		}
	}
	dark := 0
	for y := range n {
		for x := range n {
			d := c.dark[y*n+x]
			if d {
				dark++
			}
			if x+1 < n && y+1 < n && d == c.dark[y*n+x+1] && d == c.dark[(y+1)*n+x] && d == c.dark[(y+1)*n+x+1] {
				score += 3
			}
		}
	}
	total := n * n
	score += abs(dark*20-total*10) / total * 10
	return score
}

// finderLike reports whether the 11 modules from i=0 read 0000 1011101 or
// 1011101 0000.
func finderLike(at func(i int) bool) bool {
	const a, b = "00001011101", "10111010000"
	matchA, matchB := true, true
	for i := range 11 {
		d := at(i)
		matchA = matchA && d == (a[i] == '1')
		matchB = matchB && d == (b[i] == '1')
	}
	return matchA || matchB
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

// SVG renders the code with a four-module quiet zone, scale pixels to a
// module, dark on white whatever the page's colors. It has no script or
// style element.
func (c *Code) SVG(scale int, label string) string {
	const quiet = 4
	side := c.Size + 2*quiet
	var path strings.Builder
	for y := range c.Size {
		for x := range c.Size {
			if c.Dark(x, y) {
				fmt.Fprintf(&path, "M%d %dh1v1h-1z", x+quiet, y+quiet)
			}
		}
	}
	return fmt.Sprintf(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="%d" height="%d" role="img" aria-label="%s" shape-rendering="crispEdges">`+
		`<rect width="%d" height="%d" fill="#fff"/><path fill="#000" d="%s"/></svg>`,
		side, side, side*scale, side*scale, escape(label), side, side, path.String())
}

func escape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace(s)
}
