// Package qrterm encodes text as a QR Code (ISO/IEC 18004, byte mode, error correction
// level L or M, versions 1 to 40) and renders it for a terminal with UTF-8 half blocks, two
// module rows per text line. It is pure Go with no dependencies, so `sw admin seat pair`
// can show a scannable pairing code over a plain SSH session.
package qrterm

import (
	"errors"
	"strings"
)

// Level is an error correction level.
type Level int

const (
	// Low recovers about 7% of the symbol: the smallest code for a given text.
	Low Level = iota
	// Medium recovers about 15%.
	Medium
)

// Code is an encoded symbol: Size×Size modules, true for dark.
type Code struct {
	Size    int
	Version int
	Mask    int
	modules [][]bool
}

// Dark reports whether the module at column x, row y is dark.
func (c *Code) Dark(x, y int) bool {
	if x < 0 || y < 0 || x >= c.Size || y >= c.Size {
		return false
	}
	return c.modules[y][x]
}

// ErrTooLong is returned when the text does not fit a version 40 symbol.
var ErrTooLong = errors.New("qrterm: text too long for a QR code")

// Per version (index 0 unused): error correction codewords per block, and number of blocks.
var (
	eccPerBlock = [2][41]int{
		{-1, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28, 30, 30, 26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30},
		{-1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28},
	}
	numBlocks = [2][41]int{
		{-1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8, 8, 9, 9, 10, 12, 12, 12, 13, 14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25},
		{-1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49},
	}
	// formatLevelBits is the two-bit level field of the format information.
	formatLevelBits = [2]int{1, 0}
)

func rawDataModules(ver int) int {
	result := (16*ver+128)*ver + 64
	if ver >= 2 {
		numAlign := ver/7 + 2
		result -= (25*numAlign-10)*numAlign - 55
		if ver >= 7 {
			result -= 36
		}
	}
	return result
}

func dataCodewords(ver int, lvl Level) int {
	return rawDataModules(ver)/8 - eccPerBlock[lvl][ver]*numBlocks[lvl][ver]
}

// Encode encodes text in byte mode in the smallest version that fits at lvl.
func Encode(text string, lvl Level) (*Code, error) {
	if lvl != Low && lvl != Medium {
		return nil, errors.New("qrterm: unsupported error correction level")
	}
	data := []byte(text)
	ver := 0
	for v := 1; v <= 40; v++ {
		countBits := 8
		if v >= 10 {
			countBits = 16
		}
		if 4+countBits+8*len(data) <= dataCodewords(v, lvl)*8 {
			ver = v
			break
		}
	}
	if ver == 0 {
		return nil, ErrTooLong
	}
	codewords := buildData(data, ver, lvl)
	q := newSymbol(ver)
	q.drawFunctionPatterns()
	q.drawCodewords(addECCAndInterleave(codewords, ver, lvl))
	best, bestPenalty := 0, -1
	for mask := 0; mask < 8; mask++ {
		q.applyMask(mask)
		q.drawFormatBits(lvl, mask)
		if p := q.penalty(); bestPenalty < 0 || p < bestPenalty {
			best, bestPenalty = mask, p
		}
		q.applyMask(mask)
	}
	q.applyMask(best)
	q.drawFormatBits(lvl, best)
	return &Code{Size: q.size, Version: ver, Mask: best, modules: q.modules}, nil
}

type bitBuffer []bool

func (b *bitBuffer) append(val, n int) {
	for i := n - 1; i >= 0; i-- {
		*b = append(*b, (val>>i)&1 != 0)
	}
}

func buildData(data []byte, ver int, lvl Level) []byte {
	var bb bitBuffer
	bb.append(0x4, 4)
	countBits := 8
	if ver >= 10 {
		countBits = 16
	}
	bb.append(len(data), countBits)
	for _, b := range data {
		bb.append(int(b), 8)
	}
	capacity := dataCodewords(ver, lvl) * 8
	term := min(4, capacity-len(bb))
	bb.append(0, term)
	bb.append(0, (8-len(bb)%8)%8)
	for pad := 0xEC; len(bb) < capacity; pad ^= 0xEC ^ 0x11 {
		bb.append(pad, 8)
	}
	out := make([]byte, len(bb)/8)
	for i, bit := range bb {
		if bit {
			out[i>>3] |= 1 << (7 - uint(i&7))
		}
	}
	return out
}

func gfMul(x, y byte) byte {
	z := 0
	for i := 7; i >= 0; i-- {
		z = (z << 1) ^ ((z >> 7) * 0x11D)
		z ^= int((y>>uint(i))&1) * int(x)
	}
	return byte(z)
}

func rsDivisor(degree int) []byte {
	result := make([]byte, degree)
	result[degree-1] = 1
	root := byte(1)
	for i := 0; i < degree; i++ {
		for j := 0; j < degree; j++ {
			result[j] = gfMul(result[j], root)
			if j+1 < degree {
				result[j] ^= result[j+1]
			}
		}
		root = gfMul(root, 0x02)
	}
	return result
}

func rsRemainder(data, divisor []byte) []byte {
	result := make([]byte, len(divisor))
	for _, b := range data {
		factor := b ^ result[0]
		copy(result, result[1:])
		result[len(result)-1] = 0
		for i, d := range divisor {
			result[i] ^= gfMul(d, factor)
		}
	}
	return result
}

func addECCAndInterleave(data []byte, ver int, lvl Level) []byte {
	blocks := numBlocks[lvl][ver]
	eccLen := eccPerBlock[lvl][ver]
	raw := rawDataModules(ver) / 8
	numShort := blocks - raw%blocks
	shortLen := raw / blocks
	divisor := rsDivisor(eccLen)
	all := make([][]byte, 0, blocks)
	k := 0
	for i := 0; i < blocks; i++ {
		n := shortLen - eccLen
		if i >= numShort {
			n++
		}
		dat := append([]byte(nil), data[k:k+n]...)
		k += n
		ecc := rsRemainder(dat, divisor)
		if i < numShort {
			dat = append(dat, 0)
		}
		all = append(all, append(dat, ecc...))
	}
	out := make([]byte, 0, raw)
	for i := range all[0] {
		for j, blk := range all {
			if i != shortLen-eccLen || j >= numShort {
				out = append(out, blk[i])
			}
		}
	}
	return out
}

type symbol struct {
	ver      int
	size     int
	modules  [][]bool
	function [][]bool
}

func newSymbol(ver int) *symbol {
	size := ver*4 + 17
	q := &symbol{ver: ver, size: size}
	q.modules = make([][]bool, size)
	q.function = make([][]bool, size)
	for i := range q.modules {
		q.modules[i] = make([]bool, size)
		q.function[i] = make([]bool, size)
	}
	return q
}

func (q *symbol) set(x, y int, dark bool) {
	q.modules[y][x] = dark
	q.function[y][x] = true
}

func abs(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

func (q *symbol) alignmentPositions() []int {
	if q.ver == 1 {
		return nil
	}
	numAlign := q.ver/7 + 2
	step := (q.ver*8 + numAlign*3 + 5) / (numAlign*4 - 4) * 2
	result := make([]int, numAlign)
	result[0] = 6
	for i, pos := numAlign-1, q.size-7; i >= 1; i, pos = i-1, pos-step {
		result[i] = pos
	}
	return result
}

func (q *symbol) drawFunctionPatterns() {
	for i := 0; i < q.size; i++ {
		q.set(6, i, i%2 == 0)
		q.set(i, 6, i%2 == 0)
	}
	for _, c := range [][2]int{{3, 3}, {q.size - 4, 3}, {3, q.size - 4}} {
		for dy := -4; dy <= 4; dy++ {
			for dx := -4; dx <= 4; dx++ {
				x, y := c[0]+dx, c[1]+dy
				if x >= 0 && x < q.size && y >= 0 && y < q.size {
					dist := max(abs(dx), abs(dy))
					q.set(x, y, dist != 2 && dist != 4)
				}
			}
		}
	}
	pos := q.alignmentPositions()
	last := len(pos) - 1
	for i := range pos {
		for j := range pos {
			if (i == 0 && j == 0) || (i == 0 && j == last) || (i == last && j == 0) {
				continue
			}
			for dy := -2; dy <= 2; dy++ {
				for dx := -2; dx <= 2; dx++ {
					q.set(pos[i]+dx, pos[j]+dy, max(abs(dx), abs(dy)) != 1)
				}
			}
		}
	}
	q.drawFormatBits(Low, 0)
	if q.ver >= 7 {
		rem := q.ver
		for i := 0; i < 12; i++ {
			rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
		}
		bits := q.ver<<12 | rem
		for i := 0; i < 18; i++ {
			dark := (bits>>uint(i))&1 != 0
			a, b := q.size-11+i%3, i/3
			q.set(a, b, dark)
			q.set(b, a, dark)
		}
	}
}

func (q *symbol) drawFormatBits(lvl Level, mask int) {
	data := formatLevelBits[lvl]<<3 | mask
	rem := data
	for i := 0; i < 10; i++ {
		rem = (rem << 1) ^ ((rem >> 9) * 0x537)
	}
	bits := (data<<10 | rem) ^ 0x5412
	bit := func(i int) bool { return (bits>>uint(i))&1 != 0 }
	for i := 0; i <= 5; i++ {
		q.set(8, i, bit(i))
	}
	q.set(8, 7, bit(6))
	q.set(8, 8, bit(7))
	q.set(7, 8, bit(8))
	for i := 9; i < 15; i++ {
		q.set(14-i, 8, bit(i))
	}
	for i := 0; i < 8; i++ {
		q.set(q.size-1-i, 8, bit(i))
	}
	for i := 8; i < 15; i++ {
		q.set(8, q.size-15+i, bit(i))
	}
	q.set(8, q.size-8, true)
}

func (q *symbol) drawCodewords(data []byte) {
	i := 0
	for right := q.size - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		for vert := 0; vert < q.size; vert++ {
			for j := 0; j < 2; j++ {
				x := right - j
				upward := (right+1)&2 == 0
				y := vert
				if upward {
					y = q.size - 1 - vert
				}
				if !q.function[y][x] && i < len(data)*8 {
					q.modules[y][x] = (data[i>>3]>>(7-uint(i&7)))&1 != 0
					i++
				}
			}
		}
	}
}

func maskBit(mask, x, y int) bool {
	switch mask {
	case 0:
		return (x+y)%2 == 0
	case 1:
		return y%2 == 0
	case 2:
		return x%3 == 0
	case 3:
		return (x+y)%3 == 0
	case 4:
		return (x/3+y/2)%2 == 0
	case 5:
		return x*y%2+x*y%3 == 0
	case 6:
		return (x*y%2+x*y%3)%2 == 0
	default:
		return ((x+y)%2+x*y%3)%2 == 0
	}
}

func (q *symbol) applyMask(mask int) {
	for y := 0; y < q.size; y++ {
		for x := 0; x < q.size; x++ {
			if !q.function[y][x] && maskBit(mask, x, y) {
				q.modules[y][x] = !q.modules[y][x]
			}
		}
	}
}

// finderLike counts 1:1:3:1:1 dark runs with four light modules on either side in one line
// (the quiet zone counts as light).
func finderLike(line []bool) int {
	padded := make([]bool, 0, len(line)+8)
	padded = append(padded, false, false, false, false)
	padded = append(padded, line...)
	padded = append(padded, false, false, false, false)
	patterns := [2][11]bool{
		{true, false, true, true, true, false, true, false, false, false, false},
		{false, false, false, false, true, false, true, true, true, false, true},
	}
	count := 0
	for i := 0; i+11 <= len(padded); i++ {
		for _, p := range patterns {
			match := true
			for j, want := range p {
				if padded[i+j] != want {
					match = false
					break
				}
			}
			if match {
				count++
			}
		}
	}
	return count
}

// penalty scores a masked symbol by the standard's four rules: runs, 2x2 blocks,
// finder-lookalike patterns and dark/light balance.
func (q *symbol) penalty() int {
	score := 0
	col := make([]bool, q.size)
	for a := 0; a < q.size; a++ {
		for b := 0; b < q.size; b++ {
			col[b] = q.modules[b][a]
		}
		score += 40 * (finderLike(q.modules[a]) + finderLike(col))
	}
	for pass := 0; pass < 2; pass++ {
		for a := 0; a < q.size; a++ {
			run, prev := 0, false
			for b := 0; b < q.size; b++ {
				cur := q.modules[a][b]
				if pass == 1 {
					cur = q.modules[b][a]
				}
				if b > 0 && cur == prev {
					run++
					if run == 5 {
						score += 3
					} else if run > 5 {
						score++
					}
				} else {
					run = 1
				}
				prev = cur
			}
		}
	}
	dark := 0
	for y := 0; y < q.size; y++ {
		for x := 0; x < q.size; x++ {
			c := q.modules[y][x]
			if c {
				dark++
			}
			if x+1 < q.size && y+1 < q.size && c == q.modules[y][x+1] && c == q.modules[y+1][x] && c == q.modules[y+1][x+1] {
				score += 3
			}
		}
	}
	total := q.size * q.size
	k := (abs(dark*20-total*10)+total-1)/total - 1
	return score + max(k, 0)*10
}

// HalfBlocks renders the code with a quiet zone of `quiet` modules, two module rows per
// line. With invert false, light modules are drawn as blocks (for a dark terminal); with
// invert true, dark modules are.
func (c *Code) HalfBlocks(quiet int, invert bool) string {
	ink := func(x, y int) bool {
		dark := c.Dark(x, y)
		if invert {
			return dark
		}
		return !dark
	}
	var sb strings.Builder
	lo, hi := -quiet, c.Size+quiet
	for y := lo; y < hi; y += 2 {
		for x := lo; x < hi; x++ {
			top := ink(x, y)
			bottom := y+1 < hi && ink(x, y+1)
			switch {
			case top && bottom:
				sb.WriteString("█")
			case top:
				sb.WriteString("▀")
			case bottom:
				sb.WriteString("▄")
			default:
				sb.WriteString(" ")
			}
		}
		sb.WriteString("\n")
	}
	return sb.String()
}
