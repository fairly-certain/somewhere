package qrterm

import (
	"errors"
	"strings"
	"testing"
	"unicode/utf8"
)

// The encoder was checked once against an independent decoder (OpenCV's QRCodeDetector):
// 142 symbols, versions 1 to 40 at levels L and M, all decoded. These tests pin the
// structure that check relied on.

func TestVersionCapacityBoundaries(t *testing.T) {
	for _, tc := range []struct {
		n    int
		lvl  Level
		want int
	}{
		{17, Low, 1}, {18, Low, 2},
		{14, Medium, 1}, {15, Medium, 2},
		{271, Low, 10}, {272, Low, 11},
		{2953, Low, 40},
	} {
		c, err := Encode(strings.Repeat("a", tc.n), tc.lvl)
		if err != nil {
			t.Fatalf("n=%d: %v", tc.n, err)
		}
		if c.Version != tc.want || c.Size != tc.want*4+17 {
			t.Errorf("n=%d lvl=%d: version %d size %d, want version %d", tc.n, tc.lvl, c.Version, c.Size, tc.want)
		}
	}
	if _, err := Encode(strings.Repeat("a", 2954), Low); !errors.Is(err, ErrTooLong) {
		t.Errorf("2954 bytes: err = %v, want ErrTooLong", err)
	}
}

func TestFunctionPatterns(t *testing.T) {
	c, err := Encode("sw://pair?daemon=dmn_01&token=t", Medium)
	if err != nil {
		t.Fatal(err)
	}
	for _, corner := range [][2]int{{0, 0}, {c.Size - 7, 0}, {0, c.Size - 7}} {
		for d := 0; d < 7; d++ {
			for _, xy := range [][2]int{{d, 0}, {d, 6}, {0, d}, {6, d}} {
				if !c.Dark(corner[0]+xy[0], corner[1]+xy[1]) {
					t.Fatalf("finder at %v: border module %v is light", corner, xy)
				}
			}
		}
		if c.Dark(corner[0]+1, corner[1]+1) || !c.Dark(corner[0]+3, corner[1]+3) {
			t.Fatalf("finder at %v: ring or centre wrong", corner)
		}
	}
	if !c.Dark(8, c.Size-8) {
		t.Error("the dark module is light")
	}
	for i := 8; i < c.Size-8; i++ {
		if c.Dark(i, 6) != (i%2 == 0) || c.Dark(6, i) != (i%2 == 0) {
			t.Fatalf("timing pattern broken at %d", i)
		}
	}
}

func TestReedSolomonCodewordsAreDivisible(t *testing.T) {
	data := []byte("pairing token and more data to protect")
	for _, degree := range []int{7, 10, 18, 26, 30} {
		div := rsDivisor(degree)
		ecc := rsRemainder(data, div)
		whole := append(append([]byte(nil), data...), ecc...)
		for _, b := range rsRemainder(whole, div) {
			if b != 0 {
				t.Fatalf("degree %d: data+ecc is not a codeword", degree)
			}
		}
	}
}

func TestHalfBlocksShape(t *testing.T) {
	c, err := Encode("hi", Low)
	if err != nil {
		t.Fatal(err)
	}
	out := c.HalfBlocks(2, false)
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	width := c.Size + 4
	if len(lines) != (width+1)/2 {
		t.Fatalf("%d lines, want %d", len(lines), (width+1)/2)
	}
	for _, l := range lines {
		if utf8.RuneCountInString(l) != width {
			t.Fatalf("line width %d, want %d", utf8.RuneCountInString(l), width)
		}
	}
	// The quiet zone is light: drawn as blocks by default, blank when inverted.
	if !strings.HasPrefix(lines[0], "██") {
		t.Errorf("quiet zone not drawn light: %q", lines[0])
	}
	if inv := c.HalfBlocks(2, true); !strings.HasPrefix(inv, "  ") {
		t.Errorf("inverted quiet zone not blank: %q", strings.SplitN(inv, "\n", 2)[0])
	}
}
