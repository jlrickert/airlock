package qr

import (
	"bufio"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"
)

type golden struct {
	input []byte
	rows  []string
}

func loadGolden(t *testing.T) []golden {
	t.Helper()
	f, err := os.Open("testdata/golden.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []golden
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<16), 1<<16)
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, "#"), line == "":
		case strings.HasPrefix(line, "=== "):
			in, err := hex.DecodeString(strings.TrimPrefix(line, "=== "))
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, golden{input: in})
		default:
			out[len(out)-1].rows = append(out[len(out)-1].rows, line)
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// goldenMask reads the mask from a golden symbol's first format copy.
func goldenMask(rows []string) int {
	at := func(x, y int) int { return int(rows[y][x] - '0') }
	var bits int
	for i := 0; i <= 5; i++ {
		bits |= at(8, i) << i
	}
	bits |= at(8, 7)<<6 | at(8, 8)<<7 | at(7, 8)<<8
	for i := 9; i < 15; i++ {
		bits |= at(14-i, 8) << i
	}
	return (bits ^ 0x5412) >> 10 & 7
}

func render(c *Code) []string {
	rows := make([]string, c.Size)
	for y := range c.Size {
		var b strings.Builder
		for x := range c.Size {
			if c.Dark(x, y) {
				b.WriteByte('1')
			} else {
				b.WriteByte('0')
			}
		}
		rows[y] = b.String()
	}
	return rows
}

// TestGolden compares every module with qrencode's symbol, encoded with
// the mask qrencode chose. Mask choice is checked by TestMaskChoice.
func TestGolden(t *testing.T) {
	gs := loadGolden(t)
	if len(gs) < 10 {
		t.Fatalf("%d goldens", len(gs))
	}
	versions := map[int]bool{}
	for _, g := range gs {
		mask := goldenMask(g.rows)
		c, err := encode(g.input, mask)
		if err != nil {
			t.Fatal(err)
		}
		versions[c.Version] = true
		got := render(c)
		if len(got) != len(g.rows) {
			t.Errorf("%d bytes: size %d, qrencode %d", len(g.input), len(got), len(g.rows))
			continue
		}
		for y := range got {
			if got[y] != g.rows[y] {
				t.Errorf("%d bytes, version %d, mask %d: row %d\n got  %s\n want %s", len(g.input), c.Version, mask, y, got[y], g.rows[y])
				break
			}
		}
	}
	for _, v := range []int{1, 7, 10, 15} {
		if !versions[v] {
			t.Errorf("no golden at version %d", v)
		}
	}
}

// TestMaskChoice checks that the chosen mask scores no worse than
// qrencode's under this package's penalty.
func TestMaskChoice(t *testing.T) {
	for _, g := range loadGolden(t) {
		auto, err := Encode(g.input)
		if err != nil {
			t.Fatal(err)
		}
		theirs, _ := encode(g.input, goldenMask(g.rows))
		if a, b := auto.penalty(), theirs.penalty(); a > b {
			t.Errorf("%d bytes: mask %d scores %d, qrencode's %d scores %d", len(g.input), auto.Mask, a, theirs.Mask, b)
		}
	}
}

func TestTooLong(t *testing.T) {
	if _, err := Encode(make([]byte, 413)); !errors.Is(err, ErrTooLong) {
		t.Fatalf("413 bytes: %v", err)
	}
	if c, err := Encode(make([]byte, 412)); err != nil || c.Version != 15 {
		t.Fatalf("412 bytes: %v", err)
	}
}

func TestSVG(t *testing.T) {
	c, err := Encode([]byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	s := c.SVG(4, `a "label" <x>`)
	for _, want := range []string{`viewBox="0 0 29 29"`, `width="116"`, `aria-label="a &quot;label&quot; &lt;x&gt;"`, `fill="#000"`} {
		if !strings.Contains(s, want) {
			t.Errorf("svg lacks %s", want)
		}
	}
	for _, bad := range []string{"<script", "style", " on"} {
		if strings.Contains(s, bad) {
			t.Errorf("svg has %s", bad)
		}
	}
}
