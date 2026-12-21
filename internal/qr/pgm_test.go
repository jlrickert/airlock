package qr

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// TestWritePGM writes each golden input, encoded with the automatic mask,
// as a PGM image into $QR_PGM_DIR, to decode with zbarimg by hand. Skipped
// unless the variable is set.
func TestWritePGM(t *testing.T) {
	dir := os.Getenv("QR_PGM_DIR")
	if dir == "" {
		t.Skip("QR_PGM_DIR not set")
	}
	for i, g := range loadGolden(t) {
		c, err := Encode(g.input)
		if err != nil {
			t.Fatal(err)
		}
		const scale, quiet = 4, 4
		side := (c.Size + 2*quiet) * scale
		var b bytes.Buffer
		fmt.Fprintf(&b, "P5 %d %d 255\n", side, side)
		for py := range side {
			for px := range side {
				x, y := px/scale-quiet, py/scale-quiet
				v := byte(255)
				if x >= 0 && y >= 0 && x < c.Size && y < c.Size && c.Dark(x, y) {
					v = 0
				}
				b.WriteByte(v)
			}
		}
		name := filepath.Join(dir, fmt.Sprintf("%02d-v%d-m%d-g%d.pgm", i, c.Version, c.Mask, goldenMask(g.rows)))
		if err := os.WriteFile(name, b.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}
