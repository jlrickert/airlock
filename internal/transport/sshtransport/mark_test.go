package sshtransport

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

func TestMarkWriter(t *testing.T) {
	out := "*** banner ***\n\033]0;x\007" + shellMark + "\nreal output\n" + shellMark + "\nmore\n"
	for _, size := range []int{1, 2, 3, 7, len(shellMark), len(out)} {
		var got bytes.Buffer
		m := &markWriter{w: &got}
		for i := 0; i < len(out); i += size {
			n, err := m.Write([]byte(out[i:min(i+size, len(out))]))
			if err != nil || n != min(size, len(out)-i) {
				t.Fatalf("write: %d %v", n, err)
			}
		}
		if want := "real output\n" + shellMark + "\nmore\n"; got.String() != want {
			t.Fatalf("size %d: got %q", size, got.String())
		}
	}
	var got bytes.Buffer
	m := &markWriter{w: &got}
	_, _ = m.Write([]byte("no mark at all\n"))
	if got.Len() != 0 {
		t.Fatalf("passed on %q without a mark", got.String())
	}
}

func TestMarkReader(t *testing.T) {
	out := "*** banner ***\n\033]0;x\007" + shellMark + "\nreal output\n" + shellMark + "\nmore\n"
	want := "real output\n" + shellMark + "\nmore\n"
	for name, r := range map[string]io.Reader{
		"whole":        strings.NewReader(out),
		"byte by byte": iotest.OneByteReader(strings.NewReader(out)),
		"halves":       iotest.HalfReader(strings.NewReader(out)),
		"data at eof":  iotest.DataErrReader(strings.NewReader(out)),
	} {
		got, err := io.ReadAll(&markReader{r: r})
		if err != nil || string(got) != want {
			t.Errorf("%s: got %q, %v", name, got, err)
		}
	}
	// Without the mark nothing is passed on, and skip says the output ended.
	m := &markReader{r: strings.NewReader("no mark at all\n")}
	if err := m.skip(); !errors.Is(err, io.EOF) {
		t.Fatalf("skip without a mark: %v", err)
	}
	if got, err := io.ReadAll(&markReader{r: strings.NewReader("no mark at all\n")}); err != nil || len(got) != 0 {
		t.Fatalf("passed on %q, %v without a mark", got, err)
	}
	// skip stops at the mark and leaves the rest to Read.
	m = &markReader{r: strings.NewReader(out)}
	if err := m.skip(); err != nil {
		t.Fatal(err)
	}
	if got, _ := io.ReadAll(m); string(got) != want {
		t.Fatalf("after skip: %q", got)
	}
}
