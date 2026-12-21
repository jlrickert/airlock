package textdiff

import (
	"strings"
	"testing"
)

func TestUnified(t *testing.T) {
	if d := Unified("a", "b", "x\ny\n", "x\ny\n"); d != "" {
		t.Fatalf("no-change diff: %q", d)
	}
	a := "1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n11\n12\n"
	b := "1\n2\nthree\n4\n5\n6\n7\n8\n9\n10\n11\n12\n13\n"
	want := `--- a
+++ b
@@ -1,6 +1,6 @@
 1
 2
-3
+three
 4
 5
 6
@@ -10,3 +10,4 @@
 10
 11
 12
+13
`
	if d := Unified("a", "b", a, b); d != want {
		t.Fatalf("diff:\n%s\nwant:\n%s", d, want)
	}
	if d := Unified("a", "b", "x", "y"); !strings.Contains(d, `\ No newline at end of file`) {
		t.Fatalf("missing newline note: %q", d)
	}
}

func TestUnifiedEmptySide(t *testing.T) {
	if d := Unified("a", "b", "", "x\n"); !strings.Contains(d, "@@ -0,0 +1,1 @@") {
		t.Fatalf("insert into empty: %q", d)
	}
	if d := Unified("a", "b", "x\n", ""); !strings.Contains(d, "@@ -1,1 +0,0 @@") {
		t.Fatalf("delete all: %q", d)
	}
}

func TestLines(t *testing.T) {
	got := Lines("a\nb\nc\n", "a\nB\nc\nd\n")
	want := []Line{
		{Same, "a\n", 1, 1},
		{Del, "b\n", 2, 1},
		{Add, "B\n", 2, 2},
		{Same, "c\n", 3, 3},
		{Add, "d\n", 3, 4},
	}
	if len(got) != len(want) {
		t.Fatalf("Lines = %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("line %d = %+v, want %+v", i, got[i], want[i])
		}
	}
	if Lines("", "") != nil {
		t.Error("two empty texts have lines")
	}
}

func TestHunks(t *testing.T) {
	var a, b strings.Builder
	for i := range 20 {
		a.WriteString("l\n")
		if i == 2 || i == 17 {
			b.WriteString("changed\n")
		} else {
			b.WriteString("l\n")
		}
	}
	hs := Hunks(Lines(a.String(), b.String()), 3)
	if len(hs) != 2 {
		t.Fatalf("want 2 hunks, got %d", len(hs))
	}
	if hs := Hunks(Lines("1\n2\n3\n", "1\nx\n3\n"), 1); len(hs) != 1 || hs[0].OldStart != 1 || hs[0].OldLen != 3 || hs[0].NewLen != 3 {
		t.Fatalf("hunk = %+v", hs)
	}
	if Hunks(Lines("x\n", "x\n"), 3) != nil {
		t.Error("hunks for no change")
	}
}
