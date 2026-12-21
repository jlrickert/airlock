// Package textdiff compares two texts line by line. It is meant for script
// versions, which are small: the comparison is a plain longest common
// subsequence, quadratic in the number of lines.
package textdiff

import (
	"fmt"
	"strings"
)

// Kind says whether a line is in both texts or only one.
type Kind byte

// Line kinds, as a unified diff marks them.
const (
	Same Kind = ' '
	Del  Kind = '-'
	Add  Kind = '+'
)

// Line is one line of a comparison. Text keeps its newline, if it had one.
// Old and New are 1-based line numbers in each text; a line that is only in
// one text has the number of the line before it in the other.
type Line struct {
	Kind     Kind
	Text     string
	Old, New int
}

// Added reports whether the line is only in the new text.
func (l Line) Added() bool { return l.Kind == Add }

// Removed reports whether the line is only in the old text.
func (l Line) Removed() bool { return l.Kind == Del }

// Hunk is a run of changes with the unchanged lines around them.
type Hunk struct {
	OldStart, OldLen int
	NewStart, NewLen int
	Lines            []Line
}

func split(s string) []string {
	x := strings.SplitAfter(s, "\n")
	if x[len(x)-1] == "" {
		x = x[:len(x)-1]
	}
	return x
}

// Lines compares a and b and returns every line of both, in order.
func Lines(a, b string) []Line {
	x, y := split(a), split(b)
	n, m := len(x), len(y)
	lcs := make([][]int, n+1)
	for i := range lcs {
		lcs[i] = make([]int, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if x[i] == y[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else {
				lcs[i][j] = max(lcs[i+1][j], lcs[i][j+1])
			}
		}
	}
	var out []Line
	i, j := 0, 0
	for i < n || j < m {
		switch {
		case i < n && j < m && x[i] == y[j]:
			out = append(out, Line{Same, x[i], i + 1, j + 1})
			i++
			j++
		case i < n && (j == m || lcs[i+1][j] >= lcs[i][j+1]):
			out = append(out, Line{Del, x[i], i + 1, j})
			i++
		default:
			out = append(out, Line{Add, y[j], i, j + 1})
			j++
		}
	}
	return out
}

// Hunks groups the changes in lines with ctx unchanged lines around each.
// Changes closer than 2*ctx lines share a hunk. It returns nil when nothing
// changed.
func Hunks(lines []Line, ctx int) []Hunk {
	var out []Hunk
	for k := 0; k < len(lines); {
		if lines[k].Kind == Same {
			k++
			continue
		}
		start := max(0, k-ctx)
		end := k
		for end < len(lines) {
			if lines[end].Kind != Same {
				end++
				continue
			}
			run := end
			for run < len(lines) && lines[run].Kind == Same {
				run++
			}
			if run-end > 2*ctx || run == len(lines) {
				end = min(len(lines), end+ctx)
				break
			}
			end = run
		}
		h := Hunk{Lines: lines[start:end]}
		for _, l := range h.Lines {
			if l.Kind != Add {
				if h.OldStart == 0 {
					h.OldStart = l.Old
				}
				h.OldLen++
			}
			if l.Kind != Del {
				if h.NewStart == 0 {
					h.NewStart = l.New
				}
				h.NewLen++
			}
		}
		if h.OldLen == 0 { // pure insertion: start is the line before
			h.OldStart = lines[start].Old
		}
		if h.NewLen == 0 {
			h.NewStart = lines[start].New
		}
		out = append(out, h)
		k = end
	}
	return out
}

// Unified renders a unified diff of a and b with three lines of context,
// or "" when they are the same.
func Unified(nameA, nameB, a, b string) string {
	hunks := Hunks(Lines(a, b), 3)
	if len(hunks) == 0 {
		return ""
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "--- %s\n+++ %s\n", nameA, nameB)
	for _, h := range hunks {
		fmt.Fprintf(&sb, "@@ -%d,%d +%d,%d @@\n", h.OldStart, h.OldLen, h.NewStart, h.NewLen)
		for _, l := range h.Lines {
			line := l.Text
			if !strings.HasSuffix(line, "\n") {
				line += "\n\\ No newline at end of file\n"
			}
			sb.WriteString(string(rune(l.Kind)) + line)
		}
	}
	return sb.String()
}
