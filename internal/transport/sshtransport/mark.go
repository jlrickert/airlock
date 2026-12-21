package sshtransport

import (
	"bytes"
	"io"
)

// sshd runs every command through the account's login shell, whose
// startup files may print first: a banner, a terminal title, a version
// manager's notice. So each command airlock starts prints shellMark on a
// line of its own before its own output, and everything up to and
// including that line is dropped here.

// marked prefixes a constant command with the mark line. "echo X; cmd"
// means the same in sh, bash, zsh, fish and csh.
func marked(cmd string) string { return "echo " + shellMark + "; " + cmd }

// afterMark is what follows the first mark line in b. What the startup
// files printed need not end in a newline (a terminal title escape, a
// prompt). Without the mark, the command never got to run.
func afterMark(b []byte) ([]byte, bool) {
	mark := []byte(shellMark + "\n")
	if i := bytes.Index(b, mark); i >= 0 {
		return b[i+len(mark):], true
	}
	return nil, false
}

// markScan finds the mark in output that arrives in pieces, however the
// pieces are cut.
type markScan struct {
	seen bool
	pre  []byte // the tail of what came before, in case the mark is split
}

// feed takes the next piece and returns what of the output follows the
// mark, once the mark has come.
func (m *markScan) feed(p []byte) ([]byte, bool) {
	if m.seen {
		return p, true
	}
	m.pre = append(m.pre, p...)
	if rest, ok := afterMark(m.pre); ok {
		m.seen, m.pre = true, nil
		return rest, true
	}
	if keep := len(shellMark); len(m.pre) > keep {
		m.pre = append(m.pre[:0], m.pre[len(m.pre)-keep:]...)
	}
	return nil, false
}

// markWriter passes on to w what follows the mark.
type markWriter struct {
	w    io.Writer
	scan markScan
}

func (m *markWriter) Write(p []byte) (int, error) {
	if rest, ok := m.scan.feed(p); ok && len(rest) > 0 {
		if _, err := m.w.Write(rest); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

// markReader reads from r what follows the mark.
type markReader struct {
	r    io.Reader
	scan markScan
	rest []byte // read past the mark and not yet handed on
}

// skip reads up to the mark. An error means r ended before it: io.EOF
// when r simply ended.
func (m *markReader) skip() error {
	buf := make([]byte, 4096)
	for !m.scan.seen {
		n, err := m.r.Read(buf)
		if rest, ok := m.scan.feed(buf[:n]); ok {
			m.rest = rest
			return nil
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (m *markReader) Read(p []byte) (int, error) {
	if err := m.skip(); err != nil {
		return 0, err
	}
	if len(m.rest) > 0 {
		n := copy(p, m.rest)
		m.rest = m.rest[n:]
		return n, nil
	}
	return m.r.Read(p)
}
