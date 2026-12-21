//go:build linux

package runner

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/jlrickert/airlock/internal/builtin"
	"github.com/jlrickert/airlock/internal/protocol"
	"github.com/jlrickert/airlock/internal/spec"
)

// MaxBuiltinOutput caps what a built-in returns.
const MaxBuiltinOutput = 1 << 20

func berr(code, format string, args ...any) error {
	return &BuiltinError{Code: code, Message: fmt.Sprintf(format, args...)}
}

// RunBuiltin runs one built-in tool against the named roots.
func RunBuiltin(ctx context.Context, name string, vals spec.Values, roots map[string]string) (out string, truncated bool, next int, err error) {
	rootName := vals["root"].Str
	rootPath, ok := roots[rootName]
	if !ok || rootPath == "" {
		return "", false, 0, berr(protocol.CodeUnknownRoot, "unknown root %q", rootName)
	}
	if !path.IsAbs(rootPath) {
		return "", false, 0, berr(protocol.CodeUnknownRoot, "root %q is not configured correctly", rootName)
	}
	rootFD, err := unix.Open(rootPath, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", false, 0, berr(protocol.CodeNotFound, "root %q is not available", rootName)
	}
	defer unix.Close(rootFD)

	rel, err := cleanRel(vals["path"].Str)
	if err != nil {
		return "", false, 0, err
	}
	b := &bx{ctx: ctx, root: rootFD, rel: rel, vals: vals}
	run := map[string]func() (string, bool, error){
		"list_dir": b.listDir, "stat": b.stat, "read_file": b.readFile, "tail_file": b.tailFile,
		"find": b.find, "grep": b.grep, "disk_usage": b.diskUsage, "checksum": b.checksum,
	}[name]
	if run == nil {
		return "", false, 0, berr(protocol.CodeUnknownTool, "unknown built-in %q", name)
	}
	out, truncated, err = run()
	return out, truncated, b.next, err
}

func cleanRel(p string) (string, error) {
	if strings.HasPrefix(p, "/") {
		return "", berr(protocol.CodeInvalidParams, "path must be relative to the root")
	}
	c := path.Clean("/" + p)[1:]
	if c == "" {
		return ".", nil
	}
	return c, nil
}

type bx struct {
	ctx  context.Context
	root int
	rel  string
	vals spec.Values
	// next is where the next page starts when limit cut the results of
	// find or grep; 0 when there is none.
	next int
}

// open resolves rel beneath the root. Symbolic links that stay inside the
// root are followed where the kernel can guarantee that (openat2); on older
// kernels no symbolic link is followed at all.
func (b *bx) open(rel string, flags int) (int, error) {
	how := &unix.OpenHow{
		Flags:   uint64(flags | unix.O_CLOEXEC), //nolint:gosec // open flags are non-negative
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_MAGICLINKS,
	}
	fd, err := unix.Openat2(b.root, rel, how)
	if err == nil {
		return fd, nil
	}
	if !errors.Is(err, unix.ENOSYS) && !errors.Is(err, unix.EPERM) {
		return -1, mapOpenErr(err)
	}
	return b.walkOpen(rel, flags)
}

func (b *bx) walkOpen(rel string, flags int) (int, error) {
	if rel == "." {
		return unix.Openat(b.root, ".", flags|unix.O_CLOEXEC, 0)
	}
	parts := strings.Split(rel, "/")
	dir, err := unix.Dup(b.root)
	if err != nil {
		return -1, err
	}
	for i, part := range parts {
		if part == ".." || part == "" {
			unix.Close(dir)
			return -1, berr(protocol.CodeInvalidParams, "path leaves the root")
		}
		f := unix.O_PATH | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
		if i == len(parts)-1 {
			f = flags | unix.O_NOFOLLOW | unix.O_CLOEXEC
		}
		next, err := unix.Openat(dir, part, f, 0)
		unix.Close(dir)
		if err != nil {
			return -1, mapOpenErr(err)
		}
		dir = next
	}
	return dir, nil
}

func mapOpenErr(err error) error {
	switch {
	case errors.Is(err, unix.ENOENT):
		return berr(protocol.CodeNotFound, "no such file or directory")
	case errors.Is(err, unix.EXDEV), errors.Is(err, unix.ELOOP):
		return berr(protocol.CodeInvalidParams, "path leaves the root or follows a link that is not allowed")
	case errors.Is(err, unix.ENOTDIR):
		return berr(protocol.CodeInvalidParams, "not a directory")
	case errors.Is(err, unix.EACCES), errors.Is(err, unix.EPERM):
		return berr(protocol.CodeNotFound, "permission denied")
	}
	return err
}

type entry struct {
	Name       string `json:"name"`
	Type       string `json:"type"`
	Size       int64  `json:"size"`
	Mode       string `json:"mode"`
	MTime      string `json:"mtime"`
	LinkTarget string `json:"link_target,omitempty"`
}

func typeOf(mode uint32) string {
	switch mode & unix.S_IFMT {
	case unix.S_IFREG:
		return "file"
	case unix.S_IFDIR:
		return "dir"
	case unix.S_IFLNK:
		return "symlink"
	}
	return "other"
}

func entryOf(name string, st *unix.Stat_t) entry {
	return entry{
		Name:  name,
		Type:  typeOf(st.Mode),
		Size:  st.Size,
		Mode:  fmt.Sprintf("%04o", st.Mode&0o7777),
		MTime: time.Unix(st.Mtim.Sec, st.Mtim.Nsec).UTC().Format(time.RFC3339),
	}
}

func jsonOut(v any) (string, bool, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", false, err
	}
	return string(b), false, nil
}

func (b *bx) listDir() (string, bool, error) {
	fd, err := b.open(b.rel, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return "", false, err
	}
	f := os.NewFile(uintptr(fd), "dir")
	defer f.Close()
	limit, offset := int(b.vals["limit"].Int), int(b.vals["offset"].Int)
	names, err := f.Readdirnames(-1)
	if err != nil {
		return "", false, err
	}
	out := struct {
		Entries    []entry `json:"entries"`
		Truncated  bool    `json:"truncated"`
		NextOffset int     `json:"next_offset,omitempty"`
	}{Entries: []entry{}}
	sortStrings(names)
	for i := offset; i < len(names); i++ {
		n := names[i]
		if len(out.Entries) >= limit {
			out.Truncated, out.NextOffset = true, i
			break
		}
		var st unix.Stat_t
		if err := unix.Fstatat(fd, n, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			continue
		}
		e := entryOf(n, &st)
		if e.Type == "symlink" {
			e.LinkTarget = readlinkat(fd, n)
		}
		out.Entries = append(out.Entries, e)
	}
	return jsonOut(out)
}

func readlinkat(dirfd int, name string) string {
	buf := make([]byte, 4096)
	n, err := unix.Readlinkat(dirfd, name, buf)
	if err != nil {
		return ""
	}
	return string(buf[:n])
}

func (b *bx) stat() (string, bool, error) {
	fd, err := b.open(b.rel, unix.O_PATH|unix.O_NOFOLLOW)
	if err != nil {
		return "", false, err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return "", false, err
	}
	e := entryOf(path.Base(b.rel), &st)
	if e.Type == "symlink" {
		e.LinkTarget = readlinkat(fd, "")
	}
	return jsonOut(e)
}

func (b *bx) openFile() (*os.File, *unix.Stat_t, error) {
	fd, err := b.open(b.rel, unix.O_RDONLY)
	if err != nil {
		return nil, nil, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		unix.Close(fd)
		return nil, nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		unix.Close(fd)
		return nil, nil, berr(protocol.CodeInvalidParams, "not a regular file")
	}
	return os.NewFile(uintptr(fd), "file"), &st, nil
}

func (b *bx) readFile() (string, bool, error) {
	f, st, err := b.openFile()
	if err != nil {
		return "", false, err
	}
	defer f.Close()
	off, n := b.vals["offset"].Int, b.vals["length"].Int
	if off >= st.Size {
		return "", false, nil
	}
	buf := make([]byte, n)
	got, err := f.ReadAt(buf, off)
	if err != nil && !errors.Is(err, io.EOF) {
		return "", false, err
	}
	return string(buf[:got]), off+int64(got) < st.Size, nil
}

func (b *bx) tailFile() (string, bool, error) {
	f, st, err := b.openFile()
	if err != nil {
		return "", false, err
	}
	defer f.Close()
	want := int(b.vals["lines"].Int)
	const chunk = 64 << 10
	const maxBack = 4 << 20
	var data []byte
	pos := st.Size
	for pos > 0 && int64(len(data)) < maxBack {
		if err := b.ctx.Err(); err != nil {
			return "", false, err
		}
		size := min(int64(chunk), pos)
		pos -= size
		buf := make([]byte, size)
		if _, err := f.ReadAt(buf, pos); err != nil && !errors.Is(err, io.EOF) {
			return "", false, err
		}
		data = append(buf, data...)
		if bytes.Count(data, []byte("\n")) > want {
			break
		}
	}
	text := strings.TrimSuffix(string(data), "\n")
	lines := strings.Split(text, "\n")
	truncated := false
	if len(lines) > want {
		lines = lines[len(lines)-want:]
	} else if pos > 0 {
		truncated = true
	}
	if text == "" {
		return "", false, nil
	}
	return capOut(strings.Join(lines, "\n")+"\n", truncated)
}

func capOut(s string, truncated bool) (string, bool, error) {
	if len(s) > MaxBuiltinOutput {
		return s[:MaxBuiltinOutput], true, nil
	}
	return s, truncated, nil
}

// walk visits entries beneath the starting directory without following
// symbolic links. fn gets the directory fd, the entry name, its path
// relative to the root, and its stat.
func (b *bx) walk(maxDepth int, fn func(dirfd int, name, rel string, st *unix.Stat_t) (stop bool)) (truncated bool, err error) {
	start, err := b.open(b.rel, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return false, err
	}
	seen := 0
	var visit func(fd int, prefix string, depth int) (bool, error)
	visit = func(fd int, prefix string, depth int) (bool, error) {
		f := os.NewFile(uintptr(fd), "dir")
		names, err := f.Readdirnames(-1)
		if err != nil {
			f.Close()
			return false, nil
		}
		sortStrings(names)
		for _, n := range names {
			if err := b.ctx.Err(); err != nil {
				f.Close()
				return true, err
			}
			seen++
			if seen > builtin.MaxWalkEntries {
				f.Close()
				return true, nil
			}
			var st unix.Stat_t
			if err := unix.Fstatat(fd, n, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
				continue
			}
			rel := n
			if prefix != "." {
				rel = prefix + "/" + n
			}
			if fn(fd, n, rel, &st) {
				f.Close()
				return true, nil
			}
			if st.Mode&unix.S_IFMT == unix.S_IFDIR && depth < maxDepth {
				child, err := unix.Openat(fd, n, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
				if err != nil {
					continue
				}
				if stop, err := visit(child, rel, depth+1); stop || err != nil {
					f.Close()
					return stop, err
				}
			}
		}
		f.Close()
		return false, nil
	}
	return visit(start, b.rel, 1)
}

func (b *bx) find() (string, bool, error) {
	glob := b.vals["name"].Str
	kind := b.vals["type"].Str
	limit, offset := int(b.vals["limit"].Int), int(b.vals["offset"].Int)
	skip := offset
	if glob != "" {
		if _, err := path.Match(glob, ""); err != nil {
			return "", false, berr(protocol.CodeInvalidParams, "invalid name pattern")
		}
	}
	var out []string
	truncated, err := b.walk(int(b.vals["max_depth"].Int), func(_ int, name, rel string, st *unix.Stat_t) bool {
		if kind != "any" && typeOf(st.Mode) != kind {
			return false
		}
		if glob != "" {
			if ok, _ := path.Match(glob, name); !ok {
				return false
			}
		}
		if skip > 0 {
			skip--
			return false
		}
		if len(out) >= limit {
			b.next = offset + len(out)
			return true
		}
		out = append(out, rel)
		return false
	})
	if err != nil {
		return "", false, err
	}
	return b.page(out, offset, truncated)
}

// page joins a page of find or grep results, one per line. If they don't
// fit in MaxBuiltinOutput the page ends at the last whole line that does,
// and next points just after it.
func (b *bx) page(lines []string, offset int, truncated bool) (string, bool, error) {
	var sb strings.Builder
	for i, l := range lines {
		if sb.Len()+len(l)+1 > MaxBuiltinOutput {
			if i == 0 {
				// One line longer than the cap: cut it, as before.
				return capOut(l+"\n", true)
			}
			b.next = offset + i
			return sb.String(), true, nil
		}
		sb.WriteString(l)
		sb.WriteByte('\n')
	}
	return sb.String(), truncated || b.next > 0, nil
}

func (b *bx) grep() (string, bool, error) {
	pat := b.vals["pattern"].Str
	if b.vals["ignore_case"].Bool {
		pat = "(?i)" + pat
	}
	re, err := regexp.Compile(pat)
	if err != nil {
		return "", false, berr(protocol.CodeInvalidParams, "invalid pattern: %v", err)
	}
	glob := b.vals["name"].Str
	limit, offset := int(b.vals["limit"].Int), int(b.vals["offset"].Int)
	skip := offset
	var out []string
	full := false

	scan := func(fd int, rel string) {
		f := os.NewFile(uintptr(fd), rel)
		defer f.Close()
		head := make([]byte, 8192)
		n, _ := f.ReadAt(head, 0)
		if bytes.IndexByte(head[:n], 0) >= 0 {
			return // binary
		}
		sc := bufio.NewScanner(io.LimitReader(f, builtin.MaxGrepFile))
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		line := 0
		for sc.Scan() {
			line++
			if re.Match(sc.Bytes()) {
				if skip > 0 {
					skip--
					continue
				}
				if len(out) >= limit {
					full, b.next = true, offset+len(out)
					return
				}
				text := sc.Text()
				if len(text) > 500 {
					text = text[:500] + "…"
				}
				out = append(out, fmt.Sprintf("%s:%d:%s", rel, line, text))
			}
		}
		_ = sc.Err() // an unreadable or overlong line ends the scan of this file
	}

	// A single file.
	if fd, err := b.open(b.rel, unix.O_RDONLY|unix.O_NOFOLLOW); err == nil {
		var st unix.Stat_t
		if unix.Fstat(fd, &st) == nil && st.Mode&unix.S_IFMT == unix.S_IFREG {
			if st.Size <= builtin.MaxGrepFile {
				scan(fd, b.rel)
			} else {
				unix.Close(fd)
			}
			return b.page(out, offset, full)
		}
		unix.Close(fd)
	}
	truncated, err := b.walk(int(b.vals["max_depth"].Int), func(dirfd int, name, rel string, st *unix.Stat_t) bool {
		if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Size > builtin.MaxGrepFile {
			return false
		}
		if glob != "" {
			if ok, _ := path.Match(glob, name); !ok {
				return false
			}
		}
		fd, err := unix.Openat(dirfd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return false
		}
		scan(fd, rel)
		return full
	})
	if err != nil {
		return "", false, err
	}
	return b.page(out, offset, truncated || full)
}

func (b *bx) diskUsage() (string, bool, error) {
	out := struct {
		Bytes       int64  `json:"bytes"`
		Files       int64  `json:"files"`
		Dirs        int64  `json:"dirs"`
		Truncated   bool   `json:"truncated"`
		FSTotal     uint64 `json:"fs_total"`
		FSFree      uint64 `json:"fs_free"`
		FSAvailable uint64 `json:"fs_available"`
	}{}
	fd, err := b.open(b.rel, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return "", false, err
	}
	var sfs unix.Statfs_t
	if err := unix.Fstatfs(fd, &sfs); err == nil {
		bs := uint64(sfs.Bsize) //nolint:gosec // block size is positive
		out.FSTotal, out.FSFree, out.FSAvailable = sfs.Blocks*bs, sfs.Bfree*bs, sfs.Bavail*bs
	}
	unix.Close(fd)
	truncated, err := b.walk(builtin.MaxDepth*4, func(_ int, _, _ string, st *unix.Stat_t) bool {
		switch st.Mode & unix.S_IFMT {
		case unix.S_IFDIR:
			out.Dirs++
		case unix.S_IFREG:
			out.Files++
			out.Bytes += st.Size
		}
		return false
	})
	if err != nil {
		return "", false, err
	}
	out.Truncated = truncated
	return jsonOut(out)
}

func (b *bx) checksum() (string, bool, error) {
	f, st, err := b.openFile()
	if err != nil {
		return "", false, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, &ctxReader{ctx: b.ctx, r: f}); err != nil {
		return "", false, err
	}
	return jsonOut(map[string]any{"sha256": hex.EncodeToString(h.Sum(nil)), "size": st.Size})
}

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c *ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}
