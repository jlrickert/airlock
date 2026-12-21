// Package recording keeps a transcript of every shell and command airlock
// runs for someone, as asciicast v2 files (https://docs.asciinema.org/manual/asciicast/v2/).
//
// Recording fails closed: a session whose transcript can't be created
// does not start, and one whose transcript can't be written (or grows
// past the size limit) is ended by its caller.
package recording

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Kinds of session.
const (
	KindShell      = "shell"       // interactive login shell
	KindExec       = "exec"        // one command
	KindSubsystem  = "subsystem"   // sftp: metadata and byte counts only
	KindRunCommand = "run_command" // an agent's MCP run_command call
)

// ErrLimit means a transcript reached its size limit.
var ErrLimit = errors.New("the session recording reached its size limit")

// Meta describes a session. It is stored in the transcript's header.
type Meta struct {
	ID         string    `json:"id"`
	Who        string    `json:"who"` // kind:name, e.g. token:dev-agent or sshkey:laptop
	Addr       string    `json:"addr,omitempty"`
	Connection string    `json:"connection"`
	Kind       string    `json:"kind"`
	Command    string    `json:"command,omitempty"`
	Started    time.Time `json:"started"`
}

// Info is a transcript in a listing.
type Info struct {
	Meta
	Size int64 `json:"size"`
}

type header struct {
	Version   int               `json:"version"`
	Width     int               `json:"width"`
	Height    int               `json:"height"`
	Timestamp int64             `json:"timestamp"`
	Title     string            `json:"title,omitempty"`
	Env       map[string]string `json:"env,omitempty"`
	Airlock   Meta              `json:"airlock"`
}

// Store writes and finds transcripts under Dir, by day.
type Store struct {
	Dir string
	// Max is the largest a transcript may grow, in bytes (0: 1 GiB).
	Max int64
	// Retention is how long transcripts are kept (0: 90 days).
	Retention time.Duration
	// Now is the clock (default time.Now).
	Now func() time.Time
}

const (
	defaultMax       = 1 << 30
	defaultRetention = 90 * 24 * time.Hour
)

var idRe = regexp.MustCompile(`^rec_(\d{8})T\d{6}_[0-9a-f]{8}$`)

// ValidID reports whether id has the form of a recording ID.
func ValidID(id string) bool { return idRe.MatchString(id) }

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Store) path(id string) (string, bool) {
	m := idRe.FindStringSubmatch(id)
	if m == nil {
		return "", false
	}
	d := m[1]
	return filepath.Join(s.Dir, d[:4], d[4:6], d[6:], id+".cast"), true
}

// Create starts a transcript. Width and height of 0 mean 80x24.
func (s *Store) Create(m Meta, width, height int, term string) (*Recorder, error) {
	now := s.now()
	var b [4]byte
	_, _ = rand.Read(b[:])
	m.ID = "rec_" + now.UTC().Format("20060102T150405") + "_" + hex.EncodeToString(b[:])
	m.Started = now
	p, _ := s.path(m.ID)
	if err := mkdirAll(s.Dir, filepath.Dir(p)); err != nil {
		return nil, fmt.Errorf("recording: %w", err)
	}
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- under Dir, named by the ID made above
	if err != nil {
		return nil, fmt.Errorf("recording: %w", err)
	}
	if width <= 0 || height <= 0 {
		width, height = 80, 24
	}
	h := header{Version: 2, Width: width, Height: height, Timestamp: now.Unix(),
		Title: m.Who + " on " + m.Connection, Airlock: m}
	if term != "" {
		h.Env = map[string]string{"TERM": term}
	}
	r := &Recorder{Meta: m, f: f, start: now, now: s.now, max: s.Max}
	if r.max <= 0 {
		r.max = defaultMax
	}
	line, _ := json.Marshal(h)
	if err := r.write(append(line, '\n')); err != nil {
		f.Close()
		_ = os.Remove(p)
		return nil, err
	}
	return r, nil
}

// mkdirAll makes dir and its parents up to root with mode 0700.
func mkdirAll(root, dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	for d := dir; strings.HasPrefix(d, root) && d != filepath.Dir(d); d = filepath.Dir(d) {
		if err := os.Chmod(d, 0o700); err != nil { // #nosec G302 -- a folder: 0700 keeps others out
			return err
		}
		if d == root {
			break
		}
	}
	return nil
}

// Recorder appends events to one transcript. It is safe for concurrent use.
type Recorder struct {
	Meta Meta

	mu      sync.Mutex
	f       *os.File
	start   time.Time
	now     func() time.Time
	max     int64
	size    int64
	err     error
	pending map[string][]byte // an incomplete UTF-8 sequence per stream
}

func (r *Recorder) write(b []byte) error {
	if r.err != nil {
		return r.err
	}
	if r.size+int64(len(b)) > r.max {
		r.err = ErrLimit
		end, _ := json.Marshal([]any{r.elapsed(), "m", "recording limit reached; the session was ended"})
		_, _ = r.f.Write(append(end, '\n'))
		return r.err
	}
	n, err := r.f.Write(b)
	r.size += int64(n)
	if err != nil {
		r.err = fmt.Errorf("recording: %w", err)
	}
	return r.err
}

func (r *Recorder) elapsed() float64 {
	return float64(r.now().Sub(r.start).Microseconds()) / 1e6
}

func (r *Recorder) event(code string, data string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	line, _ := json.Marshal([]any{r.elapsed(), code, data})
	return r.write(append(line, '\n'))
}

// stream records bytes, holding back a UTF-8 sequence split across calls.
func (r *Recorder) stream(code string, p []byte) error {
	r.mu.Lock()
	if r.pending == nil {
		r.pending = map[string][]byte{}
	}
	b := append(r.pending[code], p...)
	cut := len(b)
	// Hold back at most 3 bytes of an unfinished rune at the end.
	for i := len(b) - 1; i >= 0 && i >= len(b)-3; i-- {
		if utf8.RuneStart(b[i]) {
			if !utf8.FullRune(b[i:]) {
				cut = i
			}
			break
		}
	}
	r.pending[code] = append([]byte(nil), b[cut:]...)
	r.mu.Unlock()
	if cut == 0 {
		return r.Err()
	}
	return r.event(code, string(b[:cut]))
}

// Output records what the session printed.
func (r *Recorder) Output(p []byte) error { return r.stream("o", p) }

// Input records what was typed or sent.
func (r *Recorder) Input(p []byte) error { return r.stream("i", p) }

// Resize records a terminal size change.
func (r *Recorder) Resize(w, h int) error { return r.event("r", fmt.Sprintf("%dx%d", w, h)) }

// Marker records a note, such as the command run or how it ended.
func (r *Recorder) Marker(text string) error { return r.event("m", text) }

// Err returns the first write error, or ErrLimit.
func (r *Recorder) Err() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.err
}

// Size is the transcript's size so far.
func (r *Recorder) Size() int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.size
}

// Close flushes held-back bytes and closes the file.
func (r *Recorder) Close() error {
	r.mu.Lock()
	pend := r.pending
	r.pending = nil
	r.mu.Unlock()
	for _, code := range []string{"o", "i"} {
		if len(pend[code]) > 0 {
			_ = r.event(code, string(pend[code]))
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.f == nil {
		return nil
	}
	err := r.f.Close()
	r.f = nil
	if r.err != nil && !errors.Is(r.err, ErrLimit) {
		return r.err
	}
	return err
}

// Filter selects transcripts in List.
type Filter struct {
	Connection string
	Who        string
	Since      time.Time
	Limit      int
}

// List returns transcripts newest first.
func (s *Store) List(f Filter) ([]Info, error) {
	var out []Info
	err := filepath.WalkDir(s.Dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) && p == s.Dir {
				return filepath.SkipAll
			}
			return err
		}
		if d.IsDir() || !strings.HasSuffix(p, ".cast") || !ValidID(strings.TrimSuffix(d.Name(), ".cast")) {
			return nil
		}
		info, err := readInfo(p)
		if err != nil {
			return nil // a damaged file is skipped, not fatal
		}
		if (f.Connection != "" && info.Connection != f.Connection) || (f.Who != "" && info.Who != f.Who) ||
			(!f.Since.IsZero() && info.Started.Before(f.Since)) {
			return nil
		}
		out = append(out, info)
		return nil
	})
	slices.SortFunc(out, func(a, b Info) int { return b.Started.Compare(a.Started) })
	if f.Limit > 0 && len(out) > f.Limit {
		out = out[:f.Limit]
	}
	return out, err
}

func readInfo(p string) (Info, error) {
	f, err := os.Open(p) // #nosec G304 -- a transcript under Dir, from a listing or a checked ID
	if err != nil {
		return Info{}, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return Info{}, err
	}
	line, err := bufio.NewReader(io.LimitReader(f, 64<<10)).ReadBytes('\n')
	if err != nil {
		return Info{}, err
	}
	var h header
	if err := json.Unmarshal(line, &h); err != nil || h.Version != 2 {
		return Info{}, errors.New("not an asciicast v2 file")
	}
	return Info{Meta: h.Airlock, Size: st.Size()}, nil
}

// Open returns a transcript's file and its details.
func (s *Store) Open(id string) (*os.File, Info, error) {
	p, ok := s.path(id)
	if !ok {
		return nil, Info{}, fs.ErrNotExist
	}
	info, err := readInfo(p)
	if err != nil {
		return nil, Info{}, err
	}
	f, err := os.Open(p) // #nosec G304 -- under Dir; the ID's form was checked by path
	return f, info, err
}

// Sweep deletes transcripts older than the retention and empty day folders.
// It works through a root on Dir, so nothing outside Dir can be reached,
// whatever links appear under it.
func (s *Store) Sweep() (int, error) {
	ret := s.Retention
	if ret <= 0 {
		ret = defaultRetention
	}
	cutoff := s.now().Add(-ret)
	root, err := os.OpenRoot(s.Dir)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer func() { _ = root.Close() }()
	n := 0
	var dirs []string
	err = fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p != "." {
				dirs = append(dirs, p)
			}
			return nil
		}
		if !strings.HasSuffix(p, ".cast") {
			return nil
		}
		if fi, err := d.Info(); err == nil && fi.ModTime().Before(cutoff) {
			if root.Remove(p) == nil {
				n++
			}
		}
		return nil
	})
	// Deepest first, so a month empties after its days.
	slices.Reverse(dirs)
	for _, d := range dirs {
		_ = root.Remove(d) // fails unless empty
	}
	return n, err
}
