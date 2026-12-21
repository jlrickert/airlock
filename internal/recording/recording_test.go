package recording

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func clock(t time.Time) func() time.Time { return func() time.Time { return t } }

func TestRecordingFormat(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "recordings")
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	s := &Store{Dir: dir, Now: clock(now)}
	r, err := s.Create(Meta{Who: "sshkey:laptop", Connection: "web-1", Kind: KindShell}, 120, 40, "xterm")
	if err != nil {
		t.Fatal(err)
	}
	if !ValidID(r.Meta.ID) {
		t.Fatalf("id %q", r.Meta.ID)
	}
	_ = r.Input([]byte("ls\r"))
	// "é" split across two writes must come out whole.
	_ = r.Output([]byte("caf\xc3"))
	_ = r.Output([]byte("\xa9\n"))
	_ = r.Resize(100, 30)
	_ = r.Marker("exit 0")
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}

	f, info, err := s.Open(r.Meta.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if info.Connection != "web-1" || info.Who != "sshkey:laptop" || info.Size == 0 {
		t.Fatalf("info %+v", info)
	}
	sc := bufio.NewScanner(f)
	sc.Scan()
	var h header
	if err := json.Unmarshal(sc.Bytes(), &h); err != nil || h.Version != 2 || h.Width != 120 || h.Env["TERM"] != "xterm" {
		t.Fatalf("header %s: %v", sc.Bytes(), err)
	}
	var events [][]any
	for sc.Scan() {
		var e []any
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatalf("event %s: %v", sc.Bytes(), err)
		}
		events = append(events, e)
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	want := [][2]string{{"i", "ls\r"}, {"o", "caf"}, {"o", "é\n"}, {"r", "100x30"}, {"m", "exit 0"}}
	if len(events) != len(want) {
		t.Fatalf("events %v", events)
	}
	for i, w := range want {
		if events[i][1] != w[0] || events[i][2] != w[1] {
			t.Fatalf("event %d = %v, want %v", i, events[i], w)
		}
	}

	st, _ := os.Stat(filepath.Join(dir, "2026", "12", "18", r.Meta.ID+".cast"))
	if st == nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("file mode %v", st)
	}
	for _, d := range []string{dir, filepath.Join(dir, "2026"), filepath.Join(dir, "2026", "12", "18")} {
		if st, _ := os.Stat(d); st == nil || st.Mode().Perm() != 0o700 {
			t.Fatalf("%s mode %v", d, st)
		}
	}
}

func TestRecordingFailsClosed(t *testing.T) {
	// The recordings folder can't be made: no recorder, so no session.
	blocker := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := (&Store{Dir: filepath.Join(blocker, "rec")}).Create(Meta{}, 0, 0, ""); err == nil {
		t.Fatal("created a recording under a file")
	}

	s := &Store{Dir: t.TempDir(), Max: 400}
	r, err := s.Create(Meta{Who: "token:a", Connection: "c", Kind: KindExec}, 0, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	var werr error
	for range 20 {
		if werr = r.Output([]byte("0123456789")); werr != nil {
			break
		}
	}
	if !errors.Is(werr, ErrLimit) || !errors.Is(r.Err(), ErrLimit) {
		t.Fatalf("over the limit: %v", werr)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	f, _, err := s.Open(r.Meta.ID)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(f)
	f.Close()
	if !json.Valid(lastLine(b)) || !bytes.Contains(b, []byte("recording limit reached")) {
		t.Fatalf("transcript:\n%s", b)
	}
}

func TestRecordingListAndSweep(t *testing.T) {
	dir := t.TempDir()
	old := time.Now().Add(-100 * 24 * time.Hour)
	s := &Store{Dir: dir, Now: clock(old)}
	r1, _ := s.Create(Meta{Who: "token:a", Connection: "web-1", Kind: KindExec}, 0, 0, "")
	r1.Close()
	p, _ := s.path(r1.Meta.ID)
	_ = os.Chtimes(p, old, old)
	s.Now = time.Now
	r2, _ := s.Create(Meta{Who: "sshkey:laptop", Connection: "web-2", Kind: KindShell}, 0, 0, "")
	r2.Close()

	all, err := s.List(Filter{})
	if err != nil || len(all) != 2 || all[0].ID != r2.Meta.ID {
		t.Fatalf("list %+v %v", all, err)
	}
	if l, _ := s.List(Filter{Connection: "web-1"}); len(l) != 1 || l[0].Kind != KindExec {
		t.Fatalf("by connection %+v", l)
	}
	if l, _ := s.List(Filter{Who: "sshkey:laptop"}); len(l) != 1 {
		t.Fatalf("by who %+v", l)
	}
	if n, err := s.Sweep(); n != 1 || err != nil {
		t.Fatalf("sweep %d %v", n, err)
	}
	if _, err := os.Stat(filepath.Dir(p)); !os.IsNotExist(err) {
		t.Fatalf("empty day folder kept: %v", err)
	}
	if l, _ := s.List(Filter{}); len(l) != 1 {
		t.Fatalf("after sweep %+v", l)
	}
	if _, _, err := s.Open("../../etc/passwd"); err == nil {
		t.Fatal("opened a bad id")
	}
	if l, err := (&Store{Dir: filepath.Join(dir, "none")}).List(Filter{}); err != nil || len(l) != 0 {
		t.Fatalf("missing dir: %v %v", l, err)
	}
}

func lastLine(b []byte) []byte {
	lines := bytes.Split(bytes.TrimSpace(b), []byte("\n"))
	return lines[len(lines)-1]
}
