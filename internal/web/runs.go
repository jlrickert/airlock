package web

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"sync"
	"time"
)

// Runs from the Run page are kept a while, so the page a run redirects to
// can be shown again by Back or Reload without running anything.
const (
	runTTL      = time.Hour
	runMax      = 50
	runMaxBytes = 16 << 20
)

// runEntry is one press of Run: what was sent and what came back.
type runEntry struct {
	session string
	// output is the full output's ID, when the result has one.
	output           string
	Tool, Connection string
	DryRun           bool
	// Values are the form's fields by parameter name, as typed.
	Values   map[string]string
	Problems []string
	Ran      bool
	IsError  bool
	Result   json.RawMessage
	At       time.Time
}

func (e *runEntry) size() int {
	n := len(e.Result) + len(e.Tool) + len(e.Connection)
	for k, v := range e.Values {
		n += len(k) + len(v)
	}
	for _, p := range e.Problems {
		n += len(p)
	}
	return n
}

// runStore holds runs in memory, each for the session that made it, for
// runTTL; past runMax entries or runMaxBytes the oldest go first.
type runStore struct {
	mu    sync.Mutex
	m     map[string]*runEntry
	order []string
	total int
}

func newRunID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return "run_" + hex.EncodeToString(b)
}

func (rs *runStore) put(e runEntry, now time.Time) string {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if rs.m == nil {
		rs.m = map[string]*runEntry{}
	}
	e.At = now
	if r := parseRunResult(e.Result); r.Full != nil {
		e.output = r.Full.ID
	}
	id := newRunID()
	rs.m[id] = &e
	rs.order = append(rs.order, id)
	rs.total += e.size()
	rs.sweepLocked(now)
	return id
}

// sweepLocked drops expired entries, then the oldest while over a bound,
// always keeping the newest.
func (rs *runStore) sweepLocked(now time.Time) {
	drop := 0
	for drop < len(rs.order)-1 {
		e := rs.m[rs.order[drop]]
		if now.Sub(e.At) < runTTL && len(rs.order)-drop <= runMax && rs.total <= runMaxBytes {
			break
		}
		rs.total -= e.size()
		delete(rs.m, rs.order[drop])
		drop++
	}
	if drop > 0 {
		rs.order = append([]string(nil), rs.order[drop:]...)
	}
}

// get returns the session's run; any other ID is not found.
func (rs *runStore) get(id, session string, now time.Time) (runEntry, bool) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	e, ok := rs.m[id]
	if !ok || e.session != session || now.Sub(e.At) >= runTTL {
		return runEntry{}, false
	}
	return *e, true
}

// hasOutput reports whether one of the session's runs has the full output
// id, and returns that run.
func (rs *runStore) hasOutput(outputID, session string, now time.Time) (runEntry, bool) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	for _, e := range rs.m {
		if e.session != session || now.Sub(e.At) >= runTTL {
			continue
		}
		if e.output != "" && e.output == outputID {
			return *e, true
		}
	}
	return runEntry{}, false
}

// runResult is the gateway's result for one target, as the Run page shows
// it.
type runResult struct {
	OK         bool            `json:"ok"`
	ExitCode   int             `json:"exit_code"`
	Stdout     string          `json:"stdout"`
	Stderr     string          `json:"stderr"`
	Data       json.RawMessage `json:"data"`
	TimedOut   bool            `json:"timed_out"`
	Truncated  bool            `json:"truncated"`
	NextOffset int             `json:"next_offset"`
	DryRun     bool            `json:"dry_run"`
	Error      *struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
	Full *struct {
		ID          string    `json:"id"`
		StdoutBytes int       `json:"stdout_bytes"`
		StderrBytes int       `json:"stderr_bytes"`
		Expires     time.Time `json:"expires"`
	} `json:"full_output"`
}

func parseRunResult(raw json.RawMessage) runResult {
	var r runResult
	_ = json.Unmarshal(raw, &r)
	return r
}
