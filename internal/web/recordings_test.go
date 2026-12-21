package web

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jlrickert/airlock/internal/access"
	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/live"
	"github.com/jlrickert/airlock/internal/recording"
	"github.com/jlrickert/airlock/internal/shell"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/transport"
	"github.com/jlrickert/airlock/internal/transport/fake"
	"github.com/jlrickert/airlock/internal/vault"
)

func TestRecordingsPage(t *testing.T) {
	// Off: no page, no nav entry.
	h := setup(t, nil)
	h.login(testPassword)
	if w := h.do(req{method: "GET", path: "/"}); strings.Contains(w.Body.String(), `href="/recordings"`) {
		t.Fatal("recordings linked with shells off")
	}
	if w := h.do(req{method: "GET", path: "/recordings"}); w.Code != http.StatusNotFound {
		t.Fatalf("GET /recordings with shells off: %d", w.Code)
	}

	// A shell that prints a line, then waits until it is ended.
	tr := &fake.Transport{SessionFunc: func(context.Context, store.Connection, transport.SessionRequest) (transport.Session, error) {
		return fake.NewSession(func(in io.Reader, out, _ io.Writer, _ <-chan string) transport.Exit {
			_, _ = io.WriteString(out, "hello from web-1\n")
			_, _ = io.Copy(io.Discard, in) // until the session is closed
			return transport.Exit{Signal: "HUP"}
		}), nil
	}}
	rec := &recording.Store{Dir: filepath.Join(t.TempDir(), "recordings")}
	var svc *shell.Service
	h = setup(t, func(c *Config) {
		c.Owner.Live = live.New(live.Config{Store: c.Owner.Store})
		t.Cleanup(func() { _ = c.Owner.Live.Close(context.Background()) })
		svc = shell.New(shell.Config{Store: c.Owner.Store, Transport: tr, Recordings: rec, Live: c.Owner.Live, Audit: c.Owner.Audit,
			Limits: live.Limits{IdleTimeout: 30 * time.Minute, MaxDuration: 2 * time.Hour}})
		c.Owner.Shells, c.Owner.Recordings = svc, rec
	})
	h.login(testPassword)
	expect(t, h.do(req{method: "GET", path: "/recordings"}), 200, `href="/recordings"`, "No shells are open", "No recordings.",
		"each closes after 30m without input or output and 2h at most")
	expect(t, h.do(req{method: "GET", path: "/"}), 200, "Open shells</a></dt><dd>0")

	conn := store.Connection{Name: "web-1", AllowShell: true}
	ss, err := svc.Start(context.Background(), access.Principal{Actor: audit.Actor{Kind: "sshkey", Name: "laptop", Addr: "192.0.2.7"}}, conn,
		transport.SessionRequest{Command: "tail -f /var/log/app.log"}, recording.KindExec)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan shell.Result, 1)
	stdin, typing := io.Pipe() // nothing is typed, and stdin stays open
	t.Cleanup(func() { _ = typing.Close() })
	go func() { done <- ss.Run(stdin, io.Discard, io.Discard) }()

	page := h.do(req{method: "GET", path: "/recordings"})
	expect(t, page, 200, `data-poll="3000"`, `hx-get="/recordings/open"`, "<code>laptop</code>", "192.0.2.7",
		`commandfor="end-`+ss.ID()+`"`, "tail -f /var/log/app.log", `action="/recordings/`+ss.ID()+`/download"`)
	checkNoInline(t, "recordings", page.Body.String())
	expect(t, h.do(req{method: "GET", path: "/"}), 200, "Open shells</a></dt><dd>1")
	open := h.do(req{method: "GET", path: "/recordings/open"})
	expect(t, open, 200, ss.ID(), `name="csrf" value="`+h.csrf()+`"`)
	if strings.Contains(open.Body.String(), "<!doctype html>") {
		t.Fatal("the refresh is a whole page")
	}

	// Filters, and one transcript by ID as the audit page links it.
	expect(t, h.do(req{method: "GET", path: "/recordings?connection=web-2"}), 200, "Nothing matches.")
	expect(t, h.do(req{method: "GET", path: "/recordings?who=sshkey:laptop"}), 200, "tail -f /var/log/app.log")
	expect(t, h.do(req{method: "GET", path: "/recordings?id=" + ss.ID()}), 200, "tail -f /var/log/app.log")
	expect(t, h.do(req{method: "GET", path: "/recordings?id=rec_nope"}), 200, "There is no recording")

	// Ending only takes access away: CSRF, but no fresh sign-in.
	expect(t, h.do(req{method: "POST", path: "/recordings/end", form: url.Values{"id": {ss.ID()}, "csrf": {"nope"}}}), http.StatusForbidden)
	h.stale()
	seeOther(t, h.post("/recordings/end", url.Values{"id": {ss.ID()}}), "/recordings?notice=shell-ended")
	select {
	case res := <-done:
		if res.Reason != live.ReasonEnded {
			t.Fatalf("reason %q", res.Reason)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("session not ended")
	}
	seeOther(t, h.post("/recordings/end", url.Values{"id": {ss.ID()}}), "/recordings?notice=shell-gone")

	// A transcript holds what was typed: downloading needs a fresh sign-in.
	dl := "/recordings/" + ss.ID() + "/download"
	if w := h.post(dl, url.Values{}); w.Code != http.StatusSeeOther || !strings.HasPrefix(w.Header().Get("Location"), "/reauth") {
		t.Fatalf("stale download: %d %q", w.Code, w.Header().Get("Location"))
	}
	h.login(testPassword)
	w := h.post(dl, url.Values{})
	if w.Code != 200 || w.Header().Get("Content-Type") != "application/x-asciicast" ||
		!strings.Contains(w.Header().Get("Content-Disposition"), ss.ID()+".cast") || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("download: %d %v", w.Code, w.Header())
	}
	if body := w.Body.String(); !strings.Contains(body, `"version":2`) || !strings.Contains(body, "hello from web-1") {
		t.Fatalf("transcript %q", body)
	}
	if !h.audited("msg=recording_read", "how=download") {
		t.Fatal("download not audited")
	}
	if w := h.post("/recordings/rec_nope/download", url.Values{}); w.Code != http.StatusNotFound {
		t.Fatalf("unknown download: %d", w.Code)
	}
}

func TestAuditRowLinksRecording(t *testing.T) {
	row := auditRowOf(audit.Record{Type: "shell_close", Attrs: map[string]any{"recording": "rec_20261218T100000_0123abcd", "reason": "exited"}})
	if row.Recording != "rec_20261218T100000_0123abcd" || strings.Contains(row.Other, "recording=") {
		t.Fatalf("row %+v", row)
	}
}

// recHarness is the GUI with shells on: a fake transport whose sessions
// echo what is typed, and transcripts in a temporary folder.
func recHarness(t *testing.T) (*harness, *shell.Service, *recording.Store) {
	t.Helper()
	tr := &fake.Transport{SessionFunc: func(context.Context, store.Connection, transport.SessionRequest) (transport.Session, error) {
		return fake.NewSession(func(in io.Reader, out, _ io.Writer, _ <-chan string) transport.Exit {
			_, _ = io.WriteString(out, "hello from the server\r\n")
			_, _ = io.Copy(out, in) // echo until the session is closed
			return transport.Exit{Signal: "HUP"}
		}), nil
	}}
	rec := &recording.Store{Dir: filepath.Join(t.TempDir(), "recordings")}
	var svc *shell.Service
	h := setup(t, func(c *Config) {
		c.Owner.Live = live.New(live.Config{Store: c.Owner.Store})
		t.Cleanup(func() { _ = c.Owner.Live.Close(context.Background()) })
		svc = shell.New(shell.Config{Store: c.Owner.Store, Transport: tr, Recordings: rec, Live: c.Owner.Live, Audit: c.Owner.Audit,
			Limits: live.Limits{IdleTimeout: 30 * time.Minute, MaxDuration: 2 * time.Hour}})
		c.Owner.Shells, c.Owner.Recordings = svc, rec
	})
	h.login(testPassword)
	return h, svc, rec
}

// transcript writes a finished transcript.
func transcript(t *testing.T, rec *recording.Store, who, conn, kind, cmd string) string {
	t.Helper()
	r, err := rec.Create(recording.Meta{Who: who, Connection: conn, Kind: kind, Command: cmd}, 100, 30, "xterm")
	if err != nil {
		t.Fatal(err)
	}
	_ = r.Output([]byte("$ "))
	_ = r.Input([]byte("hunter2-canary\r"))
	_ = r.Output([]byte("output of " + conn + "\r\n"))
	_ = r.Resize(120, 40)
	_ = r.Marker("exited 0")
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	return r.Meta.ID
}

func TestRecordingFilters(t *testing.T) {
	h, _, rec := recHarness(t)
	hdr, k, err := vault.Init(vault.ParseSecret([]byte(vaultKey)))
	if err != nil {
		t.Fatal(err)
	}
	if err := h.st.InitVault(hdr); err != nil {
		t.Fatal(err)
	}
	if _, err := h.st.PutCredential(store.Credential{Name: "pw", Kind: store.CredentialPassword, User: "deploy"}, []byte("secret"), k, false); err != nil {
		t.Fatal(err)
	}
	for _, c := range []store.Connection{
		{Name: "web-1", Host: "web-1", User: "deploy", Credential: "pw", Tags: []string{"dev", "web"}},
		{Name: "web-2", Host: "web-2", User: "deploy", Credential: "pw", Tags: []string{"web"}},
	} {
		if _, err := h.st.CreateConnection(c); err != nil {
			t.Fatal(err)
		}
	}
	transcript(t, rec, "sshkey:laptop", "web-1", recording.KindShell, "")
	transcript(t, rec, "agent:ci", "web-2", recording.KindRunCommand, "uptime")
	transcript(t, rec, "owner:cli", "gone-1", recording.KindExec, "df -h")

	// The choices: connections (one only a transcript names), who, tags.
	w := h.do(req{method: "GET", path: "/recordings"})
	expect(t, w, 200, `<option value="gone-1">gone-1</option>`, `<option value="web-1">web-1</option>`, `<option value="web-2">web-2</option>`,
		`<option value="agent:ci">agent:ci</option>`, `<option value="owner:cli">owner:cli</option>`, `<option value="sshkey:laptop">sshkey:laptop</option>`,
		`<option value="dev">dev</option>`, `<option value="web">web</option>`, `<option value="run_command">run_command</option>`,
		`<span class="count" role="status">3</span>`)
	checkNoInline(t, "/recordings", w.Body.String())

	shows := func(query string, want ...string) {
		t.Helper()
		body := h.do(req{method: "GET", path: "/recordings" + query}).Body.String()
		for _, c := range []string{"web-1", "web-2", "gone-1"} {
			in := strings.Contains(body, `<td data-label="Connection"><code>`+c+`</code>`)
			if in != slices.Contains(want, c) {
				t.Errorf("%s: %s listed %v", query, c, in)
			}
		}
	}
	shows("", "web-1", "web-2", "gone-1")
	shows("?connection=gone-1", "gone-1")
	shows("?who=agent:ci", "web-2")
	shows("?kind=exec", "gone-1")
	shows("?kind=bogus", "web-1", "web-2", "gone-1")
	shows("?tag=web", "web-1", "web-2")
	shows("?tag=web&tag=dev", "web-1")
	shows("?tag=nope")
	// The filters in force, each a link without it; the chosen tag leaves
	// the select and stays as a hidden input.
	expect(t, h.do(req{method: "GET", path: "/recordings?tag=web&tag=dev&who=sshkey:laptop"}), 200,
		`href="/recordings?tag=dev&amp;who=sshkey%3Alaptop">tag: web`, `href="/recordings?tag=web&amp;tag=dev">who: sshkey:laptop`,
		`<input type="hidden" name="tag" value="web">`, `<option value="sshkey:laptop" selected>sshkey:laptop</option>`, "1 of 3", "Clear all")

	// Each filter swaps the tag picker too, so a second pick adds to the first.
	for _, path := range []string{"/recordings?tag=web", "/connections?tag=web", "/scripts?tag=web"} {
		tagsSwapped(t, path, h.do(req{method: "GET", path: path}).Body.String())
	}
}

// tagsSwapped checks that a filter form brings back its tag picker, with the
// chosen tags as hidden inputs inside it, on every filter it makes.
func tagsSwapped(t *testing.T, path, body string) {
	t.Helper()
	if !strings.Contains(body, `hx-select-oob="#f-tags:outerMorph"`) {
		t.Errorf("%s: the form does not swap #f-tags", path)
	}
	in := regexp.MustCompile(`(?s)<div id="f-tags" class="filter-tags">.*?<input type="hidden" name="tag" value="web">\s*</div>\s*<div class="field">`)
	if !in.MatchString(body) {
		t.Errorf("%s: the chosen tag is not inside #f-tags", path)
	}
}

func TestRecordingViewer(t *testing.T) {
	h, _, rec := recHarness(t)
	id := transcript(t, rec, "sshkey:laptop", "web-1", recording.KindShell, "")

	w := h.do(req{method: "GET", path: "/recordings/" + id})
	expect(t, w, 200, "<code>sshkey:laptop</code> on <code>web-1</code>", `data-term-stream="/recordings/`+id+`/stream"`,
		`<script src="/static/term.js" type="module"></script>`, `href="/static/vendor/xterm.css"`, `id="term-state" role="status">ended`,
		`action="/recordings/`+id+`/download"`)
	checkNoInline(t, "viewer", w.Body.String())
	// The page's own files are served, and the license beside them is not.
	for path, ctype := range map[string]string{"/static/term.js": "text/javascript", "/static/vendor/xterm.mjs": "text/javascript", "/static/vendor/xterm.css": "text/css"} {
		if w := h.do(req{method: "GET", path: path}); w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), ctype) {
			t.Errorf("%s: %d %q", path, w.Code, w.Header().Get("Content-Type"))
		}
	}
	if w := h.do(req{method: "GET", path: "/static/vendor/xterm.LICENSE"}); w.Code != http.StatusNotFound {
		t.Errorf("license served: %d", w.Code)
	}
	if csp := w.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "style-src 'self' 'unsafe-inline'") || !strings.Contains(csp, "script-src 'self';") {
		t.Errorf("viewer CSP %q", csp)
	}
	if csp := h.do(req{method: "GET", path: "/recordings"}).Header().Get("Content-Security-Policy"); strings.Contains(csp, "unsafe-inline") {
		t.Errorf("the list allows inline styles: %q", csp)
	}
	if !h.audited("msg=recording_read", "how=view") {
		t.Error("viewing not audited")
	}
	expect(t, h.do(req{method: "GET", path: "/recordings?id=" + id}), 200, `href="/recordings/`+id+`">View</a>`)

	for _, path := range []string{"/recordings/rec_nope", "/recordings/rec_20261218T100000_0123abcd", "/recordings/rec_nope/stream"} {
		if w := h.do(req{method: "GET", path: path}); w.Code != http.StatusNotFound {
			t.Errorf("%s: %d", path, w.Code)
		}
	}

	// What was printed may be secret: a stale sign-in signs in again first.
	h.stale()
	for _, path := range []string{"/recordings/" + id, "/recordings/" + id + "/stream"} {
		if w := h.do(req{method: "GET", path: path}); w.Code != http.StatusSeeOther || !strings.HasPrefix(w.Header().Get("Location"), "/reauth") {
			t.Errorf("stale %s: %d %q", path, w.Code, w.Header().Get("Location"))
		}
	}
}

func TestRecordingStream(t *testing.T) {
	h, svc, rec := recHarness(t)

	// A finished transcript: all of it at once, then end; never what was typed.
	id := transcript(t, rec, "sshkey:laptop", "web-1", recording.KindShell, "")
	w := h.do(req{method: "GET", path: "/recordings/" + id + "/stream"})
	body := w.Body.String()
	if w.Code != 200 || w.Header().Get("Content-Type") != "text/event-stream" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("stream: %d %v", w.Code, w.Header())
	}
	want := "event: start\ndata: {\"cols\":100,\"rows\":30,\"tty\":true}\n\n" +
		"event: o\ndata: \"$ \"\n\n" +
		"event: o\ndata: \"output of web-1\\r\\n\"\n\n" +
		"event: r\ndata: {\"cols\":120,\"rows\":40}\n\n" +
		"event: m\ndata: \"exited 0\"\n\n" +
		"event: end\ndata: {}\n\n"
	if body != want {
		t.Fatalf("stream:\n%q\nwant\n%q", body, want)
	}
	if strings.Contains(body, "hunter2") {
		t.Fatal("the stream sent what was typed")
	}

	// An open session: what it prints later arrives, then end once ended.
	ss, err := svc.Start(context.Background(), access.Principal{Actor: audit.Actor{Kind: "sshkey", Name: "laptop"}}, store.Connection{Name: "web-1", AllowShell: true},
		transport.SessionRequest{}, recording.KindShell)
	if err != nil {
		t.Fatal(err)
	}
	stdin, typing := io.Pipe()
	t.Cleanup(func() { _ = typing.Close() })
	go func() { ss.Run(stdin, io.Discard, io.Discard) }()
	expect(t, h.do(req{method: "GET", path: "/recordings/" + ss.ID()}), 200, `id="term-state" role="status">live`,
		`commandfor="end-`+ss.ID()+`"`)

	got := make(chan string, 1)
	go func() { got <- h.do(req{method: "GET", path: "/recordings/" + ss.ID() + "/stream"}).Body.String() }()
	time.Sleep(3 * streamPoll)
	if _, err := io.WriteString(typing, "printed later\r\n"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(3 * streamPoll)
	select {
	case b := <-got:
		t.Fatalf("the stream ended with the session open:\n%s", b)
	default:
	}
	ss.End(live.ReasonEnded)
	select {
	case b := <-got:
		if !strings.Contains(b, `"hello from the server\r\n"`) || !strings.Contains(b, "printed later") || !strings.HasSuffix(b, "event: end\ndata: {}\n\n") {
			t.Fatalf("live stream:\n%s", b)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the stream did not end with the session")
	}
}
