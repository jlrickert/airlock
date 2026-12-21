package web

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"
)

// TestRunKept covers runs kept for Back and Reload: only the session's own
// run for this tool is shown, the full output is shown in place when small
// and offered for download either way, and the download is the whole of it.
func TestRunKept(t *testing.T) {
	rm := setupRemote(t, true)
	rm.credential("key")
	rm.connection("web-1", newHostKey(t))
	rm.login(testPassword)
	form := url.Values{"connection": {"web-1"}}

	// Reload shows the same result and runs nothing.
	w := rm.post("/run/uptime", form)
	loc := w.Header().Get("Location")
	for range 2 {
		expect(t, rm.do(req{method: "GET", path: loc}), 200, "Result", "What the agent saw")
	}
	if len(rm.tools.calls) != 1 {
		t.Fatalf("%d calls for one Run", len(rm.tools.calls))
	}

	// Another tool's run, another session's, an unknown one, an expired one.
	id := strings.TrimPrefix(loc, "/run/uptime?ran=")
	other := rm.srv.runs.put(runEntry{session: "someone-else", Tool: "uptime", Ran: true, Result: []byte(`{"stdout":"theirs"}`)}, rm.clock.now())
	for _, p := range []string{"/run/read_file?ran=" + id, "/run/uptime?ran=" + other, "/run/uptime?ran=run_nope"} {
		page := expectBody(t, rm.do(req{method: "GET", path: p}), 200, "result is gone; results are kept")
		if strings.Contains(page, "What the agent saw") || strings.Contains(page, "theirs") {
			t.Errorf("%s showed a result", p)
		}
	}
	rm.clock.add(runTTL)
	expect(t, rm.do(req{method: "GET", path: loc}), 200, "result is gone; results are kept")

	// Full output up to fullShowMax is shown whole; the agent's inline part is noted.
	whole := strings.Repeat("line of output\n", 2000)
	expires := rm.clock.now().Add(time.Hour).UTC().Format(time.RFC3339)
	rm.tools.outputs = map[string][2]string{"out_small": {whole, "warn\n"}, "out_big": {strings.Repeat("x", 5<<20), ""}}
	rm.tools.result = fmt.Sprintf(`{"ok":true,"stdout":%q,"truncated":true,"full_output":{"id":"out_small","stdout_bytes":%d,"stderr_bytes":5,"expires":%q}}`,
		whole[:1024], len(whole), expires)
	page := expectBody(t, rm.ran("/run/uptime", form), 200, "Shown in full", "1.0 KiB", "Download stdout", "Download stderr",
		`href="/run/output/out_small?stream=stderr"`, "<h3>stderr</h3>")
	if !strings.Contains(page, strings.Repeat("line of output\n", 2000)) || strings.Contains(page, `state warn">truncated`) {
		t.Error("small full output not shown whole")
	}

	// Big full output is the inline part, with sizes and the download.
	rm.tools.result = fmt.Sprintf(`{"ok":true,"stdout":"xxxx","truncated":true,"full_output":{"id":"out_big","stdout_bytes":%d,"expires":%q}}`, 5<<20, expires)
	page = expectBody(t, rm.ran("/run/uptime", form), 200, "5.0 MiB of stdout", "truncated", `href="/run/output/out_big?stream=stdout"`)
	if strings.Contains(page, "Shown in full") || strings.Contains(page, "Download stderr") {
		t.Error("big full output shown in place, or a stderr link with no stderr")
	}

	// The download is every page of it, as a text attachment, and audited.
	dl := rm.do(req{method: "GET", path: "/run/output/out_big?stream=stdout"})
	if dl.Code != 200 || dl.Body.Len() != 5<<20 || dl.Header().Get("Content-Type") != "text/plain; charset=utf-8" ||
		dl.Header().Get("Content-Disposition") != `attachment; filename="uptime-web-1-stdout.txt"` || dl.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("download: %d, %d bytes, %v", dl.Code, dl.Body.Len(), dl.Header())
	}
	if !rm.audited("msg=output_read") {
		t.Error("download not audited")
	}
	// Only outputs of this session's runs, only the two streams.
	rm.tools.outputs["out_stranger"] = [2]string{"secret", ""}
	for _, p := range []string{"/run/output/out_stranger", "/run/output/out_big?stream=env", "/run/output/out_nope"} {
		expect(t, rm.do(req{method: "GET", path: p}), 404)
	}
	// Gone from the gateway: the page says so and the download is 404.
	delete(rm.tools.outputs, "out_small")
	rm.tools.result = fmt.Sprintf(`{"ok":true,"stdout":"part","truncated":true,"full_output":{"id":"out_small","stdout_bytes":%d,"expires":%q}}`, len(whole), expires)
	expect(t, rm.ran("/run/uptime", form), 200, "The full output has expired")
	expect(t, rm.do(req{method: "GET", path: "/run/output/out_small"}), 404)

	// Structured data and an empty result.
	rm.tools.result = `{"ok":true,"stdout":"","data":{"load":[0.1,0.2]}}`
	expect(t, rm.ran("/run/uptime", form), 200, "<h3>Data</h3>", "&#34;load&#34;: [")
	rm.tools.result = `{"ok":true,"stdout":""}`
	expect(t, rm.ran("/run/uptime", form), 200, "No output.")
}

func TestRunStoreBounds(t *testing.T) {
	var rs runStore
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	var ids []string
	for i := range runMax + 5 {
		ids = append(ids, rs.put(runEntry{session: "s", Tool: "t", Result: json.RawMessage(fmt.Sprintf(`{"n":%d}`, i))}, now))
	}
	if _, ok := rs.get(ids[0], "s", now); ok {
		t.Error("the oldest past runMax is kept")
	}
	if _, ok := rs.get(ids[len(ids)-1], "s", now); !ok || len(rs.m) != runMax {
		t.Errorf("newest missing or %d kept", len(rs.m))
	}
	big := json.RawMessage(`"` + strings.Repeat("x", runMaxBytes/2) + `"`)
	a := rs.put(runEntry{session: "s", Result: big}, now)
	b := rs.put(runEntry{session: "s", Result: big}, now)
	if _, ok := rs.get(a, "s", now); ok {
		t.Error("over runMaxBytes, the older big run is kept")
	}
	if _, ok := rs.get(b, "s", now); !ok || rs.total > runMaxBytes {
		t.Errorf("newest big run missing, or %d bytes held", rs.total)
	}
	if _, ok := rs.get(b, "other", now); ok {
		t.Error("another session read the run")
	}
	if _, ok := rs.get(b, "s", now.Add(runTTL)); ok {
		t.Error("an expired run is kept")
	}
}
