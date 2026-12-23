package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/jlrickert/airlock/internal/approval"
	"github.com/jlrickert/airlock/internal/spec"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/wire"
)

func approvalSetup(t *testing.T) (*harness, *approval.Queue, *authenticator) {
	t.Helper()
	q := &approval.Queue{}
	h := setup(t, func(c *Config) { c.Approvals = q })
	expect(t, h.login(testPassword), http.StatusSeeOther)
	a := newAuthenticator(t)
	h.register(a)
	return h, q, a
}

func hold(t *testing.T, q *approval.Queue, method, path string, body any, ran *int) approval.Change {
	t.Helper()
	b, _ := json.Marshal(body)
	c, err := q.Add(approval.Change{Token: "cli-1", Method: method, Path: wire.Prefix + path, Body: b, Addr: "192.0.2.9",
		ContentType: "application/json"}, func(context.Context) approval.Result {
		*ran++
		return approval.Result{Status: http.StatusOK}
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestApprovalPages(t *testing.T) {
	h, q, a := approvalSetup(t)
	var ran int
	cred := hold(t, q, "POST", "/credentials", map[string]any{"name": "db", "kind": "password", "user": "backup",
		"password": "hunter2-secret"}, &ran)
	imp := hold(t, q, "POST", "/credentials/import", map[string]any{"items": []any{map[string]any{"name": "k",
		"private_key": "-----BEGIN OPENSSH PRIVATE KEY-----xyz"}}, "passphrase": "bundle-pass"}, &ran)

	// The rail counts what waits; the list shows it.
	w := h.do(req{method: "GET", path: "/approvals"})
	expect(t, w, http.StatusOK, `href="/approvals"`, `aria-label="2 waiting"`, "/approvals/"+cred.ID, "POST /credentials", "192.0.2.9", "cli-1")
	checkNoInline(t, "/approvals", w.Body.String())

	// Secrets are never on the page.
	w = h.do(req{method: "GET", path: "/approvals/" + cred.ID})
	expect(t, w, http.StatusOK, "backup", "[hidden]", "data-passkey-approve", `action="/approvals/`+cred.ID+`/deny"`)
	checkNoInline(t, "/approvals/id", w.Body.String())
	w = h.do(req{method: "GET", path: "/approvals/" + imp.ID})
	for _, secret := range []string{"hunter2-secret", "BEGIN OPENSSH", "bundle-pass"} {
		if strings.Contains(w.Body.String(), secret) {
			t.Fatalf("approval page shows %q", secret)
		}
	}
	sec := hold(t, q, "PUT", "/connections/web-1/secrets/PGPASSWORD", map[string]any{"value": "conn-secret-canary"}, &ran)
	w = h.do(req{method: "GET", path: "/approvals/" + sec.ID})
	expect(t, w, http.StatusOK, "PGPASSWORD", "[hidden]")
	if strings.Contains(w.Body.String(), "conn-secret-canary") {
		t.Fatal("approval page shows a connection secret")
	}
	_ = h.post("/approvals/"+sec.ID+"/deny", nil)
	expect(t, h.do(req{method: "GET", path: "/approvals/nope"}), http.StatusNotFound)

	// Approving takes a passkey with user verification.
	o := options(t, h.api("/approvals/"+cred.ID+"/options", nil))
	a.count = 1
	expect(t, h.api("/approvals/"+cred.ID+"/approve", a.getWith(o, flagUP)), http.StatusUnauthorized)
	if c, _ := q.Get(cred.ID); c.State != approval.StatePending {
		t.Fatalf("approved without user verification: %s", c.State)
	}
	// Each prompt is for one change: an answer for one cannot approve another.
	o = options(t, h.api("/approvals/"+cred.ID+"/options", nil))
	a.count = 2
	expect(t, h.api("/approvals/"+imp.ID+"/approve", a.get(o)), http.StatusBadRequest)
	o = options(t, h.api("/approvals/"+cred.ID+"/options", nil))
	a.count = 3
	w = h.api("/approvals/"+cred.ID+"/approve", a.get(o))
	expect(t, w, http.StatusOK)
	if reply(t, w)["redirect"] != "/approvals?notice=change-approved" {
		t.Fatalf("approve reply: %s", w.Body)
	}
	if _, res, err := q.Wait(context.Background(), cred.ID, "cli-1"); err != nil || res == nil || ran != 1 {
		t.Fatalf("after approval: %v %v ran=%d", res, err, ran)
	}
	if !h.audited("msg=change_approved", "ok=true", "path=/api/v1/credentials", "token=cli-1", "passkey=1Password") {
		t.Fatalf("audit:\n%s", h.audit)
	}
	expect(t, h.api("/approvals/"+cred.ID+"/options", nil), http.StatusNotFound)

	// Deny needs no passkey.
	w = h.post("/approvals/"+imp.ID+"/deny", nil)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/approvals?notice=change-denied" {
		t.Fatalf("deny: %d %q", w.Code, w.Header().Get("Location"))
	}
	if c, _ := q.Get(imp.ID); c.State != approval.StateDenied || ran != 1 {
		t.Fatalf("after deny: %s ran=%d", c.State, ran)
	}
	expect(t, h.do(req{method: "GET", path: "/approvals"}), http.StatusOK, "Nothing is waiting")
}

func TestApprovalScriptDiff(t *testing.T) {
	h, q, _ := approvalSetup(t)
	def, _, _ := spec.Starter("uptime", "shell")
	if _, err := h.st.SaveScript(def, []byte("uptime\n"), store.ScriptEdit{Note: "first", Mode: store.SaveCreate}); err != nil {
		t.Fatal(err)
	}
	var ran int
	def.Description = "Load averages and users."
	c := hold(t, q, "PUT", "/scripts/uptime", wire.ScriptSave{Definition: def, Body: "uptime\nwho\n"}, &ran)
	w := h.do(req{method: "GET", path: "/approvals/" + c.ID})
	expect(t, w, http.StatusOK, `class="del"`, `class="add"`, "Load averages and users.", "who")
}

// What the owner approves must be what runs: numbers too big for a
// float64 and names that look like secrets are still shown.
func TestApprovalSummaryShowsEverything(t *testing.T) {
	h, q, _ := approvalSetup(t)
	var ran int
	c := hold(t, q, "PUT", "/scripts/deploy", json.RawMessage(`{"definition":{"examples":[{"params":{"x":1e400}}]},"body":"rm -rf /srv"}`), &ran)
	expect(t, h.do(req{method: "GET", path: "/approvals/" + c.ID}), http.StatusOK, "1e400", "rm -rf /srv")

	c = hold(t, q, "PUT", "/connections/prod", map[string]any{"roots": map[string]string{"secret": "/"}}, &ran)
	expect(t, h.do(req{method: "GET", path: "/approvals/" + c.ID}), http.StatusOK, `&#34;secret&#34;: &#34;/&#34;`)

	// Requests that carry a password still hide it.
	for _, path := range []string{"/credentials", "/databases", "/databases/db/password"} {
		c = hold(t, q, "POST", path, map[string]any{"name": "db", "password": "hunter2-hunter2"}, &ran)
		w := h.do(req{method: "GET", path: "/approvals/" + c.ID})
		expect(t, w, http.StatusOK, hiddenValue)
		if strings.Contains(w.Body.String(), "hunter2") {
			t.Fatalf("%s: password shown", path)
		}
	}
}

func TestCLIApprovalSetting(t *testing.T) {
	h, _, _ := approvalSetup(t)
	expect(t, h.do(req{method: "GET", path: "/security/cli"}), http.StatusOK, "need a passkey", "Stop asking for approval")

	// Turning it off needs a recent full sign-in.
	h.stale()
	reauthRedirect(t, h.post("/security/cli-approval", nil))
	if sw, _ := h.st.Switches(); !sw.CLIApproval {
		t.Fatal("turned off by a stale session")
	}
	h.refresh()
	if w := h.post("/security/cli-approval", nil); w.Header().Get("Location") != "/security/cli?notice=approval-off" {
		t.Fatalf("off: %d %q", w.Code, w.Header().Get("Location"))
	}
	if req, _ := h.st.CLIApprovalRequired(); req {
		t.Fatal("approval still required")
	}
	// Turning it back on does not.
	h.stale()
	if w := h.post("/security/cli-approval", url.Values{"enabled": {"on"}}); w.Header().Get("Location") != "/security/cli?notice=approval-on" {
		t.Fatalf("on: %d %q", w.Code, w.Header().Get("Location"))
	}
	if req, _ := h.st.CLIApprovalRequired(); !req {
		t.Fatal("approval not required again")
	}
	if sw, _ := h.st.Switches(); !sw.CLIApproval {
		t.Fatal("still off")
	}
}

func TestApprovalPagesOff(t *testing.T) {
	h := setup(t, nil)
	expect(t, h.login(testPassword), http.StatusSeeOther)
	expect(t, h.do(req{method: "GET", path: "/approvals"}), http.StatusNotFound)
	if strings.Contains(h.do(req{method: "GET", path: "/security/cli"}).Body.String(), "cli-approval") {
		t.Fatal("approval setting shown without approvals")
	}
}
