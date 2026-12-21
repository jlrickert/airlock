package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jlrickert/airlock/internal/approval"
	"github.com/jlrickert/airlock/internal/owner"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/wire"
)

// approvalEnv is setup with approval on: a GUI, a queue and a passkey.
func approvalEnv(t *testing.T, webURL string) (*env, *approval.Queue) {
	e := setup(t)
	q := &approval.Queue{}
	srv := httptest.NewServer((&Server{Owner: &owner.Service{Store: e.st, Vault: e.vs, FetchHostKey: nil}, Approvals: q, WebURL: webURL}).Handler())
	t.Cleanup(srv.Close)
	e.srv = srv
	if err := e.st.AddPasskey(store.Passkey{ID: "pk", Name: "laptop", Credential: json.RawMessage(`{}`)}); err != nil {
		t.Fatal(err)
	}
	return e, q
}

func TestApprovalHoldsChanges(t *testing.T) {
	e, q := approvalEnv(t, "https://gui.example.com")

	// Reads go straight through.
	e.do("GET", "/tokens", nil, http.StatusOK, nil)

	var held wire.ApprovalStatus
	e.do("POST", "/tokens", map[string]any{"name": "web"}, http.StatusAccepted, &held)
	a := held.Approval
	if a.ID == "" || a.URL != "https://gui.example.com/approvals/"+a.ID || a.State != approval.StatePending || a.Expires.IsZero() {
		t.Fatalf("held: %+v", held)
	}
	if _, err := e.st.GetToken("web"); err == nil {
		t.Fatal("token created before approval")
	}
	c, ok := q.Get(a.ID)
	if !ok || c.Token != "owner" || c.Method != "POST" || c.Path != wire.Prefix+"/tokens" || !strings.Contains(string(c.Body), `"web"`) {
		t.Fatalf("queued: %+v", c)
	}

	// Waiting answers pending until it is decided.
	var st wire.ApprovalStatus
	e.do("GET", "/approvals/"+a.ID+"?wait=10ms", nil, http.StatusOK, &st)
	if st.Approval.State != approval.StatePending || st.Result != nil {
		t.Fatalf("pending: %+v", st)
	}
	// Another owner credential cannot see it.
	_, other, _ := e.st.CreateToken(store.Token{Name: "other", Kind: store.TokenOwner})
	e.doAs(other, "GET", "/approvals/"+a.ID, nil, http.StatusNotFound, nil)

	if _, err := q.Approve(a.ID); err != nil {
		t.Fatal(err)
	}
	e.do("GET", "/approvals/"+a.ID+"?wait=5s", nil, http.StatusOK, &st)
	if st.Approval.State != approval.StateDone || st.Result == nil || st.Result.Status != http.StatusCreated ||
		!strings.Contains(string(st.Result.Body), `"name": "web"`) || st.Result.ContentType != "application/json" {
		t.Fatalf("done: %+v", st)
	}
	if _, err := e.st.GetToken("web"); err != nil {
		t.Fatalf("token after approval: %v", err)
	}
	e.do("GET", "/approvals/"+a.ID, nil, http.StatusNotFound, nil)

	// Denied changes do nothing.
	e.do("DELETE", "/tokens/web", nil, http.StatusAccepted, &held)
	if _, err := q.Deny(held.Approval.ID); err != nil {
		t.Fatal(err)
	}
	st = wire.ApprovalStatus{}
	e.do("GET", "/approvals/"+held.Approval.ID+"?wait=1s", nil, http.StatusOK, &st)
	if st.Approval.State != approval.StateDenied || st.Result != nil {
		t.Fatalf("denied: %+v", st)
	}
	if _, err := e.st.GetToken("web"); err != nil {
		t.Fatal("denied delete ran")
	}
}

// A held change shows the path its handler reads, not an escaped form.
func TestApprovalShowsDecodedPath(t *testing.T) {
	e, q := approvalEnv(t, "https://gui.example.com")
	var held wire.ApprovalStatus
	e.do("PUT", "/scripts/%64eploy", map[string]any{"body": "x"}, http.StatusAccepted, &held)
	if c, _ := q.Get(held.Approval.ID); c.Path != wire.Prefix+"/scripts/deploy" {
		t.Fatalf("path %q", c.Path)
	}
}

func TestApprovalExemptAndOff(t *testing.T) {
	e, _ := approvalEnv(t, "https://gui.example.com")
	// Nothing an agent can use: validation, host keys, unsealing.
	e.do("POST", "/scripts/validate", scriptJSON, http.StatusOK, nil)
	e.do("POST", "/vault/unlock", map[string]string{"secret": e.secret}, http.StatusOK, nil)
	// Unknown endpoints are not held.
	e.do("POST", "/nothing-here", nil, http.StatusNotFound, nil)
	// Agent tokens are refused before anything is held.
	e.doAs(e.agent, "POST", "/tokens", map[string]any{"name": "x"}, http.StatusUnauthorized, nil)

	// Approval off: changes apply at once.
	if _, err := e.st.SetSwitches(func(sw *store.Switches) { sw.CLIApproval = false }); err != nil {
		t.Fatal(err)
	}
	e.do("POST", "/tokens", map[string]any{"name": "now"}, http.StatusCreated, nil)
	// No passkey: nothing to approve with.
	if _, err := e.st.SetSwitches(func(sw *store.Switches) { sw.CLIApproval = true }); err != nil {
		t.Fatal(err)
	}
	if err := e.st.DeletePasskey("pk"); err != nil {
		t.Fatal(err)
	}
	e.do("POST", "/tokens", map[string]any{"name": "also"}, http.StatusCreated, nil)
}

func TestApprovalWithoutGUI(t *testing.T) {
	e, _ := approvalEnv(t, "")
	var out map[string]wire.Error
	e.do("POST", "/tokens", map[string]any{"name": "web"}, http.StatusServiceUnavailable, &out)
	if out["error"].Code != wire.CodeApprovalUnavailable {
		t.Fatalf("no GUI: %+v", out)
	}
}

func TestApprovalRevokedToken(t *testing.T) {
	e, q := approvalEnv(t, "https://gui.example.com")
	_, tok, _ := e.st.CreateToken(store.Token{Name: "short", Kind: store.TokenOwner})
	var held wire.ApprovalStatus
	e.doAs(tok, "POST", "/tokens", map[string]any{"name": "web"}, http.StatusAccepted, &held)
	if err := e.st.RevokeToken("short"); err != nil {
		t.Fatal(err)
	}
	if _, err := q.Approve(held.Approval.ID); err != nil {
		t.Fatal(err)
	}
	// The token can no longer ask; the change ran into the revocation.
	e.doAs(tok, "GET", "/approvals/"+held.Approval.ID, nil, http.StatusUnauthorized, nil)
	c, _ := q.Get(held.Approval.ID)
	for c.State == approval.StateRunning {
		c, _ = q.Get(held.Approval.ID)
	}
	if _, err := e.st.GetToken("web"); err == nil {
		t.Fatal("change from a revoked token ran")
	}
}
