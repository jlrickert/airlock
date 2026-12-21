package cli

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jlrickert/airlock/internal/api"
	"github.com/jlrickert/airlock/internal/approval"
	"github.com/jlrickert/airlock/internal/owner"
	"github.com/jlrickert/airlock/internal/store"
)

// approvalServer is an API that holds changes, logged in as the owner.
// decide is called with each change that waits.
func approvalServer(t *testing.T, h *harness, decide func(q *approval.Queue, id string)) {
	t.Helper()
	if err := h.st.AddPasskey(store.Passkey{ID: "pk", Name: "laptop", Credential: json.RawMessage(`{}`)}); err != nil {
		t.Fatal(err)
	}
	q := &approval.Queue{}
	srv := httptest.NewServer((&api.Server{Owner: &owner.Service{Store: h.st, Vault: nil}, Approvals: q, WebURL: "https://gui.example.com"}).Handler())
	t.Cleanup(srv.Close)
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(5 * time.Millisecond):
			}
			for _, c := range q.Pending() {
				decide(q, c.ID)
			}
		}
	}()
	h.ok("login --server "+srv.URL+" --token-stdin", h.owner+"\n")
}

func TestCLIWaitsForApproval(t *testing.T) {
	h := newHarness(t)
	approvalServer(t, h, func(q *approval.Queue, id string) { _, _ = q.Approve(id) })

	code, out, errs := h.run("token create web --all-tools --json", "")
	if code != 0 {
		t.Fatalf("token create: exit %d\n%s", code, errs)
	}
	if !strings.Contains(errs, "Approve it with your passkey at:\n\n  https://gui.example.com/approvals/") {
		t.Fatalf("no approval link:\n%s", errs)
	}
	// The output is the change's own answer.
	var g struct{ Token store.Token }
	if err := json.Unmarshal([]byte(out), &g); err != nil || g.Token.Name != "web" {
		t.Fatalf("output %q: %v", out, err)
	}
	// Reads do not wait.
	if _, _, errs := h.run("token list", ""); strings.Contains(errs, "approval") {
		t.Fatalf("read waited:\n%s", errs)
	}
}

func TestCLIApprovalDenied(t *testing.T) {
	h := newHarness(t)
	approvalServer(t, h, func(q *approval.Queue, id string) { _, _ = q.Deny(id) })
	h.fails("token create web --all-tools", "", ExitDenied, "denied in the browser")
	if _, err := h.st.GetToken("web"); err == nil {
		t.Fatal("denied change applied")
	}
}
