package cli

import (
	"context"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jlrickert/airlock/internal/access"
	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/tunnel"
	"github.com/jlrickert/airlock/internal/wire"
)

// complete runs the shell's hidden __complete command and returns the
// candidates and the directive line.
func (h *harness) complete(args ...string) ([]string, string) {
	h.t.Helper()
	code, out, errOut := h.runArgs(append([]string{"__complete"}, args...), "")
	if code != 0 {
		h.t.Fatalf("__complete %q: exit %d: %s", args, code, errOut)
	}
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	return lines[:len(lines)-1], lines[len(lines)-1]
}

func (h *harness) wantComplete(want []string, args ...string) {
	h.t.Helper()
	got, dir := h.complete(args...)
	if !slices.Equal(got, want) || dir != ":4" {
		h.t.Fatalf("complete %q = %q %s, want %q :4", args, got, dir, want)
	}
}

func TestCompleteNames(t *testing.T) {
	h := newHarness(t)
	h.ok("script create uptime --def "+h.file("d.json", uptimeDef)+" --body "+h.file("b.sh", "uptime\n"), "")
	h.ok("credential create web-key --type ssh_key", "")
	for _, n := range []string{"web-1", "web-2"} {
		h.ok("connection create "+n+" --host "+n+".example.com --user deploy --credential web-key --host-key-fingerprint "+h.fp, "")
	}

	h.wantComplete([]string{"web-1", "web-2"}, "connection", "show", "")
	h.wantComplete([]string{"web-2"}, "connection", "update", "web-2")
	h.wantComplete(nil, "connection", "show", "web-1", "") // one positional only
	h.wantComplete(nil, "connection", "create", "")        // a new name
	h.wantComplete([]string{"web-key"}, "credential", "delete", "")
	h.wantComplete([]string{"uptime"}, "script", "history", "")
	h.wantComplete([]string{"owner"}, "token", "show", "")
	h.wantComplete([]string{"read_file"}, "builtin", "show", "read_f")
	h.wantComplete([]string{"uptime"}, "tool", "run", "u")
	h.wantComplete(nil, "status", "")

	h.wantComplete([]string{"web-1", "web-2"}, "tool", "run", "uptime", "--connection", "")
	h.wantComplete([]string{"web-key"}, "connection", "update", "web-1", "--credential", "")
	h.wantComplete([]string{"uptime"}, "token", "create", "x", "--tool", "u")
	h.wantComplete([]string{"ephemeral", "kept", "none"}, "connection", "create", "x", "--runner-mode", "")
	got, _ := h.complete("script", "create", "x", "--type", "")
	if !slices.Contains(got, "shell") || !slices.Contains(got, "custom") {
		t.Fatalf("--type: %q", got)
	}
	if _, dir := h.complete("script", "create", "x", "--def", ""); dir != ":0" {
		t.Fatalf("--def keeps file completion, got %s", dir)
	}
	h.wantComplete(nil, "mcp", "headers", "--token-name", "") // no saved tokens yet
}

func TestCompleteSavedTokens(t *testing.T) {
	h := newHarness(t)
	h.ok("token save acme --token-stdin --server https://airlock.example.com", "alk_agent_secret\n")
	h.wantComplete([]string{"acme"}, "token", "forget", "")
	h.wantComplete([]string{"acme"}, "mcp", "headers", "--token-name", "a")
}

func TestCompleteTunnels(t *testing.T) {
	h := newHarness(t)
	svc, port := tunnelServer(t, h, nil)
	conn, err := h.st.GetConnection("web-1")
	if err != nil {
		t.Fatal(err)
	}
	tun, err := svc.Open(context.Background(), access.Principal{Actor: audit.Actor{Kind: access.KindSSHKey, Name: "laptop"}}, conn, tunnel.Request{Port: port})
	if err != nil {
		t.Fatal(err)
	}
	client, server := net.Pipe()
	defer client.Close()
	go tun.Serve(server)
	owner, _ := h.st.GetToken("owner")
	_, g, err := svc.Grants.Issue(owner, wire.Grant{Connection: "web-1", Port: port, Expires: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	// cobra also offers the required --port flag here
	if got, _ := h.complete("tunnel", "open", ""); !slices.Contains(got, "web-1") {
		t.Fatalf("tunnel open: %q", got)
	}
	h.wantComplete([]string{tun.ID()}, "tunnel", "end", "")
	h.wantComplete([]string{g.ID}, "tunnel", "revoke", "")
}

// Completion must stay quiet when the CLI can't reach a server.
func TestCompleteLoggedOut(t *testing.T) {
	h := newHarness(t)
	h.ok("logout", "")
	code, out, errOut := h.runArgs([]string{"__complete", "connection", "show", ""}, "")
	if code != 0 || out != ":4\n" || strings.Contains(errOut, "logged in") {
		t.Fatalf("exit %d out %q err %q", code, out, errOut)
	}
	h.wantComplete([]string{"none"}, "connection", "create", "x", "--runner-mode", "n")
}

func TestCompletionScript(t *testing.T) {
	h := newHarness(t)
	for _, sh := range []string{"bash", "zsh", "fish"} {
		if out := h.ok("completion "+sh, ""); !strings.Contains(out, "__complete") {
			t.Fatalf("completion %s: %.200s", sh, out)
		}
	}
	if out := h.ok("completion", ""); !strings.Contains(out, "bash") {
		t.Fatalf("completion alone: %s", out)
	}
}
