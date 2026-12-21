package gateway

import (
	"context"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/builtin"
	"github.com/jlrickert/airlock/internal/live"
	"github.com/jlrickert/airlock/internal/recording"
	"github.com/jlrickert/airlock/internal/shell"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/transport"
	"github.com/jlrickert/airlock/internal/transport/fake"
)

// setupShells is setup with run_command on: web-1 and stage-1 allow
// shells. The fake server prints "ran: CMD" and its own host on stderr
// ("hang" waits for a signal, "drip" prints until it is closed); web-2's
// sessions fail with canaries.
func setupShells(t *testing.T) (*env, *recording.Store) {
	t.Helper()
	rs := &recording.Store{Dir: filepath.Join(t.TempDir(), "rec")}
	e := setupWith(t, func(st *store.Store, cfg *Config) {
		for _, n := range []string{"web-1", "stage-1", "web-2"} {
			if _, err := st.UpdateConnection(n, func(c *store.Connection) error { c.AllowShell = true; return nil }); err != nil {
				t.Fatal(err)
			}
		}
		tr := cfg.Transport.(*fake.Transport)
		tr.SessionFunc = func(_ context.Context, conn store.Connection, req transport.SessionRequest) (transport.Session, error) {
			if conn.Name == "web-2" {
				return nil, fmt.Errorf("%w: dial %s as %s", transport.ErrUnreachable, conn.Host, conn.User)
			}
			return fake.NewSession(func(_ io.Reader, out, errOut io.Writer, sig <-chan string) transport.Exit {
				if req.Command == "hang" {
					return transport.Exit{Code: -1, Signal: <-sig}
				}
				if req.Command == "drip" {
					// Runs until the session is closed under it.
					for {
						if _, err := fmt.Fprintln(out, "tick"); err != nil {
							return transport.Exit{Code: -1}
						}
						time.Sleep(10 * time.Millisecond)
					}
				}
				fmt.Fprintf(out, "ran: %s on %s\n", req.Command, conn.Host)
				fmt.Fprintln(errOut, "note")
				return transport.Exit{Code: 2}
			}), nil
		}
		reg := live.New(live.Config{Store: st})
		t.Cleanup(func() { _ = reg.Close(context.Background()) })
		cfg.Shells = shell.New(shell.Config{Store: st, Transport: tr, Recordings: rs, Live: reg})
	})
	return e, rs
}

func TestRunCommandNeedsBothSwitches(t *testing.T) {
	e, _ := setupShells(t)
	// No shell on the token: no run_command, whatever the connections allow.
	cs := e.connect(e.token(store.Token{Name: "plain", Connections: store.Scope{Names: []string{"web-1"}}, Tools: store.Scope{All: true}}), nil)
	if slices.Contains(toolNames(t, cs), builtin.RunCommand) {
		t.Fatal("run_command listed without the token's shell switch")
	}
	// The tool does not exist for this token at all.
	if _, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: builtin.RunCommand,
		Arguments: map[string]any{"target": "web-1", "command": "id"}}); err == nil {
		t.Fatal("run_command callable without the switch")
	}
	// Shell on the token, but its only connection doesn't allow shells.
	cs = e.connect(e.token(store.Token{Name: "db", Connections: store.Scope{Names: []string{"db-1"}}, Shell: true}), nil)
	if slices.Contains(toolNames(t, cs), builtin.RunCommand) {
		t.Fatal("run_command listed for a connection without allow_shell")
	}
	// Both: listed, for exactly the shell connections it reaches.
	cs = e.connect(e.token(store.Token{Name: "sh", Connections: store.Scope{Tags: []string{"prod"}}, Shell: true}), nil)
	if !slices.Contains(toolNames(t, cs), builtin.RunCommand) {
		t.Fatal("run_command missing")
	}
	_, lt := call(t, cs, builtin.ListTargets, map[string]any{})
	for _, tg := range lt["targets"].([]any) {
		m := tg.(map[string]any)
		has := slices.ContainsFunc(m["tools"].([]any), func(v any) bool { return v == builtin.RunCommand })
		if want := m["name"] == "web-1" || m["name"] == "web-2"; has != want {
			t.Fatalf("list_targets %v", m)
		}
	}
	_, body := call(t, cs, builtin.RunCommand, map[string]any{"target": "stage-1", "command": "id"})
	if errCode(body) != CodeUnknownTarget {
		t.Fatalf("out of scope target: %v", body)
	}
}

func TestRunCommandCall(t *testing.T) {
	e, rs := setupShells(t)
	cs := e.connect(e.token(store.Token{Name: "sh", Connections: store.Scope{Names: []string{"web-1", "web-2"}}, Shell: true}), nil)
	res, body := call(t, cs, builtin.RunCommand, map[string]any{"target": "web-1", "command": "df -h /"})
	if !res.IsError || body["exit_code"] != float64(2) || body["untrusted_content"] != true {
		t.Fatalf("result %v", body)
	}
	// Output goes through the connection's rewrite rules like any tool.
	if out := body["stdout"].(string); out != "ran: df -h / on web-1\n" || body["stderr"] != "note\n" {
		t.Fatalf("stdout %q stderr %q", out, body["stderr"])
	}
	l, _ := rs.List(recording.Filter{Connection: "web-1"})
	if len(l) != 1 || l[0].Kind != recording.KindRunCommand || l[0].Who != "agent:sh" || l[0].Command != "df -h /" {
		t.Fatalf("recordings %+v", l)
	}

	// A failed dial says nothing about the server.
	_, body = call(t, cs, builtin.RunCommand, map[string]any{"target": "web-2", "command": "id"})
	if errCode(body) != CodeTargetUnavailable || strings.Contains(fmt.Sprint(body), "10.0.0.12") {
		t.Fatalf("web-2: %v", body)
	}
	for _, bad := range []map[string]any{
		{"target": "web-1", "command": ""},
		{"target": "web-1", "command": "id", "timeout": "1h"},
		{"target": "web-1", "command": "id", "extra": true},
		{"target": "web-1", "command": "a\x00b"},
	} {
		if _, body := call(t, cs, builtin.RunCommand, bad); errCode(body) != CodeInvalidParams {
			t.Fatalf("%v: %v", bad, body)
		}
	}

	start := time.Now()
	_, body = call(t, cs, builtin.RunCommand, map[string]any{"target": "web-1", "command": "hang", "timeout": "200ms"})
	if body["timed_out"] != true || time.Since(start) > 5*time.Second {
		t.Fatalf("timeout: %v", body)
	}
}

func TestScriptCannotShadowRunCommand(t *testing.T) {
	e := setup(t)
	def := mustDef(t, `{"name":"run_command","type":"shell","description":"x","params":{"type":"object","properties":{}}}`)
	if _, err := e.st.SaveScript(def, []byte("id\n"), store.ScriptEdit{Mode: store.SaveCreate}); err == nil {
		t.Fatal("a script named run_command was saved")
	}
}

// A running command ends when its token stops allowing the caller's
// address, as it does when the token loses shells.
func TestRunCommandEndsWhenAddressIsDisallowed(t *testing.T) {
	e, rs := setupShells(t)
	cs := e.connect(e.token(store.Token{Name: "sh", Connections: store.Scope{Names: []string{"web-1"}}, Shell: true}), nil)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = cs.CallTool(context.Background(), &mcp.CallToolParams{Name: builtin.RunCommand,
			Arguments: map[string]any{"target": "web-1", "command": "drip", "timeout": "1m"}})
	}()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if l, _ := rs.List(recording.Filter{Connection: "web-1"}); len(l) == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the command never started")
		}
		time.Sleep(10 * time.Millisecond)
	}
	// The test's client is on loopback; the token now allows only 10/8.
	if _, err := e.st.UpdateToken("sh", func(tk *store.Token) error { tk.CIDRs = []string{"10.0.0.0/8"}; return nil }); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("the command kept running from an address its token no longer allows")
	}
	recs, _ := e.ring.Read(0, audit.Filter{Tool: builtin.RunCommand}, 0)
	if len(recs) != 1 || recs[0].Attrs["reason"] != shell.ReasonRevoked {
		t.Fatalf("audit: %+v", recs)
	}
}
