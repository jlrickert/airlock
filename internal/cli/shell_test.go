package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jlrickert/airlock/internal/access"
	"github.com/jlrickert/airlock/internal/api"
	"github.com/jlrickert/airlock/internal/live"
	"github.com/jlrickert/airlock/internal/owner"
	"github.com/jlrickert/airlock/internal/recording"
	"github.com/jlrickert/airlock/internal/shell"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/transport"
	"github.com/jlrickert/airlock/internal/transport/fake"
	"github.com/jlrickert/airlock/internal/wire"
)

// shellServer serves the API and the shell endpoint, with a fake server
// that runs "cat" (copies stdin) and prints "ran: CMD" for anything else.
func shellServer(t *testing.T, h *harness) {
	t.Helper()
	h.ok("credential create key --type ssh_key", "")
	h.ok("connection create web-1 --host 10.0.0.1 --user deploy --credential key --allow-shell --host-key-fingerprint "+h.fp, "")
	h.ok("connection create web-2 --host 10.0.0.2 --user deploy --credential key --host-key-fingerprint "+h.fp, "")
	tr := &fake.Transport{SessionFunc: func(_ context.Context, _ store.Connection, req transport.SessionRequest) (transport.Session, error) {
		return fake.NewSession(func(in io.Reader, out, errOut io.Writer, _ <-chan string) transport.Exit {
			if req.Command == "cat" {
				_, _ = io.Copy(out, in)
				return transport.Exit{}
			}
			fmt.Fprintf(out, "ran: %s pty=%v\n", req.Command, req.PTY != nil)
			fmt.Fprintln(errOut, "warn")
			return transport.Exit{Code: 3}
		}), nil
	}}
	rs := &recording.Store{Dir: filepath.Join(t.TempDir(), "rec")}
	auth := access.New(h.st, nil)
	reg := live.New(live.Config{Store: h.st})
	t.Cleanup(func() { _ = reg.Close(context.Background()) })
	shells := shell.New(shell.Config{Store: h.st, Transport: tr, Recordings: rs, Access: auth, Live: reg})
	apiSrv := &api.Server{Owner: &owner.Service{Store: h.st, Access: auth, Live: reg, Shells: shells, Recordings: rs}}
	mux := http.NewServeMux()
	mux.Handle(wire.Prefix+"/", apiSrv.Handler())
	mux.Handle(wire.ShellPath, shells.Handler())
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	h.ok("login --server "+srv.URL+" --token-stdin", h.owner+"\n")
	h.url = srv.URL
}

func TestShellCommand(t *testing.T) {
	h := newHarness(t)
	shellServer(t, h)
	if out := h.ok("connection show web-1", ""); !strings.Contains(out, "allowed (recorded)") {
		t.Fatalf("show: %s", out)
	}

	code, out, errOut := h.runArgs([]string{"shell", "web-1", "--", "uname", "-a"}, "")
	if code != 3 || out != "ran: uname -a pty=false\n" || errOut != "warn\n" {
		t.Fatalf("exit %d out %q err %q", code, out, errOut)
	}
	if out := h.ok("shell web-1 -- cat", "piped\n"); out != "piped\n" {
		t.Fatalf("cat: %q", out)
	}
	h.fails("shell web-2 -- uname", "", ExitError, "does not allow shells")
	h.fails("shell web-1 uname", "", ExitUsage, "after --")
	h.fails("shell", "", ExitUsage, "connection name")

	// The sessions were recorded; reading one takes an access pass.
	list := h.ok("recording list --connection web-1", "")
	if strings.Count(list, "rec_") != 2 || !strings.Contains(list, "uname -a") {
		t.Fatalf("list:\n%s", list)
	}
	var recs []recording.Info
	if err := json.Unmarshal([]byte(h.ok("recording list --json", "")), &recs); err != nil || len(recs) != 2 {
		t.Fatalf("list --json: %v %+v", err, recs)
	}
	id := recs[len(recs)-1].ID // the oldest: uname
	if out := h.ok("recording show "+id, ""); !strings.Contains(out, "ran: uname -a") || !strings.Contains(out, "[airlock: exit 3; exited]") {
		t.Fatalf("show:\n%s", out)
	}
	file := filepath.Join(h.dir, "rec.cast")
	h.ok("recording show "+id+" --file "+file, "")
	if b, err := os.ReadFile(file); err != nil || !strings.HasPrefix(string(b), `{"version":2`) {
		t.Fatalf("file: %v %.80s", err, b)
	}
	if st, _ := os.Stat(file); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode())
	}
	// The content endpoint refuses without a pass.
	req, _ := http.NewRequest("GET", h.url+wire.Prefix+"/recordings/"+id, nil)
	req.Header.Set("Authorization", "Bearer "+h.owner)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("no pass: HTTP %d", resp.StatusCode)
	}
	h.fails("recording show nope", "", ExitUsage, "recording ID")
}

func TestShellWithSavedToken(t *testing.T) {
	h := newHarness(t)
	shellServer(t, h)
	secret := h.ok("token create agent --connection web-1 --all-tools", "")
	h.ok("token save acme --token-stdin --server "+h.url, secret)
	h.fails("shell web-1 --token-name acme -- uname", "", ExitError, "may not open a shell")
	h.ok("token update agent --shell", "")
	if out := h.ok("token show agent", ""); !strings.Contains(out, "shell:       allowed") {
		t.Fatalf("token show: %s", out)
	}
	code, out, _ := h.runArgs([]string{"shell", "web-1", "--token-name", "acme", "-t", "--", "id"}, "")
	if code != 3 || out != "ran: id pty=true\n" {
		t.Fatalf("exit %d out %q", code, out)
	}
	h.ok("token update agent --shell=false", "")
	h.fails("shell web-1 --token-name acme -- id", "", ExitError, "may not open a shell")
	if list := h.ok("recording list --who agent:agent", ""); strings.Count(list, "rec_") != 1 {
		t.Fatalf("list:\n%s", list)
	}
}
