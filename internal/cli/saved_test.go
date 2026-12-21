package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jlrickert/airlock/internal/store"
)

func TestSavedTokens(t *testing.T) {
	h := newHarness(t)
	_, agent, err := h.st.CreateToken(store.Token{Name: "acme", Kind: store.TokenAgent, Tools: store.Scope{All: true}})
	if err != nil {
		t.Fatal(err)
	}

	// Owner tokens and anything that is not an agent token are refused.
	h.fails("token save acme --token-stdin", h.owner+"\n", ExitUsage, "only agent tokens")
	h.fails("token save acme --token-stdin", "garbage\n", ExitUsage, "only agent tokens")
	h.fails("token save acme --token-stdin --server ftp://x", agent+"\n", ExitUsage, "http(s) URL")
	h.fails("token save Bad --token-stdin", agent+"\n", ExitUsage, "must match")

	h.ok("token save acme --token-stdin --server https://airlock.example.com:8443/", agent+"\n")
	// Without --server it takes the logged-in server.
	h.ok("token save local --token-stdin", agent+"\n")

	dir := filepath.Join(h.config, "airlock", savedFolder)
	for _, p := range []string{dir, filepath.Join(dir, "acme.json")} {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		want := os.FileMode(0o600)
		if fi.IsDir() {
			want = 0o700
		}
		if fi.Mode().Perm() != want {
			t.Errorf("%s: mode %v, want %v", p, fi.Mode().Perm(), want)
		}
	}
	var p SavedToken
	b, _ := os.ReadFile(filepath.Join(dir, "acme.json"))
	if err := json.Unmarshal(b, &p); err != nil || p.Server != "https://airlock.example.com:8443" || p.Token != agent {
		t.Fatalf("stored saved token %+v (%v)", p, err)
	}

	out := h.ok("token saved", "")
	if strings.Contains(out, agent) || !strings.Contains(out, tokenHint(agent)) ||
		!strings.Contains(out, "https://airlock.example.com:8443") || !strings.Contains(out, h.url) {
		t.Fatalf("list:\n%s", out)
	}
	var views []savedView
	if err := json.Unmarshal([]byte(h.ok("token saved --json", "")), &views); err != nil || len(views) != 2 || views[0].Name != "acme" {
		t.Fatalf("list --json: %+v (%v)", views, err)
	}

	h.ok("token forget local", "")
	h.fails("token forget local", "", ExitNotFound, "no token saved")
	if _, err := os.Stat(filepath.Join(dir, "local.json")); !os.IsNotExist(err) {
		t.Fatalf("local.json still there: %v", err)
	}
}

func TestMCPHeaders(t *testing.T) {
	h := newHarness(t)
	_, agent, err := h.st.CreateToken(store.Token{Name: "acme", Kind: store.TokenAgent, Tools: store.Scope{All: true}})
	if err != nil {
		t.Fatal(err)
	}
	h.ok("token save acme --token-stdin --server https://airlock.example.com", agent+"\n")
	want := `{"Authorization":"Bearer ` + agent + `"}` + "\n"

	// Explicit saved token, no project file needed.
	if out := h.ok("mcp headers --token-name acme", ""); out != want {
		t.Fatalf("headers = %q, want %q", out, want)
	}
	h.fails("mcp headers --token-name nobody", "", ExitNotFound, "no token saved")

	// No .airlock.json anywhere up the tree: refuse, never guess.
	project := filepath.Join(h.dir, "work", "acme")
	deep := filepath.Join(project, "src", "pkg")
	if err := os.MkdirAll(deep, 0o700); err != nil {
		t.Fatal(err)
	}
	h.wd = deep
	h.fails("mcp headers", "", ExitError, "no .airlock.json")

	// The nearest file wins, found from a nested folder.
	h.file("work/.airlock.json", `{"url":"https://other.example.com/mcp","token":"other"}`)
	h.file("work/acme/.airlock.json", `{"url":"https://airlock.example.com:443/mcp","token":"acme"}`)
	if code, out, errs := h.run("mcp headers", ""); code != 0 || out != want {
		t.Fatalf("headers from nested dir: exit %d out %q err %q", code, out, errs)
	}

	// Claude Code passes the server URL; it must match too.
	h.env = map[string]string{"CLAUDE_CODE_MCP_SERVER_URL": "https://AIRLOCK.example.com/mcp"}
	if out := h.ok("mcp headers", ""); out != want {
		t.Fatalf("headers with matching server url = %q", out)
	}
	h.env = map[string]string{"CLAUDE_CODE_MCP_SERVER_URL": "https://evil.example.net/mcp"}
	code, out, _ := h.run("mcp headers", "")
	if code != ExitError || out != "" {
		t.Fatalf("mismatched server url: exit %d out %q", code, out)
	}
	h.fails("mcp headers --token-name acme", "", ExitError, "refusing to send its token")
	h.env = nil

	// The project file pointing elsewhere than the saved token is refused.
	h.file("work/acme/.airlock.json", `{"url":"http://airlock.example.com/mcp","token":"acme"}`)
	h.fails("mcp headers", "", ExitError, "refusing to send its token")
	h.file("work/acme/.airlock.json", `{"url":"https://airlock.example.com:8443/mcp","token":"acme"}`)
	h.fails("mcp headers", "", ExitError, "refusing to send its token")

	// Broken or incomplete project files are errors, not a fall-through.
	h.file("work/acme/.airlock.json", `{"token":"acme"}`)
	h.fails("mcp headers", "", ExitError, `needs both "url" and "token"`)
	h.file("work/acme/.airlock.json", `{"url":"https://airlock.example.com","token":"../x"}`)
	h.fails("mcp headers", "", ExitError, "must match")
	h.file("work/acme/.airlock.json", `{`)
	h.fails("mcp headers", "", ExitError, ".airlock.json")
}

func TestTokenCreateSave(t *testing.T) {
	h := newHarness(t)
	out, errs := h.okErr("token create ci --all-tools --save")
	if strings.Contains(out+errs, store.AgentPrefix) {
		t.Fatalf("the secret was printed:\n%s\n%s", out, errs)
	}
	if !strings.Contains(errs, "token ci saved for "+h.url) {
		t.Fatalf("stderr: %s", errs)
	}
	var p SavedToken
	b, err := os.ReadFile(filepath.Join(h.config, "airlock", savedFolder, "ci.json"))
	if err != nil || json.Unmarshal(b, &p) != nil || p.Server != h.url {
		t.Fatalf("saved file: %v %+v", err, p)
	}
	if tok, err := h.st.LookupToken(p.Token); err != nil || tok.Name != "ci" {
		t.Fatalf("the saved secret is not token ci: %v", err)
	}
	// Saving another secret under the same name says so.
	_, other, err := h.st.CreateToken(store.Token{Name: "ci2", Kind: store.TokenAgent, Tools: store.Scope{All: true}})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, errs := h.run("token save ci --token-stdin", other+"\n"); !strings.Contains(errs, "replacing the one saved before") {
		t.Fatalf("no replace notice: %s", errs)
	}
}

func TestTokenSavedCheck(t *testing.T) {
	h, _, secret, _ := agentHarness(t)
	h.ok("token save away --server http://127.0.0.1:1 --token-stdin", secret+"\n")
	check := func() map[string]string {
		t.Helper()
		var views []savedView
		if err := json.Unmarshal([]byte(h.ok("token saved --check --json", "")), &views); err != nil {
			t.Fatal(err)
		}
		got := map[string]string{}
		for _, v := range views {
			got[v.Name] = v.Check
		}
		return got
	}
	if got := check(); got["ops"] != "ok" || got["away"] != "unreachable" {
		t.Fatalf("check = %v", got)
	}
	if out := h.ok("token saved --check", ""); !strings.Contains(out, "CHECK") {
		t.Fatalf("no CHECK column:\n%s", out)
	}
	if err := h.st.RevokeToken("ops"); err != nil {
		t.Fatal(err)
	}
	if got := check(); got["ops"] != "refused" {
		t.Fatalf("check after revoke = %v", got)
	}
}
