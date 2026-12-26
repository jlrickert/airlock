package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/sshkey"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/transport/fake"
	"github.com/jlrickert/airlock/internal/vault"
	"github.com/jlrickert/airlock/internal/wire"
)

// build wires airlockd without listening, so its parts can be driven
// through the handlers with a fake transport.
func TestBuildWiring(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "airlock.db"))
	if err != nil {
		t.Fatal(err)
	}
	key := vault.GenerateKey()
	h, _, err := vault.Init(vault.ParseSecret([]byte(key)))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.InitVault(h); err != nil {
		t.Fatal(err)
	}
	_, ownerSecret, err := st.CreateToken(store.Token{Name: "owner", Kind: store.TokenOwner})
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	t.Setenv(vault.EnvKey, key)

	hk, _ := sshkey.Generate("")
	pub, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(hk.Public))
	tested := make(chan string, 1)
	tr := &fake.Transport{TestFunc: func(_ context.Context, c store.Connection) (wire.TestReport, error) {
		tested <- c.Name
		return wire.TestReport{Connection: c.Name, RunnerStatus: wire.RunnerCurrent}, nil
	}}
	cfg := &Config{StateDir: dir, LogLevel: "error", API: API{Listen: "127.0.0.1:0"}}
	d, err := build(cfg, Options{Stderr: io.Discard, Transport: tr,
		FetchHostKey: func(context.Context, string, int) (ssh.PublicKey, error) { return pub, nil }})
	if err != nil {
		t.Fatal(err)
	}
	defer d.close()
	if d.vs.Sealed() {
		t.Fatal("the vault did not open from the environment")
	}
	srv := httptest.NewServer(d.api)
	defer srv.Close()

	call := func(method, path string, body any, want int) {
		t.Helper()
		b, _ := json.Marshal(body)
		req, _ := http.NewRequest(method, srv.URL+wire.Prefix+path, bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+ownerSecret)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != want {
			out, _ := io.ReadAll(resp.Body)
			t.Fatalf("%s %s: %d, want %d: %s", method, path, resp.StatusCode, want, out)
		}
	}
	call("POST", "/credentials", wire.CredentialCreate{Name: "db", Kind: store.CredentialPassword, User: "app", Password: "pw"}, http.StatusCreated)
	call("POST", "/connections", store.Connection{Name: "web-1", Host: "web-1.example.com", User: "deploy", Credential: "db"}, http.StatusCreated)
	call("POST", "/connections/web-1/test", nil, http.StatusOK)
	if got := <-tested; got != "web-1" {
		t.Fatalf("tested %q", got)
	}
}

// Behind a trusted proxy, a token's address limit applies to the client the
// proxy names, and the audit log shows that client.
func TestTokenCIDRsBehindProxy(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "airlock.db"))
	if err != nil {
		t.Fatal(err)
	}
	key := vault.GenerateKey()
	h, _, err := vault.Init(vault.ParseSecret([]byte(key)))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.InitVault(h); err != nil {
		t.Fatal(err)
	}
	t.Setenv(vault.EnvKey, key)
	_, agent, err := st.CreateToken(store.Token{Name: "agent", Kind: store.TokenAgent, CIDRs: []string{"10.0.0.0/8"}, Tools: store.Scope{All: true}, Connections: store.Scope{All: true}})
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	d, err := build(&Config{StateDir: dir, LogLevel: "error", API: API{Listen: "127.0.0.1:0", TrustedProxies: []string{"127.0.0.1/32"}}},
		Options{Stderr: io.Discard, Transport: &fake.Transport{}})
	if err != nil {
		t.Fatal(err)
	}
	defer d.close()

	for _, c := range []struct {
		remote, xff, addr string
		ok                bool
	}{
		{"127.0.0.1:5000", "10.1.2.3", "10.1.2.3", true},
		{"127.0.0.1:5000", "198.51.100.7", "198.51.100.7", false},
		{"127.0.0.1:5000", "10.1.2.3, 198.51.100.7", "198.51.100.7", false},
		{"198.51.100.7:5000", "10.1.2.3", "198.51.100.7", false},
	} {
		do := func(method, path string, header map[string]string) int {
			// As a real server on loopback sets it, with the proxy's public Host.
			r := httptest.NewRequest(method, "https://airlock.example.com"+path, nil)
			r = r.WithContext(context.WithValue(r.Context(), http.LocalAddrContextKey, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8443}))
			r.RemoteAddr = c.remote
			r.Header.Set("X-Forwarded-For", c.xff)
			r.Header.Set("Authorization", "Bearer "+agent)
			for k, v := range header {
				r.Header.Set(k, v)
			}
			w := httptest.NewRecorder()
			d.api.ServeHTTP(w, r)
			return w.Code
		}
		if code := do("POST", "/mcp", nil); (code == http.StatusUnauthorized) == c.ok || code == http.StatusForbidden {
			t.Errorf("mcp from %s for %q: %d, want let in = %v", c.remote, c.xff, code, c.ok)
		}
		// A tunnel is refused alike for every reason; the audit log has the
		// address it was asked from.
		if code := do("GET", wire.TunnelPath+"web-1?port=5432", map[string]string{"Connection": "Upgrade", "Upgrade": wire.TunnelProtocol}); code != http.StatusForbidden {
			t.Fatalf("tunnel: %d", code)
		}
		if recs, _ := d.ring.Read(0, audit.Filter{Type: "tunnel"}, 1); len(recs) != 1 || recs[0].Str(audit.KeyAddr) != c.addr {
			t.Errorf("tunnel from %s for %q: audited as %+v, want %s", c.remote, c.xff, recs, c.addr)
		}
	}
}
