package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"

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
