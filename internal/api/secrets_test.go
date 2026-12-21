package api

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/wire"
)

func TestConnectionSecrets(t *testing.T) {
	e := setup(t)
	const canary = "api-secret-canary-91"
	e.do("POST", "/credentials", wire.CredentialCreate{Name: "k", Kind: store.CredentialSSHKey, Generate: true}, http.StatusCreated, nil)
	e.do("POST", "/connections", store.Connection{Name: "web-1", Host: "web-1.example.com", User: "deploy", Credential: "k"}, http.StatusCreated, nil)

	var raw json.RawMessage
	e.do("PUT", "/connections/web-1/secrets/PGPASSWORD", wire.SecretSet{Value: canary}, http.StatusOK, &raw)
	var c store.Connection
	_ = json.Unmarshal(raw, &c)
	if _, ok := c.Secrets["PGPASSWORD"]; !ok || strings.Contains(string(raw), canary) {
		t.Fatalf("set answered %s", raw)
	}
	// No read of the connection gives the value.
	for _, path := range []string{"/connections/web-1", "/connections", "/connections/web-1/secrets/PGPASSWORD"} {
		req, _ := http.NewRequest("GET", e.srv.URL+wire.Prefix+path, nil)
		req.Header.Set("Authorization", "Bearer "+e.owner)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if strings.Contains(string(b), canary) {
			t.Fatalf("GET %s shows the value: %s", path, b)
		}
	}
	// A PUT of the connection cannot drop or add secrets.
	e.do("PUT", "/connections/web-1", store.Connection{Name: "web-1", Host: "web-1.example.com", User: "deploy", Credential: "k"}, http.StatusOK, &c)
	if _, ok := c.Secrets["PGPASSWORD"]; !ok || len(c.Secrets) != 1 {
		t.Fatalf("update changed secrets: %v", c.Secrets)
	}

	e.do("PUT", "/connections/web-1/secrets/bad-name", wire.SecretSet{Value: "x"}, http.StatusBadRequest, nil)
	e.do("PUT", "/connections/web-1/secrets/EMPTY", wire.SecretSet{}, http.StatusBadRequest, nil)
	e.do("PUT", "/connections/nope/secrets/X", wire.SecretSet{Value: "x"}, http.StatusNotFound, nil)
	e.do("PUT", "/connections/web-1/secrets/X", `{"value":"x","extra":1}`, http.StatusBadRequest, nil)
	e.doAs(e.agent, "PUT", "/connections/web-1/secrets/X", wire.SecretSet{Value: "x"}, http.StatusUnauthorized, nil)

	e.vs.Set(nil)
	e.do("PUT", "/connections/web-1/secrets/X", wire.SecretSet{Value: "x"}, http.StatusServiceUnavailable, nil)
	// Removing needs no open vault.
	e.do("DELETE", "/connections/web-1/secrets/PGPASSWORD", nil, http.StatusNoContent, nil)
	e.do("DELETE", "/connections/web-1/secrets/PGPASSWORD", nil, http.StatusNotFound, nil)
}
