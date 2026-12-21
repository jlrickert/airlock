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

func TestSettingsAPI(t *testing.T) {
	e := setup(t)
	var got store.Settings
	e.do("GET", "/settings", nil, http.StatusOK, &got)
	if got.Theme != store.ThemeAirlock || got.Scheme != store.SchemeSystem {
		t.Fatalf("defaults %+v", got)
	}
	e.do("POST", "/credentials", wire.CredentialCreate{Name: "k", Kind: store.CredentialSSHKey, Generate: true}, http.StatusCreated, nil)
	in := store.Settings{Theme: store.ThemeKanagawaDragon, Scheme: store.SchemeDark,
		NewConnection: store.ConnectionDefaults{RunnerMode: store.RunnerEphemeral, User: "deploy", Credential: "k", Tags: []string{"web"}}}
	e.do("PUT", "/settings", in, http.StatusOK, &got)
	if got.Theme != store.ThemeKanagawaDragon || got.NewConnection.RunnerMode != store.RunnerEphemeral {
		t.Fatalf("saved %+v", got)
	}
	e.do("PUT", "/settings", store.Settings{Theme: "neon"}, http.StatusBadRequest, nil)
	e.do("PUT", "/settings", `{"theme":"airlock","color":"red"}`, http.StatusBadRequest, nil)
	e.doAs(e.agent, "GET", "/settings", nil, http.StatusUnauthorized, nil)

	// A create takes the defaults it left out, and not the tags.
	var c store.Connection
	e.do("POST", "/connections", store.Connection{Name: "web-9", Host: "web-9.example.com"}, http.StatusCreated, &c)
	if c.RunnerMode != store.RunnerEphemeral || c.User != "deploy" || c.Credential != "k" || c.Port != 22 || len(c.Tags) != 0 {
		t.Fatalf("created %+v", c)
	}
	e.do("POST", "/connections", store.Connection{Name: "web-8", Host: "web-8.example.com", RunnerMode: store.RunnerKept}, http.StatusCreated, &c)
	if c.RunnerMode != store.RunnerKept {
		t.Fatalf("a given runner mode was replaced: %+v", c)
	}
	var sum wire.ImportSummary
	var hk wire.HostKey
	e.do("POST", "/hostkeys", wire.HostKeyRequest{Host: "web-7.example.com"}, http.StatusOK, &hk)
	e.do("POST", "/connections/import", wire.ConnectionImport{Items: []wire.ConnectionFileItem{
		{Connection: store.Connection{Name: "web-7", Host: "web-7.example.com", HostKey: hk.HostKey}}}}, http.StatusOK, &sum)
	if c, _ := e.st.GetConnection("web-7"); c.RunnerMode != store.RunnerEphemeral || c.User != "deploy" {
		t.Fatalf("imported %+v", c)
	}
}
