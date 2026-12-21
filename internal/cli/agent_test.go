package cli

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/jlrickert/airlock/internal/gateway"
	"github.com/jlrickert/airlock/internal/protocol"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/transport/fake"
)

const agentTailDef = `{"name": "tail_log", "type": "shell", "description": "Last lines of a log.\nSecond line.",
 "params": {"type": "object", "additionalProperties": false, "required": ["log"], "properties": {
   "log": {"type": "string", "enum": ["app", "errors"], "description": "Which log."},
   "lines": {"type": "integer", "minimum": 1, "maximum": 100, "default": 10},
   "follow": {"type": "boolean", "default": false},
   "words": {"type": "array", "items": {"type": "string", "pattern": "^[a-z]+$", "maxLength": 8}, "maxItems": 4}}},
 "args": ["{log}", "{lines}"], "fanout": true, "dry_run": {"args": ["--dry-run"]}, "tags": ["logs"]}`

const agentRestartDef = `{"name": "restart_app", "type": "shell", "description": "Restart the app.",
 "params": {"type": "object", "additionalProperties": false, "properties": {}}, "writes": true}`

// agentHarness is a harness with a real gateway at /mcp, three
// connections, and an agent token "ops" (tag prod, tail_log only).
func agentHarness(t *testing.T) (h *harness, tr *fake.Transport, secret, mcpURL string) {
	t.Helper()
	h = newHarness(t)
	tr = &fake.Transport{RunFunc: func(_ context.Context, c store.Connection, req protocol.Request) (protocol.Response, error) {
		p, _ := json.Marshal(req.Params)
		return protocol.Response{V: protocol.Version, OK: true, RequestID: req.RequestID, Stdout: c.Name + " " + string(p) + "\n"}, nil
	}}
	gw := gateway.New(gateway.Config{Store: h.st, Transport: tr})
	t.Cleanup(gw.Close)
	h.tools.next = gw
	mux := http.NewServeMux()
	mux.Handle("/mcp", gw.Handler())
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	for name, def := range map[string]string{"tail_log": agentTailDef, "restart_app": agentRestartDef} {
		f := filepath.Join(h.dir, name+".json")
		body := filepath.Join(h.dir, name+".sh")
		for path, text := range map[string]string{f: def, body: "echo hi\n"} {
			if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		h.ok("script create "+name+" --type shell --def "+f+" --body "+body, "")
	}
	h.ok("credential create k1 --type ssh_key", "")
	for name, env := range map[string]string{"web-1": "prod", "web-2": "prod", "stage-1": "staging"} {
		h.ok("connection create "+name+" --host "+name+".example.com --user u --credential k1 --tag "+env+" --host-key-fingerprint "+h.fp, "")
	}
	_, secret, err := h.st.CreateToken(store.Token{Name: "ops", Kind: store.TokenAgent, Connections: store.Scope{Tags: []string{"prod"}}, Tools: store.Scope{Names: []string{"tail_log"}}})
	if err != nil {
		t.Fatal(err)
	}
	return h, tr, secret, srv.URL + "/mcp"
}
