package api

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jlrickert/airlock/internal/access"
	"github.com/jlrickert/airlock/internal/approval"
	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/live"
	"github.com/jlrickert/airlock/internal/owner"
	"github.com/jlrickert/airlock/internal/sshkey"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/tunnel"
	"github.com/jlrickert/airlock/internal/wire"
)

// tunnelEnv is setup with tunnel grants on and web-1 listing port 5432.
// With approval, a passkey and a queue hold owner changes.
func tunnelEnv(t *testing.T, withApproval bool) (*env, *Server) {
	e := setup(t)
	k, err := e.vs.Keyring()
	if err != nil {
		t.Fatal(err)
	}
	key, _ := sshkey.Generate("")
	if _, err := e.st.PutCredential(store.Credential{Name: "key", Kind: store.CredentialSSHKey, PublicKey: key.Public}, key.Private, k, false); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.CreateConnection(store.Connection{Name: "web-1", Host: "10.0.0.1", User: "deploy", Credential: "key", TunnelPorts: []int{5432}}); err != nil {
		t.Fatal(err)
	}
	auth := access.New(e.st, nil)
	reg := live.New(live.Config{Store: e.st, Grants: auth.Grants})
	t.Cleanup(func() { _ = reg.Close(context.Background()) })
	svc := tunnel.New(tunnel.Config{Store: e.st, Transport: e.tr, Access: auth, Live: reg, Limits: live.Limits{MaxDuration: time.Hour}})
	s := &Server{Owner: &owner.Service{Store: e.st, Vault: e.vs, Transport: e.tr, Access: auth, Live: reg, Tunnels: svc}}
	if withApproval {
		s.Approvals, s.WebURL = &approval.Queue{}, "https://gui.example.com"
		if err := e.st.AddPasskey(store.Passkey{ID: "pk", Name: "laptop", Credential: json.RawMessage(`{}`)}); err != nil {
			t.Fatal(err)
		}
	}
	e.srv = httptest.NewServer(s.Handler())
	t.Cleanup(e.srv.Close)
	return e, s
}

// held returns the grant with this ID, if it is live.
func held(s *Server, id string) (wire.Grant, bool) {
	for _, g := range s.Owner.Access.Grants.List() {
		if g.ID == id {
			return g, true
		}
	}
	return wire.Grant{}, false
}

func TestTunnelGrants(t *testing.T) {
	e, s := tunnelEnv(t, false)
	var g wire.TunnelGrant
	e.do("POST", "/tunnels", wire.TunnelRequest{Connection: "web-1", Port: 5432}, http.StatusCreated, &g)
	if !strings.HasPrefix(g.Secret, access.GrantPrefix) || g.ID == "" || g.Token != "owner" || g.Connection != "web-1" || g.Port != 5432 {
		t.Fatalf("grant: %+v", g)
	}
	if d := time.Until(g.Expires); d <= 0 || d > time.Hour {
		t.Fatalf("grant expires in %s, want within max_duration", d)
	}
	if _, ok := held(s, g.ID); !ok {
		t.Fatal("grant not held")
	}

	var st wire.TunnelStatus
	e.do("GET", "/tunnels", nil, http.StatusOK, &st)
	if len(st.Grants) != 1 || st.Grants[0].ID != g.ID || st.Limits.MaxDuration != "1h0m0s" || st.Limits.PerConnection != 16 {
		t.Fatalf("status: %+v", st)
	}
	if b, _ := json.Marshal(st); strings.Contains(string(b), g.Secret) {
		t.Fatal("listing shows a grant secret")
	}

	e.do("POST", "/tunnels", wire.TunnelRequest{Connection: "web-1", Port: 22}, http.StatusBadRequest, nil)
	e.do("POST", "/tunnels", wire.TunnelRequest{Connection: "nope", Port: 5432}, http.StatusNotFound, nil)
	e.doAs(e.agent, "POST", "/tunnels", wire.TunnelRequest{Connection: "web-1", Port: 5432}, http.StatusUnauthorized, nil)

	e.do("DELETE", "/tunnels/"+g.ID, nil, http.StatusNoContent, nil)
	e.do("DELETE", "/tunnels/"+g.ID, nil, http.StatusNotFound, nil)
	if _, ok := held(s, g.ID); ok {
		t.Fatal("grant still held")
	}

	// A CLI session's grant ends with the session.
	cli, secret, err := e.st.CreateToken(store.Token{Name: "cli-1", Kind: store.TokenCLI, Expires: time.Now().Add(10 * time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	e.doAs(secret, "POST", "/tunnels", wire.TunnelRequest{Connection: "web-1", Port: 5432}, http.StatusCreated, &g)
	if !g.Expires.Equal(cli.Expires) {
		t.Fatalf("grant expires %s, want the session's %s", g.Expires, cli.Expires)
	}
}

// Opening a tunnel waits for the passkey; ending its grant does not.
func TestTunnelGrantApproval(t *testing.T) {
	e, s := tunnelEnv(t, true)
	var held wire.ApprovalStatus
	e.do("POST", "/tunnels", wire.TunnelRequest{Connection: "web-1", Port: 5432}, http.StatusAccepted, &held)
	if held.Approval.ID == "" || len(s.Owner.Access.Grants.List()) != 0 {
		t.Fatalf("not held: %+v", held)
	}
	owner, _ := e.st.GetToken("owner")
	_, g, err := s.Owner.Access.Grants.Issue(owner, wire.Grant{Connection: "web-1", Port: 5432, Expires: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	e.do("DELETE", "/tunnels/"+g.ID, nil, http.StatusNoContent, nil)
}

func TestTunnelsOff(t *testing.T) {
	e := setup(t)
	e.do("POST", "/tunnels", wire.TunnelRequest{Connection: "web-1", Port: 5432}, http.StatusNotFound, nil)
}

func TestSSHKeysAPI(t *testing.T) {
	e := setup(t)
	line := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGhs3Kp2X7lCDsKkxFHw1dVb9Zl7y7mTn6d7V2r4wJ3m me@laptop"
	var k store.SSHKey
	e.do("POST", "/sshkeys", wire.SSHKeyRequest{Name: "laptop", PublicKey: line}, http.StatusCreated, &k)
	if k.Name != "laptop" || !strings.HasPrefix(k.Fingerprint, "SHA256:") {
		t.Fatalf("key: %+v", k)
	}
	var keys []store.SSHKey
	e.do("GET", "/sshkeys", nil, http.StatusOK, &keys)
	if len(keys) != 1 {
		t.Fatalf("keys: %+v", keys)
	}
	e.do("POST", "/sshkeys", wire.SSHKeyRequest{Name: "bad", PublicKey: "nope"}, http.StatusBadRequest, nil)
	e.doAs(e.agent, "GET", "/sshkeys", nil, http.StatusUnauthorized, nil)
	e.do("DELETE", "/sshkeys/laptop", nil, http.StatusNoContent, nil)
	e.do("DELETE", "/sshkeys/laptop", nil, http.StatusNotFound, nil)

	// Adding a key is an owner change: it waits for the passkey.
	ea, _ := approvalEnv(t, "https://gui.example.com")
	ea.do("POST", "/sshkeys", wire.SSHKeyRequest{Name: "laptop", PublicKey: line}, http.StatusAccepted, nil)
	if keys, _ := ea.st.ListSSHKeys(); len(keys) != 0 {
		t.Fatal("key added before approval")
	}
}

func TestEndTunnel(t *testing.T) {
	// Approval is on: ending a tunnel still needs none.
	e, s := tunnelEnv(t, true)
	e.tr.TunnelFunc = func(context.Context, store.Connection, int) (net.Conn, error) {
		a, b := net.Pipe()
		go func() { _, _ = io.Copy(b, b) }()
		return a, nil
	}
	conn, err := e.st.GetConnection("web-1")
	if err != nil {
		t.Fatal(err)
	}
	// A tunnel an agent's command opened.
	who := access.Principal{Actor: audit.Actor{Kind: access.KindAgent, Name: "laptop", Via: audit.ViaAPI}, Command: "cli_1"}
	tun, err := s.Owner.Tunnels.Open(context.Background(), who, conn, tunnel.Request{Port: 5432})
	if err != nil {
		t.Fatal(err)
	}
	client, server := net.Pipe()
	defer client.Close()
	done := make(chan tunnel.Stats, 1)
	go func() { done <- tun.Serve(server) }()

	var st wire.TunnelStatus
	e.do("GET", "/tunnels", nil, http.StatusOK, &st)
	if len(st.Tunnels) != 1 || st.Tunnels[0].ID != tun.ID() || st.Tunnels[0].Name != "laptop" || st.Tunnels[0].Parent != "cli_1" ||
		st.Open["web-1"] != 1 {
		t.Fatalf("status: %+v", st)
	}
	e.do("DELETE", "/tunnels/open/"+tun.ID(), nil, http.StatusNoContent, nil)
	select {
	case s := <-done:
		if s.Reason != live.ReasonEnded {
			t.Fatalf("reason %q, want %q", s.Reason, live.ReasonEnded)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("tunnel not ended")
	}
	e.do("DELETE", "/tunnels/open/"+tun.ID(), nil, http.StatusNotFound, nil)
	e.do("GET", "/tunnels", nil, http.StatusOK, &st)
	if len(st.Tunnels) != 0 {
		t.Fatalf("still listed: %+v", st.Tunnels)
	}
	e.doAs(e.agent, "DELETE", "/tunnels/open/"+tun.ID(), nil, http.StatusUnauthorized, nil)
}

// Ending a login to the SSH endpoint needs no approval either, and takes
// what is open on it along.
func TestEndSSHLogin(t *testing.T) {
	e, s := tunnelEnv(t, true)
	e.tr.TunnelFunc = func(context.Context, store.Connection, int) (net.Conn, error) {
		a, b := net.Pipe()
		go func() { _, _ = io.Copy(b, b) }()
		return a, nil
	}
	conn, err := e.st.GetConnection("web-1")
	if err != nil {
		t.Fatal(err)
	}
	// A login to the SSH endpoint with one tunnel open on it.
	who := access.Principal{Actor: audit.Actor{Kind: access.KindSSHKey, Name: "laptop", Via: audit.ViaSSH, Login: "ssh_1"}}
	login, _ := s.Owner.Live.Start(live.Login, who, "web-1")
	login.Open("ssh_1", func() any {
		return wire.LoginInfo{ID: "ssh_1", Kind: who.Kind, Name: who.Name, Connection: "web-1", Client: "OpenSSH_9.9"}
	})
	defer login.Close()
	tun, err := s.Owner.Tunnels.Open(context.Background(), who, conn, tunnel.Request{Port: 5432})
	if err != nil {
		t.Fatal(err)
	}
	client, server := net.Pipe()
	defer client.Close()
	done := make(chan tunnel.Stats, 1)
	go func() { done <- tun.Serve(server) }()

	var st wire.TunnelStatus
	e.do("GET", "/tunnels", nil, http.StatusOK, &st)
	if len(st.Tunnels) != 1 || st.Tunnels[0].ID != tun.ID() || st.Tunnels[0].Parent != "ssh_1" {
		t.Fatalf("status: %+v", st)
	}
	var logins wire.SSHLoginStatus
	e.do("GET", "/sshlogins", nil, http.StatusOK, &logins)
	if l := logins.Logins; len(l) != 1 || l[0].ID != "ssh_1" || l[0].Name != "laptop" || l[0].Tunnels != 1 || l[0].Shells != 0 {
		t.Fatalf("logins: %+v", logins)
	}
	e.doAs(e.agent, "DELETE", "/sshlogins/ssh_1", nil, http.StatusUnauthorized, nil)
	e.do("DELETE", "/sshlogins/ssh_nope", nil, http.StatusNotFound, nil)
	e.do("DELETE", "/sshlogins/ssh_1", nil, http.StatusNoContent, nil)
	select {
	case s := <-done:
		if s.Reason != live.ReasonEnded {
			t.Fatalf("reason %q, want %q", s.Reason, live.ReasonEnded)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the login's tunnel was not ended with it")
	}
	if login.Reason() != live.ReasonEnded {
		t.Fatalf("login reason %q", login.Reason())
	}
}

// A grant binds to a named service as it does to a port.
func TestTunnelGrantService(t *testing.T) {
	e, s := tunnelEnv(t, false)
	if _, err := e.st.UpdateConnection("web-1", func(c *store.Connection) error {
		c.Services = map[string]store.Service{"sql": {Port: 6432}, "pg": {Socket: "/run/pg.sock"}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var g wire.TunnelGrant
	e.do("POST", "/tunnels", wire.TunnelRequest{Connection: "web-1", Service: "pg"}, http.StatusCreated, &g)
	if g.Service != "pg" || g.Port != 0 || g.Connection != "web-1" {
		t.Fatalf("grant: %+v", g)
	}
	if got, ok := held(s, g.ID); !ok || got.Service != "pg" {
		t.Fatalf("held grant: %+v %v", got, ok)
	}
	// A port service is also granted by its number.
	var byPort wire.TunnelGrant
	e.do("POST", "/tunnels", wire.TunnelRequest{Connection: "web-1", Port: 6432}, http.StatusCreated, &byPort)
	if byPort.Service != "" || byPort.Port != 6432 {
		t.Fatalf("grant by port: %+v", byPort)
	}
	e.do("POST", "/tunnels", wire.TunnelRequest{Connection: "web-1", Service: "nosuch"}, http.StatusBadRequest, nil)
	e.do("POST", "/tunnels", wire.TunnelRequest{Connection: "web-1", Service: "sql", Port: 6432}, http.StatusBadRequest, nil)
	e.doAs(e.agent, "POST", "/tunnels", wire.TunnelRequest{Connection: "web-1", Service: "sql"}, http.StatusUnauthorized, nil)
}
