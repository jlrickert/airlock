package web

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jlrickert/airlock/internal/access"
	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/live"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/transport/fake"
	"github.com/jlrickert/airlock/internal/tunnel"
	"github.com/jlrickert/airlock/internal/wire"
)

// tunnelParts are what the Tunnels page reads: the registry of what is
// open, the owner's grants, and the tunnel service for its limits.
type tunnelParts struct {
	svc  *tunnel.Service
	live *live.Registry
	auth *access.Authority
}

func (p tunnelParts) config(c *Config) {
	c.Owner.Tunnels, c.Owner.Live, c.Owner.Access = p.svc, p.live, p.auth
}

// principal is a principal as the SSH endpoint or the tunnel endpoint makes it.
func principal(kind, name, addr, via, parent string) access.Principal {
	p := access.Principal{Actor: audit.Actor{Kind: kind, Name: name, Addr: addr, Via: via}}
	if via == audit.ViaSSH {
		p.Login = parent
	} else {
		p.Command = parent
	}
	return p
}

// login lists a login to the SSH endpoint.
func (p tunnelParts) login(t *testing.T, w access.Principal, connection, client string, since time.Time) *live.Session {
	t.Helper()
	s, ok := p.live.Start(live.Login, w, connection)
	if !ok {
		t.Fatal("no slot for a login")
	}
	s.Open(w.Login, func() any {
		return wire.LoginInfo{ID: w.Login, Kind: w.Kind, Name: w.Name, Addr: w.Addr, Connection: connection, Client: client, Since: since}
	})
	t.Cleanup(s.Close)
	return s
}

func TestTunnelsPage(t *testing.T) {
	// Off: no page, no nav entry, nothing on the overview.
	h := setup(t, nil)
	h.login(testPassword)
	if w := h.do(req{method: "GET", path: "/"}); strings.Contains(w.Body.String(), `href="/tunnels"`) {
		t.Fatal("tunnels linked with tunnels off")
	}
	if w := h.do(req{method: "GET", path: "/tunnels"}); w.Code != http.StatusNotFound {
		t.Fatalf("GET /tunnels with tunnels off: %d", w.Code)
	}

	tr := &fake.Transport{TunnelFunc: func(context.Context, store.Connection, int) (net.Conn, error) {
		a, b := net.Pipe()
		go func() { _, _ = io.Copy(b, b) }()
		return a, nil
	}}
	newParts := func() tunnelParts {
		p := tunnelParts{auth: access.New(nil, nil)}
		p.live = live.New(live.Config{Grants: p.auth.Grants})
		t.Cleanup(func() { _ = p.live.Close(context.Background()) })
		p.svc = tunnel.New(tunnel.Config{Transport: tr, Access: p.auth, Live: p.live,
			Limits: live.Limits{IdleTimeout: 30 * time.Minute, MaxDuration: 90 * time.Minute}})
		return p
	}

	// Without an SSH endpoint its tab says how to get one.
	parts := newParts()
	h = setup(t, parts.config)
	h.login(testPassword)
	expect(t, h.do(req{method: "GET", path: "/tunnels"}), 200, `href="/tunnels"`, `<a href="/tunnels" id="tab-direct" aria-current="page">Direct`,
		`href="/tunnels/forwarded" id="tab-forwarded"`, `href="/tunnels/ssh" id="tab-ssh"`, `href="/tunnels/about" id="tab-about"`,
		"No direct tunnel is open", "closes after 30m without traffic and 1h30m at most")
	expect(t, h.do(req{method: "GET", path: "/tunnels/ssh"}), 200, `aria-current="page">SSH endpoint`, "The SSH endpoint is not configured", `"ssh_endpoint": {"listen"`)
	about := expectBody(t, h.do(req{method: "GET", path: "/tunnels/about"}), 200, `aria-current="page">About`, "What the words mean", "65535")
	if strings.Contains(about, "data-poll") {
		t.Fatal("the About tab refreshes")
	}
	for _, p := range []string{"/tunnels/direct", "/tunnels/nope"} {
		if w := h.do(req{method: "GET", path: p}); w.Code != http.StatusNotFound {
			t.Errorf("GET %s: %d", p, w.Code)
		}
	}
	seeOther(t, h.post("/tunnels/ssh/end", url.Values{"id": {"ssh_00000000"}, "tab": {"ssh"}}), "/tunnels/ssh?notice=ssh-session-gone")

	// With one: its address, and every login, idle or not.
	parts = newParts()
	svc := parts.svc
	laptop := principal(access.KindSSHKey, "laptop", "192.0.2.7", audit.ViaSSH, "ssh_aaaaaaaa")
	mover := principal(access.KindAgent, "mover", "192.0.2.8", audit.ViaSSH, "ssh_bbbbbbbb")
	laptopLogin := parts.login(t, laptop, "web-1", "OpenSSH_9.9", time.Now().Add(-time.Minute))
	moverLogin := parts.login(t, mover, "web-2", "libssh2_1.11", time.Now())
	// The mover has a shell open on its login.
	sh, _ := parts.live.Start(live.Shell, mover, "web-2")
	sh.Open("rec_1", func() any { return wire.ShellInfo{ID: "rec_1"} })
	t.Cleanup(sh.Close)
	h = setup(t, func(c *Config) {
		parts.config(c)
		c.PublicURL = "https://airlock.example.com:8443"
		c.Owner.SSHEndpoint = &wire.SSHEndpointInfo{Listen: "0.0.0.0:2222", Fingerprint: "SHA256:endpointkey"}
	})
	h.login(testPassword)
	expect(t, h.do(req{method: "GET", path: "/tunnels/ssh"}), 200, "<code>airlock.example.com</code> port <code>2222</code>", "SHA256:endpointkey",
		`ssh -N -L 15432:localhost:5432 -p 2222 CONNECTION@airlock.example.com`, `<span class="state ok">on</span>, accepts keys and certificates`,
		"<code>laptop</code>", "OpenSSH_9.9", "<code>mover</code>", "libssh2_1.11", `href="/recordings?connection=web-2">1</a>`,
		`SSH endpoint <span class="count">2</span>`, `commandfor="end-ssh_aaaaaaaa"`)
	expect(t, h.do(req{method: "GET", path: "/"}), 200, "Open tunnels</a></dt><dd>0")

	open := func(who access.Principal, entry, conn string, port int) (*tunnel.Tunnel, chan tunnel.Stats, net.Conn) {
		t.Helper()
		tun, err := svc.Open(context.Background(), who, store.Connection{Name: conn}, tunnel.Request{Port: port, Entry: entry})
		if err != nil {
			t.Fatal(err)
		}
		client, server := net.Pipe()
		t.Cleanup(func() { client.Close() })
		done := make(chan tunnel.Stats, 1)
		go func() { done <- tun.Serve(server) }()
		return tun, done, client
	}
	// The laptop's login holds one forwarded and one direct tunnel; an
	// agent's CLI forwards from a local port (two connections of one
	// command); the owner's command is direct and shows while idle; an old
	// client says nothing of its entry.
	tun, done, _ := open(laptop, wire.EntryPort, "web-1", 5432)
	ltd, _, _ := open(laptop, wire.EntryStdio, "web-1", 5432)
	agent := principal(access.KindAgent, "ci-db", "192.0.2.9", audit.ViaAPI, "cli_0123456789abcdef")
	a1, _, _ := open(agent, "listen 127.0.0.1:15432", "web-1", 6432)
	a2, _, _ := open(agent, "listen 127.0.0.1:15432", "web-1", 6432)
	old, _, _ := open(principal(access.KindAgent, "old-cli", "", audit.ViaAPI, ""), "", "web-1", 6432)
	_, g, err := parts.auth.Grants.Issue(store.Token{Name: "cli-1", Kind: store.TokenCLI},
		wire.Grant{Connection: "web-1", Port: 8080, Entry: "stdio", Expires: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	// A pass for one shell is not a tunnel grant, and is not listed.
	if _, _, err := parts.auth.Shells.Issue(store.Token{Name: "cli-1", Kind: store.TokenCLI}, "web-1", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	page := h.do(req{method: "GET", path: "/tunnels"})
	body := expectBody(t, page, 200, `data-poll="3000"`, `hx-get="/tunnels/lists?tab=direct"`, `<article class="session" id="ssh_aaaaaaaa">`,
		`commandfor="end-`+ltd.ID()+`"`, "entry: direct", "<code>cli-1</code>", "Waiting, nothing connected right now.", `value="`+g.ID+`"`,
		`Direct <span class="count">1</span>`, `Forwarded <span class="count">4</span>`, `name="tab" value="direct"`)
	checkNoInline(t, "tunnels", body)
	for _, no := range []string{tun.ID(), a1.ID(), "ci-db", "ssh_bbbbbbbb"} {
		if strings.Contains(body, no) {
			t.Errorf("the Direct tab shows %s", no)
		}
	}
	body = expectBody(t, h.do(req{method: "GET", path: "/tunnels/forwarded"}), 200, `aria-current="page">Forwarded`,
		`hx-get="/tunnels/lists?tab=forwarded"`, `<article class="session" id="ssh_aaaaaaaa">`, "<code>127.0.0.1:5432</code>", `commandfor="end-`+tun.ID()+`"`,
		"<code>ci-db</code>", "entry: local port 127.0.0.1:15432", "from <code>192.0.2.9</code>", `commandfor="end-`+a1.ID()+`"`, `commandfor="end-`+a2.ID()+`"`,
		"entry: local port ·", "<code>old-cli</code>", "entry: entry not reported", `commandfor="end-`+old.ID()+`"`)
	if n := strings.Count(body, `<article class="session"`); n != 3 {
		t.Fatalf("%d groups on Forwarded, want 3 (the laptop, the agent's command, the old client):\n%s", n, body)
	}
	if strings.Contains(body, ltd.ID()) || strings.Contains(body, "cli-1") {
		t.Fatal("the Forwarded tab shows a direct tunnel")
	}
	expect(t, h.do(req{method: "GET", path: "/tunnels/ssh"}), 200, `<a href="/tunnels">1</a>`, `<a href="/tunnels/forwarded">1</a>`)
	expect(t, h.do(req{method: "GET", path: "/"}), 200, "Open tunnels</a></dt><dd>5")

	// The refresh is the tab bar and the tab alone, with the session's CSRF token in its forms.
	lists := h.do(req{method: "GET", path: "/tunnels/lists?tab=forwarded"})
	expect(t, lists, 200, tun.ID(), a1.ID(), `aria-current="page">Forwarded`, `name="csrf" value="`+h.csrf()+`"`)
	if strings.Contains(lists.Body.String(), "<!doctype html>") || strings.Contains(lists.Body.String(), ltd.ID()) {
		t.Fatal("the refresh is more than the tab")
	}

	expect(t, h.do(req{method: "POST", path: "/tunnels/end", form: url.Values{"id": {tun.ID()}, "csrf": {"nope"}}}), http.StatusForbidden)
	expect(t, h.do(req{method: "POST", path: "/tunnels/ssh/end", form: url.Values{"id": {"ssh_bbbbbbbb"}, "csrf": {"nope"}}}), http.StatusForbidden)
	h.stale() // ending and revoking only take access away: no fresh sign-in
	seeOther(t, h.post("/tunnels/end", url.Values{"id": {tun.ID()}, "tab": {"forwarded"}}), "/tunnels/forwarded?notice=tunnel-ended")
	select {
	case st := <-done:
		if st.Reason != live.ReasonEnded {
			t.Fatalf("reason %q", st.Reason)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("tunnel not ended")
	}
	seeOther(t, h.post("/tunnels/end", url.Values{"id": {tun.ID()}, "tab": {"bogus"}}), "/tunnels?notice=tunnel-gone")
	seeOther(t, h.post("/tunnels/ssh/end", url.Values{"id": {"ssh_bbbbbbbb"}, "tab": {"ssh"}}), "/tunnels/ssh?notice=ssh-session-ended")
	// The login is ended; the other is left.
	if moverLogin.Reason() != live.ReasonEnded || laptopLogin.Reason() != "" {
		t.Fatalf("ended: mover %q, laptop %q", moverLogin.Reason(), laptopLogin.Reason())
	}
	// So is the shell open on it.
	if sh.Reason() != live.ReasonEnded {
		t.Fatalf("its shell: %q", sh.Reason())
	}
	moverLogin.Close() // as the endpoint does once its client is gone
	seeOther(t, h.post("/tunnels/ssh/end", url.Values{"id": {"ssh_bbbbbbbb"}}), "/tunnels?notice=ssh-session-gone")
	seeOther(t, h.post("/tunnels/revoke", url.Values{"id": {g.ID}, "tab": {"direct"}}), "/tunnels?notice=grant-revoked")
	seeOther(t, h.post("/tunnels/revoke", url.Values{"id": {g.ID}}), "/tunnels?notice=grant-gone")
	expect(t, h.do(req{method: "GET", path: "/tunnels/ssh?notice=ssh-session-ended"}), 200, "SSH session ended")
	for _, want := range [][]string{
		{"msg=session_end", "class=tunnel", "target=web-1"},
		{"msg=grant_revoke", "target=web-1", "subject=" + g.ID},
		{"msg=session_end", "class=login", "subject=ssh_bbbbbbbb"},
	} {
		if !h.audited(want...) {
			t.Errorf("audit lacks %q:\n%s", want, h.audit)
		}
	}

	// A forwarded connection whose login is no longer listed still shows.
	laptopLogin.Close()
	orphan, _, _ := open(principal(access.KindSSHKey, "phone", "192.0.2.7", audit.ViaSSH, "ssh_cccccccc"), wire.EntryPort, "web-1", 5432)
	expect(t, h.do(req{method: "GET", path: "/tunnels/forwarded"}), 200, "<code>phone</code>", `commandfor="end-`+orphan.ID()+`"`)
	expect(t, h.do(req{method: "GET", path: "/tunnels/ssh"}), 200, "<code>phone</code>")

	// Turned off, and no public_url: said so.
	if _, err := h.st.SetSwitches(func(sw *store.Switches) { sw.SSHEndpoint = false }); err != nil {
		t.Fatal(err)
	}
	h.srv.cfg.PublicURL = ""
	expect(t, h.do(req{method: "GET", path: "/tunnels/ssh"}), 200, `<span class="state warn">off</span>`, "<code>GATEWAY</code> port <code>2222</code>", "api.public_url")
}
