package web

import (
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/wire"
)

func TestSecurityTabs(t *testing.T) {
	h := setup(t, nil)
	h.login(testPassword)
	for path, want := range map[string][]string{
		"/security":          {`href="/security" id="tab-signin" aria-current="page">Sign-in`, `id="passkeys"`, `id="password"`, `id="totp"`},
		"/security/sessions": {`href="/security/sessions" id="tab-sessions" aria-current="page">Sessions`, `id="sessions"`, "this session"},
	} {
		w := h.do(req{method: "GET", path: path})
		expect(t, w, 200, want...)
		checkNoInline(t, path, w.Body.String())
		if n := strings.Count(w.Body.String(), `aria-current="page"`); n != 2 { // the rail and one tab
			t.Fatalf("%s: %d current links", path, n)
		}
	}
	// Each tab shows only its own units.
	body := h.do(req{method: "GET", path: "/security"}).Body.String()
	for _, id := range []string{`id="ssh-keys"`, `id="sessions"`, `id="ssh-endpoint"`} {
		if strings.Contains(body, id) {
			t.Fatalf("the sign-in tab shows %s", id)
		}
	}
	// Without approvals there is no CLI tab, and its address shows sign-in.
	if strings.Contains(body, `href="/security/cli"`) {
		t.Fatal("a CLI tab without approvals")
	}
	expect(t, h.do(req{method: "GET", path: "/security/cli"}), 200, `id="passkeys"`)
}

// The SSH access tab of a gateway with an SSH endpoint.
func TestSecuritySSHTab(t *testing.T) {
	h := setup(t, func(c *Config) {
		c.Owner.SSHEndpoint = &wire.SSHEndpointInfo{Listen: "0.0.0.0:2222", Fingerprint: "SHA256:hostkeyfp"}
	})
	h.login(testPassword)
	w := h.do(req{method: "GET", path: "/security/ssh"})
	expect(t, w, 200, `href="/security/ssh" id="tab-ssh" aria-current="page">SSH access`, `id="ssh-endpoint"`, `id="ssh-keys"`, `id="ssh-certs"`)
	checkNoInline(t, "/security/ssh", w.Body.String())
	if n := strings.Count(w.Body.String(), `aria-current="page"`); n != 2 { // the rail and one tab
		t.Fatalf("/security/ssh: %d current links", n)
	}
	// A refused form shows its own tab again.
	expect(t, h.post("/security/ssh-keys", url.Values{"name": {"laptop"}, "public_key": {"nope"}}), 422,
		`aria-current="page">SSH access`, `id="ssh-keys"`)
}

func TestSSHEndpointSwitches(t *testing.T) {
	// Not configured: no switches, and the handler refuses.
	h := setup(t, nil)
	h.login(testPassword)
	w := h.do(req{method: "GET", path: "/security/ssh"})
	expect(t, w, 200, "not configured", "ssh_endpoint")
	if strings.Contains(w.Body.String(), `action="/security/ssh-endpoint"`) {
		t.Fatal("switches shown without an endpoint")
	}
	expect(t, h.post("/security/ssh-endpoint", url.Values{"switch": {"endpoint"}}), 409, "not configured")

	h = setup(t, func(c *Config) {
		c.Owner.SSHEndpoint = &wire.SSHEndpointInfo{Listen: "0.0.0.0:2222", Fingerprint: "SHA256:hostkeyfp"}
	})
	h.login(testPassword)
	expect(t, h.do(req{method: "GET", path: "/security/ssh"}), 200, "keys and certificates", "Turn off")
	if sw, _ := h.st.Switches(); !sw.SSHEndpoint || !sw.SSHKeys || !sw.SSHCerts {
		t.Fatalf("default switches = %+v", sw)
	}

	// Turning off needs no fresh sign-in.
	h.stale()
	seeOther(t, h.post("/security/ssh-endpoint", url.Values{"switch": {"endpoint"}}), "/security/ssh?notice=ssh-endpoint-off")
	if sw, _ := h.st.Switches(); sw.SSHEndpoint {
		t.Fatal("still on")
	}
	expect(t, h.do(req{method: "GET", path: "/security/ssh?notice=ssh-endpoint-off"}), 200, "The SSH endpoint is off",
		`SSH access <span class="state">off</span>`, "Turn on")
	expect(t, h.do(req{method: "GET", path: "/"}), 200, `id="ssh-endpoint"`, "off")
	if !h.audited("msg=switch_set", "subject=ssh_endpoint", "on=false") {
		t.Fatalf("audit: %s", h.audit)
	}

	// Turning on does.
	on := url.Values{"switch": {"endpoint"}, "enabled": {"on"}}
	reauthRedirect(t, h.post("/security/ssh-endpoint", on))
	if sw, _ := h.st.Switches(); sw.SSHEndpoint {
		t.Fatal("turned on by a stale session")
	}
	h.refresh()
	seeOther(t, h.post("/security/ssh-endpoint", on), "/security/ssh?notice=ssh-endpoint-on")

	seeOther(t, h.post("/security/ssh-endpoint", url.Values{"switch": {"keys"}}), "/security/ssh?notice=ssh-keys-off")
	seeOther(t, h.post("/security/ssh-endpoint", url.Values{"switch": {"certs"}}), "/security/ssh?notice=ssh-certs-off")
	if sw, _ := h.st.Switches(); !sw.SSHEndpoint || sw.SSHKeys || sw.SSHCerts {
		t.Fatalf("switches = %+v", sw)
	}
	expect(t, h.do(req{method: "GET", path: "/security/ssh"}), 200, "<dd>nothing</dd>")
	seeOther(t, h.post("/security/ssh-endpoint", url.Values{"switch": {"certs"}, "enabled": {"on"}}), "/security/ssh?notice=ssh-certs-on")
	expect(t, h.do(req{method: "GET", path: "/security/ssh"}), 200, "<dd>certificates only</dd>")
	expect(t, h.post("/security/ssh-endpoint", url.Values{"switch": {"door"}}), 422, "no such switch")

	// accept_keys false in the configuration wins over the switch.
	h = setup(t, func(c *Config) {
		c.Owner.SSHEndpoint = &wire.SSHEndpointInfo{Listen: "0.0.0.0:2222", Fingerprint: "SHA256:hostkeyfp", CertsOnly: true}
	})
	h.login(testPassword)
	w = h.do(req{method: "GET", path: "/security/ssh"})
	expect(t, w, 200, "off in the configuration")
	if strings.Contains(w.Body.String(), `name="switch" value="keys"`) {
		t.Fatal("a keys switch the configuration overrides")
	}
	expect(t, h.post("/security/ssh-endpoint", url.Values{"switch": {"keys"}, "enabled": {"on"}}), 409, "accept_keys")
}

func TestConnectionFilters(t *testing.T) {
	rm := setupRemote(t, true)
	rm.credential("key")
	pk := newHostKey(t)
	add := func(c store.Connection) {
		t.Helper()
		c.User, c.Credential, c.HostKey = "deploy", "key", rm.connection("tmp", pk).HostKey
		if err := rm.st.DeleteConnection("tmp"); err != nil {
			t.Fatal(err)
		}
		if _, err := rm.st.CreateConnection(c); err != nil {
			t.Fatal(err)
		}
	}
	add(store.Connection{Name: "web-1", Host: "web-1.example.com", Description: "Front door",
		Tags: []string{"prod", "ops"}, AllowShell: true})
	add(store.Connection{Name: "web-2", Host: "web-2.example.com",
		Tags: []string{"dev"}, RunnerMode: store.RunnerEphemeral})
	add(store.Connection{Name: "db-1", Host: "pg.internal.example.com",
		Tags: []string{"prod"}, TunnelPorts: []int{5432}, RunnerMode: store.RunnerNone})
	if _, _, err := rm.st.TripBreaker("web-2", "auth", 0); err != nil {
		t.Fatal(err)
	}
	rm.login(testPassword)

	names := func(query string) string {
		t.Helper()
		w := rm.do(req{method: "GET", path: "/connections" + query})
		expect(t, w, 200)
		checkNoInline(t, query, w.Body.String())
		var got []string
		for _, n := range []string{"db-1", "web-1", "web-2"} {
			if strings.Contains(w.Body.String(), `<a href="/connections/`+n+`"><code>`) {
				got = append(got, n)
			}
		}
		return strings.Join(got, " ")
	}
	for query, want := range map[string]string{
		"":                   "db-1 web-1 web-2",
		"?q=web":             "web-1 web-2",
		"?q=WEB+front":       "web-1",
		"?q=internal":        "db-1",
		"?q=OPS":             "web-1",
		"?q=nothing-like-it": "",
		"?tag=prod":          "db-1 web-1",
		"?tag=prod&tag=ops":  "web-1",
		"?tag=nope":          "",
		"?tag=prod&q=db":     "db-1",
		"?runner=ephemeral":  "web-2",
		"?runner=bogus":      "db-1 web-1 web-2",
		"?state=blocked":     "web-2",
		"?state=ready":       "db-1 web-1",
		"?shell=1":           "web-1",
		"?tunnels=1":         "db-1",
		"?tag=":              "db-1 web-1 web-2",
	} {
		if got := names(query); got != want {
			t.Errorf("%q lists %q, want %q", query, got, want)
		}
	}

	// The count, the filters in force with links that drop them, and tags that add one.
	w := rm.do(req{method: "GET", path: "/connections?tag=prod&q=web"})
	expect(t, w, 200, "Matching connections", `role="status">1 of 3<`,
		`href="/connections?q=web">tag: prod`, `href="/connections?tag=prod">search: web`,
		`<a class="chip on" href="/connections?q=web&amp;tag=prod">prod</a>`,
		`href="/connections?q=web&amp;tag=prod&amp;tag=ops"`,
		`<input type="hidden" name="tag" value="prod">`, `<option value="ops">`)
	expect(t, rm.do(req{method: "GET", path: "/connections?q=zzz"}), 200, "Nothing matches.", `role="status">0 of 3<`)
	expect(t, rm.do(req{method: "GET", path: "/connections"}), 200, "All connections", `role="status">3<`)

	// Pages of 100 keep the filter.
	for i := range 230 {
		add(store.Connection{Name: fmt.Sprintf("bulk-%03d", i), Host: "10.0.0.1", Tags: []string{"bulk"}})
	}
	w = rm.do(req{method: "GET", path: "/connections?tag=bulk"})
	expect(t, w, 200, "1–100 of 230", `href="/connections?page=2&amp;tag=bulk" rel="next"`, "bulk-099")
	if strings.Contains(w.Body.String(), "bulk-100") {
		t.Fatal("the first page runs past 100 rows")
	}
	expect(t, rm.do(req{method: "GET", path: "/connections?tag=bulk&page=3"}), 200, "201–230 of 230", "bulk-229",
		`href="/connections?page=2&amp;tag=bulk" rel="prev"`, `<span aria-disabled="true">Next</span>`)
	// A page past the end is the last one.
	expect(t, rm.do(req{method: "GET", path: "/connections?tag=bulk&page=99"}), 200, "201–230 of 230")
}
