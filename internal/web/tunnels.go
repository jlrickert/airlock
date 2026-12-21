package web

import (
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jlrickert/airlock/internal/access"
	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/human"
	"github.com/jlrickert/airlock/internal/live"
	"github.com/jlrickert/airlock/internal/spec"
	"github.com/jlrickert/airlock/internal/wire"
)

// The Tunnels page's tabs.
const (
	tabDirect    = "direct"
	tabForwarded = "forwarded"
	tabSSH       = "ssh"
	tabAbout     = "about"
)

// tunnelTabs are the Tunnels page's tabs.
var tunnelTabs = tabSet{Base: "/tunnels", Tabs: []tabDef{
	{tabDirect, "Direct"}, {tabForwarded, "Forwarded"}, {tabSSH, "SSH endpoint"}, {tabAbout, "About"},
}}

// tunnelTab is the tab a tunnel with this entry is listed on: Direct when
// it has no local listener, Forwarded otherwise, an unknown entry too.
func tunnelTab(entry string) string {
	if entry == wire.EntryStdio {
		return tabDirect
	}
	return tabForwarded
}

// tunnelsData is the tunnels page: the open tunnels split by entry, each
// grouped under the login or command that opened it, and the SSH
// endpoint's logins. CSRF is repeated here because the refreshed lists
// are rendered on their own, without the page's view.
type tunnelsData struct {
	CSRF string
	// Tab is the tab shown; Tabs carry the counts, refreshed with it.
	Tab  string
	Tabs []tabItem
	// PerConnection, Idle and Max state the limits.
	PerConnection int
	Idle, Max     string
	// Endpoint is nil when ssh_endpoint is not configured.
	Endpoint *endpointView
	// Logins are the SSH endpoint's sessions, idle ones included.
	Logins []loginRow
	// Direct and Forwarded are the open tunnels by entry, grouped by who
	// opened them; an owner's waiting command is under its entry too.
	Direct, Forwarded []tunnelGroup
}

// Groups are the tunnel groups of the tab shown.
func (d tunnelsData) Groups() []tunnelGroup {
	if d.Tab == tabForwarded {
		return d.Forwarded
	}
	return d.Direct
}

// tunnelGroup is the tunnels one SSH login or one airlock tunnel open
// has open on one tab.
type tunnelGroup struct {
	// Via is audit.ViaSSH or audit.ViaAPI.
	Via                string
	Kind, Name, Addr   string
	Connection, Client string
	Entry, Since       string
	// Service and Port are where a command goes; an SSH login names it
	// per tunnel.
	Service string
	Port    int
	// LoginID ends an SSH login; GrantID revokes an owner's command.
	LoginID, GrantID string
	Shells           int
	Tunnels          []tunnelRow
}

// destView is where a tunnel or command goes on its connection: a service
// (of Kind, with its Port when it has one), or a loopback port.
type destView struct {
	Service, Kind string
	Port          int
}

// loginRef names an SSH login, for the dialog that ends it.
type loginRef struct{ ID, Name, Connection string }

// Dest is where the command goes, for an owner's command.
func (g tunnelGroup) Dest() destView { return destView{Service: g.Service, Port: g.Port} }

// Login is the group's SSH login; its ID is empty for a command.
func (g tunnelGroup) Login() loginRef { return loginRef{g.LoginID, g.Name, g.Connection} }

// Login is the login, for the dialog that ends it.
func (l loginRow) Login() loginRef { return loginRef{l.ID, l.Name, l.Connection} }

// Dest is where the tunnel comes out.
func (r tunnelRow) Dest() destView {
	return destView{Service: r.Service, Kind: r.ServiceKind, Port: r.Port}
}

// endpointView is how to reach the SSH endpoint.
type endpointView struct {
	// Host and Port are what a client is given. Host is a placeholder
	// unless HostKnown.
	Host, Port  string
	HostKnown   bool
	Fingerprint string
	Accepts     string
	Off         bool
}

// loginRow is one login to the SSH endpoint, with how many tunnels it has
// open on each tab.
type loginRow struct {
	wire.LoginInfo
	Age               string
	Direct, Forwarded int
}

type tunnelRow struct {
	wire.TunnelInfo
	Age, Idle, Up, Down string
}

// entryText words a client's entry claim for the page.
func entryText(e string) string {
	switch addr, ok := strings.CutPrefix(e, "listen "); {
	case e == wire.EntryStdio:
		return "direct"
	case e == wire.EntryPort:
		return "local port"
	case ok:
		return "local port " + addr
	}
	return "entry not reported"
}

func (s *Server) endpointView() *endpointView {
	e := s.cfg.Owner.SSHEndpoint
	if e == nil {
		return nil
	}
	now := s.cfg.Owner.SSHEndpointNow()
	v := &endpointView{Host: "GATEWAY", Port: "22", Fingerprint: now.Fingerprint, Accepts: now.Accepts(), Off: now.Off}
	host, port, err := net.SplitHostPort(e.Listen)
	if err == nil {
		v.Port = port
	}
	// The listen address says the port; a host that clients can use comes
	// from api.public_url, or from the listen address when it names one.
	if u, perr := url.Parse(s.cfg.PublicURL); perr == nil && u.Hostname() != "" {
		v.Host, v.HostKnown = u.Hostname(), true
	} else if ip := net.ParseIP(host); err == nil && host != "" && (ip == nil || !ip.IsUnspecified()) {
		v.Host, v.HostKnown = host, true
	}
	return v
}

func (s *Server) tunnelsData(csrf, tab string) tunnelsData {
	now := s.cfg.Now()
	l := s.cfg.Owner.Tunnels.Limits()
	d := tunnelsData{CSRF: csrf, Tab: tab, PerConnection: l.PerConnection, Idle: limitText(l.IdleTimeout),
		Max: limitText(l.MaxDuration), Endpoint: s.endpointView()}
	since := func(t time.Time) string { return human.Duration(now.Sub(t)) }

	logins := map[string]int{}
	for _, l := range s.cfg.Owner.Live.Logins() {
		logins[l.ID] = len(d.Logins)
		d.Logins = append(d.Logins, loginRow{LoginInfo: l, Age: since(l.Since)})
	}
	grants := map[string]wire.Grant{}
	for _, g := range s.cfg.Owner.Access.Grants.List() {
		grants[g.ID] = g
	}

	// Each tunnel joins its group on its tab, made on first sight.
	groups := map[string]*[]tunnelGroup{tabDirect: &d.Direct, tabForwarded: &d.Forwarded}
	index := map[string]int{}
	seen := map[string]bool{} // logins, grants and commands with a tunnel open
	for _, t := range s.cfg.Owner.Live.Tunnels() {
		tb := tunnelTab(t.Entry)
		key := t.Parent
		if key == "" {
			key = t.ID // a client that says nothing of itself: one group each
		}
		seen[key] = true
		if t.Via == audit.ViaSSH {
			i, ok := logins[t.Parent]
			if !ok {
				// Its login ended between the two lists: show it under
				// what the tunnel knows of it.
				i = len(d.Logins)
				logins[t.Parent] = i
				d.Logins = append(d.Logins, loginRow{LoginInfo: wire.LoginInfo{Kind: t.Kind, Name: t.Name, Addr: t.Addr,
					Connection: t.Connection, Since: t.Opened}, Age: since(t.Opened)})
			}
			if tb == tabDirect {
				d.Logins[i].Direct++
			} else {
				d.Logins[i].Forwarded++
			}
		}
		list := groups[tb]
		gi, ok := index[tb+"/"+key]
		if !ok {
			gi = len(*list)
			index[tb+"/"+key] = gi
			*list = append(*list, s.tunnelGroup(t, d.Logins, logins, grants, since))
		}
		g := &(*list)[gi]
		g.Tunnels = append(g.Tunnels, tunnelRow{TunnelInfo: t, Age: since(t.Opened), Idle: since(t.LastActive),
			Up: human.Bytes(t.Up), Down: human.Bytes(t.Down)})
	}
	// An owner's command shows from the moment its grant is issued.
	for _, g := range s.cfg.Owner.Access.Grants.List() {
		if seen[g.ID] {
			continue
		}
		list := groups[tunnelTab(g.Entry)]
		*list = append(*list, tunnelGroup{Via: audit.ViaAPI, Kind: access.KindOwner, Name: g.Token, Connection: g.Connection,
			Service: g.Service, Port: g.Port, Entry: entryText(g.Entry), Since: since(g.Created), GrantID: g.ID})
	}

	count := func(gs []tunnelGroup) (n int) {
		for _, g := range gs {
			n += len(g.Tunnels)
		}
		return n
	}
	d.Tabs = tunnelTabs.items("", tab, func(key string, t *tabItem) bool {
		switch key {
		case tabDirect:
			t.Count = count(d.Direct)
		case tabForwarded:
			t.Count = count(d.Forwarded)
		case tabSSH:
			t.Count = len(d.Logins)
		}
		return true
	})
	return d
}

// tunnelGroup starts the group of the login or command that opened t.
func (s *Server) tunnelGroup(t wire.TunnelInfo, rows []loginRow, logins map[string]int, grants map[string]wire.Grant,
	since func(time.Time) string) tunnelGroup {
	if t.Via == audit.ViaSSH {
		l := rows[logins[t.Parent]]
		return tunnelGroup{Via: audit.ViaSSH, Kind: l.Kind, Name: l.Name, Addr: l.Addr, Connection: l.Connection,
			Client: l.Client, Entry: entryText(t.Entry), Since: l.Age, LoginID: l.ID, Shells: l.Shells}
	}
	g := tunnelGroup{Via: audit.ViaAPI, Kind: t.Kind, Name: t.Name, Addr: t.Addr, Connection: t.Connection,
		Service: t.Service, Port: t.Port, Entry: entryText(t.Entry), Since: since(t.Opened)}
	if gr, ok := grants[t.Parent]; ok {
		g.GrantID, g.Since = gr.ID, since(gr.Created)
	}
	return g
}

func (s *Server) tunnelsPage(w http.ResponseWriter, r *http.Request) {
	tab := tunnelTabs.of(r)
	if r.PathValue("tab") != "" && tunnelTabs.url("", tab) != r.URL.Path {
		s.notFound(w, r)
		return
	}
	s.show(w, r, "tunnels", "Tunnels", "/tunnels", s.tunnelsData(csrfOf(r), tab), http.StatusOK)
}

// tunnelLists answers the page's refresh with the current tab and counts.
func (s *Server) tunnelLists(w http.ResponseWriter, r *http.Request) {
	s.renderFragment(w, "tunnels", "lists", s.tunnelsData(csrfOf(r), tunnelTabs.of(r)), http.StatusOK)
}

// backTo is the Tunnels tab a form came from.
func backTo(r *http.Request) string {
	// Only a fixed address, chosen by the field, is ever returned.
	u := "/tunnels"
	switch r.PostFormValue("tab") {
	case tabForwarded:
		u = "/tunnels/forwarded"
	case tabSSH:
		u = "/tunnels/ssh"
	case tabAbout:
		u = "/tunnels/about"
	}
	return u
}

// endTunnel closes an open tunnel. It only takes access away, so it needs
// no fresh sign-in.
func (s *Server) endTunnel(w http.ResponseWriter, r *http.Request) {
	id := r.PostFormValue("id")
	if s.cfg.Owner.End(who(r), live.Tunnel, id) != nil {
		redirectNotice(w, r, backTo(r), "tunnel-gone")
		return
	}
	redirectNotice(w, r, backTo(r), "tunnel-ended")
}

// endSSHSession closes a login to the SSH endpoint with what is open on
// it. Like ending a tunnel it only takes access away.
func (s *Server) endSSHSession(w http.ResponseWriter, r *http.Request) {
	id := r.PostFormValue("id")
	if s.cfg.Owner.End(who(r), live.Login, id) != nil {
		redirectNotice(w, r, backTo(r), "ssh-session-gone")
		return
	}
	redirectNotice(w, r, backTo(r), "ssh-session-ended")
}

// revokeGrant ends an owner grant; tunnels opened with it end at their
// next check.
func (s *Server) revokeGrant(w http.ResponseWriter, r *http.Request) {
	id := r.PostFormValue("id")
	if s.cfg.Owner.RevokeGrant(who(r), id) != nil {
		redirectNotice(w, r, backTo(r), "grant-gone")
		return
	}
	redirectNotice(w, r, backTo(r), "grant-revoked")
}

// limitText states a duration limit plainly: 30m, 12h, 1h30m.
func limitText(d time.Duration) string { return spec.DurationText(d) }
