package wire

import "time"

// TunnelProtocol is the Upgrade token of the tunnel endpoint. After the
// 101 the connection carries the tunnelled TCP stream's raw bytes, one
// tunnel per request, so streams never wait on each other.
const TunnelProtocol = "airlock-tunnel/1"

// TunnelPath is where the endpoint is mounted: GET /tunnel/{connection}
// with ?service=NAME or ?port=N.
const TunnelPath = "/tunnel/"

// Headers airlock tunnel open sends so the owner can tell its tunnels
// apart. Both are the client's claim.
const (
	TunnelSessionHeader = "Airlock-Tunnel-Session"
	TunnelEntryHeader   = "Airlock-Tunnel-Entry"
)

// Entries: where a client takes the bytes in. EntryStdio has no
// listener; EntryPort is a local port whose address the client did not
// say; "listen ADDR" is one it did.
const (
	EntryStdio = "stdio"
	EntryPort  = "port"
)

// TunnelRequest asks for a grant to open tunnels to one port or one
// named service.
type TunnelRequest struct {
	Connection string `json:"connection"`
	Port       int    `json:"port,omitempty"`
	Service    string `json:"service,omitempty"`
	// Entry is where the command takes the bytes in ("stdio" or
	// "listen ADDR"), shown to the owner beside the grant.
	Entry string `json:"entry,omitempty"`
}

// TunnelGrant is an issued grant. Grant is its secret, shown once; the
// CLI presents it at /tunnel in place of the owner's token.
type TunnelGrant struct {
	Grant
	Secret string `json:"grant"`
}

// TunnelStatus lists live grants and open tunnels.
type TunnelStatus struct {
	Grants  []Grant      `json:"grants"`
	Tunnels []TunnelInfo `json:"tunnels"`
	// Open counts open tunnels per connection.
	Open   map[string]int `json:"open"`
	Limits LimitView      `json:"limits"`
}

// TunnelInfo describes an open tunnel, for the owner's lists.
type TunnelInfo struct {
	ID string `json:"id"`
	// Kind and Name say who opened it (access.KindAgent and so on).
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	Addr       string `json:"addr,omitempty"`
	Connection string `json:"connection"`
	Port       int    `json:"port"`
	// Service and ServiceKind are set for a tunnel to a named service;
	// Port is then the service's port, or 0 for a socket or a script.
	Service     string `json:"service,omitempty"`
	ServiceKind string `json:"service_kind,omitempty"`
	// Via is the way in: audit.ViaSSH, or audit.ViaAPI for airlock tunnel
	// open.
	Via string `json:"via,omitempty"`
	// Parent is what the tunnel belongs to: the SSH login's ID, the
	// owner's grant, or the ID an agent's CLI gave for its command.
	Parent string `json:"parent,omitempty"`
	// Entry is where the client takes the bytes in ("stdio", "port",
	// "listen 127.0.0.1:15432"). It is the client's claim.
	Entry      string    `json:"entry,omitempty"`
	Opened     time.Time `json:"opened"`
	LastActive time.Time `json:"last_active"`
	Up         int64     `json:"bytes_up"`
	Down       int64     `json:"bytes_down"`
	// Lanes is how many SSH channels carry the tunnel to the server.
	Lanes int `json:"lanes"`
}

// Grant lets an owner's CLI open tunnels to one port or one service on
// one connection (airlock tunnel open). Its secret is shown once, when it
// is issued.
type Grant struct {
	ID         string `json:"id"`
	Token      string `json:"token"`
	Connection string `json:"connection"`
	Port       int    `json:"port"`
	// Service, when set, is the named service the grant is for; Port is
	// then that service's port, or 0.
	Service string `json:"service,omitempty"`
	// Entry is where the command that asked says it takes the bytes in
	// ("stdio", "listen ADDR"): its claim, for the owner's lists.
	Entry   string    `json:"entry,omitempty"`
	Created time.Time `json:"created"`
	Expires time.Time `json:"expires"`
}

// LimitView shows the limits on tunnels, or on shells.
type LimitView struct {
	PerConnection int    `json:"per_connection"`
	IdleTimeout   string `json:"idle_timeout"`
	MaxDuration   string `json:"max_duration"`
}
