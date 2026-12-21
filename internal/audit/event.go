package audit

import (
	"context"
	"log/slog"
	"strings"
)

// Event types: what a record is about. More are declared beside what
// emits them; these are the ones other packages read (the metrics, the
// lists that link to a tunnel or a recording).
const (
	ToolCall    = "tool_call"
	TunnelOpen  = "tunnel_open"
	TunnelClose = "tunnel_close"
	ShellOpen   = "shell_open"
	ShellClose  = "shell_close"
	SSHLogin    = "ssh_login"
	SSHLogout   = "ssh_logout"
	// AuthFailed is an unknown credential presented at an endpoint.
	AuthFailed = "auth_failed"
)

// The ways into airlockd.
const (
	ViaMCP   = "mcp"   // an agent on /mcp
	ViaAPI   = "api"   // the owner API, and the tunnels and shells opened beside it
	ViaWeb   = "web"   // the web GUI
	ViaSSH   = "ssh"   // the SSH endpoint
	ViaAdmin = "admin" // the admin socket on the gateway's own machine
)

// Owner names the actor when the owner acts without a token: signed in to
// the web GUI, or on the admin socket.
const Owner = "owner"

// The keys every record shares. Each means one thing wherever it appears.
const (
	KeyActor     = "actor"      // who did it: Actor.Name
	KeyActorKind = "actor_kind" // what they are: Actor.Kind
	KeyVia       = "via"        // how they came in
	KeyAddr      = "addr"       // where they came from
	KeyLogin     = "login"      // the SSH login it happened in
	KeyTarget    = "target"     // the connection it happened on
	KeySubject   = "subject"    // what was acted on, when not the connection
	KeyTool      = "tool"       // the tool called
	KeyOK        = "ok"         // whether it happened
	KeyError     = "error"      // why it did not
)

// Actor is who did something and how they reached airlockd.
type Actor struct {
	// Name is a token's name, an SSH key's or certificate's when it stands
	// for no token, or Owner.
	Name string
	// Kind says what Name is: an agent, the owner, an SSH key, an SSH
	// certificate.
	Kind string
	// Via is the way in.
	Via string
	// Addr is the caller's address.
	Addr string
	// Login is the SSH login's ID, for what happens inside one.
	Login string
}

// Event is one thing that happened, or was refused.
type Event struct {
	Type  string
	Actor Actor
	// Target is the connection it happened on.
	Target string
	// Subject is what was acted on when that is not the connection: a
	// script, a token, a recording.
	Subject string
	// Tool is the tool called.
	Tool string
	// Err is why it failed or was refused; without one it happened.
	Err error
	// Attrs are the type's own details, as alternating keys and values.
	Attrs []any
}

// Log writes events as audit records. A nil Log drops them.
type Log struct{ l *slog.Logger }

// NewLog returns a Log that writes one record per event to h.
func NewLog(h slog.Handler) *Log { return &Log{l: slog.New(h)} }

// Record writes one event. The record's message is the event's type; a
// refusal or failure is a warning.
func (l *Log) Record(e Event) {
	if l == nil {
		return
	}
	attrs := make([]any, 0, 20+len(e.Attrs))
	add := func(key, value string) {
		if value != "" {
			attrs = append(attrs, key, value)
		}
	}
	add(KeyActor, e.Actor.Name)
	add(KeyActorKind, e.Actor.Kind)
	add(KeyVia, e.Actor.Via)
	add(KeyAddr, e.Actor.Addr)
	add(KeyLogin, e.Actor.Login)
	add(KeyTarget, e.Target)
	add(KeySubject, e.Subject)
	add(KeyTool, e.Tool)
	attrs = append(attrs, KeyOK, e.Err == nil)
	level := slog.LevelInfo
	if e.Err != nil {
		level = slog.LevelWarn
		attrs = append(attrs, KeyError, strings.TrimSpace(e.Err.Error()))
	}
	l.l.Log(context.Background(), level, e.Type, append(attrs, e.Attrs...)...)
}
