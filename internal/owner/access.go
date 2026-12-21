package owner

import (
	"errors"
	"io/fs"
	"os"
	"time"

	"github.com/jlrickert/airlock/internal/access"
	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/live"
	"github.com/jlrickert/airlock/internal/recording"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/tunnel"
	"github.com/jlrickert/airlock/internal/wire"
)

// Grant and session records. A grant's Subject is its ID, an ended
// session's its ID with class tunnel, shell or login; a recording read's
// the recording.
const (
	GrantIssue    = "grant_issue"
	GrantRevoke   = "grant_revoke"
	SessionEnd    = "session_end"
	RecordingRead = "recording_read"
)

// PassFor is how long the owner has to use a shell grant or a recording
// pass once it is issued (after approval). Each is good for one use.
const PassFor = 2 * time.Minute

func errBusy(err error) error { return refuse(wire.CodeBusy, "%v", err) }

// GrantTunnel issues a grant for airlock tunnel open, bound to tok, the
// caller's own token: it ends when the token does, or at the tunnels'
// longest duration.
func (s *Service) GrantTunnel(who audit.Actor, tok store.Token, in wire.TunnelRequest) (wire.TunnelGrant, error) {
	if s.Tunnels == nil {
		return wire.TunnelGrant{}, errNoTunnels
	}
	conn, err := s.Store.GetConnection(in.Connection)
	if err != nil {
		return wire.TunnelGrant{}, err
	}
	svc, isService := conn.Services[in.Service]
	switch {
	case in.Service != "" && in.Port != 0:
		return wire.TunnelGrant{}, badRequest("give a service or a port, not both")
	case in.Service != "" && !isService:
		return wire.TunnelGrant{}, badRequest("%s has no service %q; see airlock connection show %s", conn.Name, in.Service, conn.Name)
	case in.Service == "" && !conn.AllowsLoopbackPort(in.Port):
		return wire.TunnelGrant{}, badRequest("port %d is not one of %s's tunnel ports; add it with airlock connection update %s --add-tunnel-port %d",
			in.Port, conn.Name, conn.Name, in.Port)
	}
	expires := s.now().Add(s.Tunnels.Limits().MaxDuration)
	if !tok.Expires.IsZero() && tok.Expires.Before(expires) {
		expires = tok.Expires
	}
	want := wire.Grant{Connection: conn.Name, Port: in.Port, Service: in.Service, Entry: tunnel.CleanEntry(in.Entry), Expires: expires}
	if isService {
		want.Port = svc.Port
	}
	secret, g, err := s.Access.Grants.Issue(tok, want)
	if errors.Is(err, access.ErrFull) {
		return wire.TunnelGrant{}, errBusy(err)
	}
	if err != nil {
		return wire.TunnelGrant{}, err
	}
	s.record(GrantIssue, who, conn.Name, g.ID, nil, "port", g.Port, "service", g.Service, "expires", g.Expires)
	return wire.TunnelGrant{Grant: g, Secret: secret}, nil
}

// RevokeGrant drops a tunnel grant. Tunnels open with it end at their
// next check.
func (s *Service) RevokeGrant(who audit.Actor, id string) error {
	if s.Access == nil {
		return refuse(wire.CodeNotFound, "no such grant")
	}
	g, ok := s.Access.Grants.Revoke(id)
	if !ok {
		return refuse(wire.CodeNotFound, "no such grant")
	}
	s.record(GrantRevoke, who, g.Connection, id, nil)
	return nil
}

// GrantShell issues a single-use grant to open one shell on a connection,
// bound to tok, the caller's own token.
func (s *Service) GrantShell(who audit.Actor, tok store.Token, connection string) (wire.ShellGrant, error) {
	if s.Shells == nil {
		return wire.ShellGrant{}, errNoShells
	}
	conn, err := s.Store.GetConnection(connection)
	if err != nil {
		return wire.ShellGrant{}, err
	}
	if !conn.AllowShell {
		return wire.ShellGrant{}, badRequest("%s does not allow shells; turn them on with airlock connection update %s --allow-shell", conn.Name, conn.Name)
	}
	secret, g, err := s.Access.Shells.Issue(tok, conn.Name, s.now().Add(PassFor))
	if errors.Is(err, access.ErrFull) {
		return wire.ShellGrant{}, errBusy(err)
	}
	if err != nil {
		return wire.ShellGrant{}, err
	}
	s.record(GrantIssue, who, conn.Name, g.ID, nil, "shell", true, "expires", g.Expires)
	return wire.ShellGrant{ID: g.ID, Connection: conn.Name, Expires: g.Expires, Secret: secret}, nil
}

// End ends an open tunnel, shell or SSH login (a login with what is open
// in it).
func (s *Service) End(who audit.Actor, class live.Class, id string) error {
	if s.Live == nil {
		return refuse(wire.CodeNotFound, "no such open %s", class)
	}
	conn, ok := s.Live.End(class, id, live.ReasonEnded)
	if !ok {
		return refuse(wire.CodeNotFound, "no such open %s", class)
	}
	s.record(SessionEnd, who, conn, id, nil, "class", string(class))
	return nil
}

func (s *Service) openRecording(id string) (*os.File, recording.Info, error) {
	if s.Recordings == nil {
		return nil, recording.Info{}, errNoShells
	}
	if !recording.ValidID(id) {
		return nil, recording.Info{}, refuse(wire.CodeNotFound, "no such recording")
	}
	f, info, err := s.Recordings.Open(id)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, info, refuse(wire.CodeNotFound, "no such recording")
	}
	return f, info, err
}

// RecordingInfo describes one recording, without reading it.
func (s *Service) RecordingInfo(id string) (recording.Info, error) {
	f, info, err := s.openRecording(id)
	if err != nil {
		return info, err
	}
	_ = f.Close()
	return info, nil
}

// RecordingPass hands out a single-use pass to read a recording through
// the API, bound to tok. A recording may hold anything typed in a
// session, passwords included, so the pass is asked for with a change
// (which waits for approval) and spent by a read.
func (s *Service) RecordingPass(who audit.Actor, tok store.Token, id string) (wire.RecordingAccess, error) {
	if _, err := s.RecordingInfo(id); err != nil {
		return wire.RecordingAccess{}, err
	}
	secret, pass, err := s.recPasses.Issue(tok, id, s.now().Add(PassFor))
	if errors.Is(err, access.ErrFull) {
		return wire.RecordingAccess{}, errBusy(err)
	}
	if err != nil {
		return wire.RecordingAccess{}, err
	}
	s.record(GrantIssue, who, "", pass.ID, nil, "recording", id, "expires", pass.Expires)
	return wire.RecordingAccess{ID: id, Secret: secret, Expires: pass.Expires}, nil
}

// ReadRecording opens a recording for who to read. With a pass (from the
// API) it must be tok's pass for this recording; the web GUI's reads
// need none. how says what the read is for: download, view, api.
func (s *Service) ReadRecording(who audit.Actor, id, how string, tok *store.Token, pass string) (*os.File, recording.Info, error) {
	if tok != nil {
		if p, ok := s.recPasses.Take(pass); !ok || p.Subject != id || p.Token != tok.Name {
			return nil, recording.Info{}, refuse(wire.CodeAccessRequired,
				"reading a recording needs a pass from POST /recordings/{id}/access (airlock recording show does this)")
		}
	}
	f, info, err := s.openRecording(id)
	if err != nil {
		return nil, info, err
	}
	s.record(RecordingRead, who, info.Connection, id, nil, "how", how)
	return f, info, nil
}
