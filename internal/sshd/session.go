package sshd

import (
	"context"
	"encoding/binary"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/jlrickert/airlock/internal/access"
	"github.com/jlrickert/airlock/internal/shell"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/transport"
)

// ptyReq is the payload of a pty-req (RFC 4254 6.2).
type ptyReq struct {
	Term          string
	Cols, Rows    uint32
	Width, Height uint32
	Modes         string
}

// windowChange is the payload of a window-change (RFC 4254 6.7).
type windowChange struct {
	Cols, Rows    uint32
	Width, Height uint32
}

// parseModes decodes encoded terminal modes (RFC 4254 8): an opcode byte
// and a uint32 each, ending at TTY_OP_END (0) or an opcode of 160 or more.
func parseModes(b string) map[uint8]uint32 {
	m := map[uint8]uint32{}
	for len(b) >= 5 {
		op := b[0]
		if op == 0 || op >= 160 {
			break
		}
		m[op] = binary.BigEndian.Uint32([]byte(b[1:5]))
		b = b[5:]
	}
	return m
}

// ptyFrom reads a pty-req. A client whose own input is not a terminal
// (ssh -tt with a script on stdin) sends a size of 0x0; it gets 80x24, as
// a terminal with no size would be useless to the program on it.
func ptyFrom(payload []byte) (*transport.PTY, bool) {
	var p ptyReq
	if ssh.Unmarshal(payload, &p) != nil {
		return nil, false
	}
	if p.Cols == 0 || p.Rows == 0 {
		p.Cols, p.Rows = 80, 24
	}
	return &transport.PTY{Term: p.Term, Width: int(min(p.Cols, 10000)), Height: int(min(p.Rows, 10000)), Modes: parseModes(p.Modes)}, true
}

// session serves a session channel: a shell, a command or sftp on the
// connection's server, recorded. who has been allowed a shell there, and
// the session ends when that stops being so.
func (s *Server) session(ctx context.Context, conn store.Connection, nch ssh.NewChannel, who access.Principal) {
	connName := conn.Name
	ch, reqs, err := nch.Accept()
	if err != nil {
		return
	}
	defer func() { _ = ch.Close() }()

	var req transport.SessionRequest
	var ss *shell.Session
	started := make(chan struct{})
	for r := range reqs {
		if ss != nil {
			s.sessionRequest(ss, r)
			continue
		}
		switch r.Type {
		case "pty-req":
			pty, ok := ptyFrom(r.Payload)
			if ok {
				req.PTY = pty
			}
			_ = r.Reply(ok, nil)
		case "env":
			var p struct{ Name, Value string }
			if ssh.Unmarshal(r.Payload, &p) == nil && shell.AllowedEnv(p.Name) && len(p.Value) <= 256 {
				if req.Env == nil {
					req.Env = map[string]string{}
				}
				req.Env[p.Name] = p.Value
			}
			if r.WantReply {
				_ = r.Reply(true, nil)
			}
		case "shell", "exec", "subsystem":
			var ok bool
			if req, ok = sessionKind(r, req); !ok {
				_ = r.Reply(false, nil)
				_, _ = fmt.Fprintf(ch.Stderr(), "airlock: only shells, commands and sftp are allowed\r\n")
				return
			}
			c, err := s.cfg.Store.GetConnection(connName)
			if err != nil || !c.AllowShell {
				_ = r.Reply(false, nil)
				return
			}
			ss, err = s.cfg.Shells.Start(ctx, who, c, req, shell.KindOf(req))
			if err != nil {
				_ = r.Reply(false, nil)
				_, _ = fmt.Fprintf(ch.Stderr(), "airlock: %s\r\n", shell.Detail(err))
				return
			}
			_ = r.Reply(true, nil)
			go func() {
				defer close(started)
				res := ss.Run(ch, ch, ch.Stderr())
				_ = ch.CloseWrite()
				if res.Exit.Signal != "" {
					_, _ = ch.SendRequest("exit-signal", false, ssh.Marshal(struct {
						Signal     string
						CoreDumped bool
						Message    string
						Lang       string
					}{res.Exit.Signal, false, "", ""}))
				} else {
					code := res.Exit.Code
					if code < 0 {
						code = 255
					}
					_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{uint32(code)}))
				}
				_ = ch.Close()
			}()
		default:
			// x11-req, auth-agent-req@openssh.com and anything else.
			if r.WantReply {
				_ = r.Reply(false, nil)
			}
		}
	}
	if ss != nil {
		ss.End(shell.ReasonClient)
		<-started
	}
}

// sessionKind fills in what a shell, exec or subsystem request runs. Only
// the sftp subsystem is allowed.
func sessionKind(r *ssh.Request, req transport.SessionRequest) (transport.SessionRequest, bool) {
	switch r.Type {
	case "exec":
		var p struct{ Command string }
		if ssh.Unmarshal(r.Payload, &p) != nil || p.Command == "" || len(p.Command) > shell.MaxCommand || strings.ContainsRune(p.Command, 0) {
			return req, false
		}
		req.Command = p.Command
	case "subsystem":
		var p struct{ Name string }
		if ssh.Unmarshal(r.Payload, &p) != nil || p.Name != "sftp" {
			return req, false
		}
		req.Subsystem, req.PTY = "sftp", nil
	}
	return req, true
}

// sessionRequest handles requests once the session runs.
func (s *Server) sessionRequest(ss *shell.Session, r *ssh.Request) {
	ok := false
	switch r.Type {
	case "window-change":
		var p windowChange
		if ssh.Unmarshal(r.Payload, &p) == nil {
			ss.Resize(int(p.Cols), int(p.Rows))
			ok = true
		}
	case "signal":
		var p struct{ Signal string }
		if ssh.Unmarshal(r.Payload, &p) == nil && shell.AllowedSignal(p.Signal) {
			ss.Signal(p.Signal)
			ok = true
		}
	}
	if r.WantReply {
		_ = r.Reply(ok, nil)
	}
}
