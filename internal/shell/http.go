package shell

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strings"

	"github.com/jlrickert/airlock/internal/access"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/transport"
	"github.com/jlrickert/airlock/internal/wire"
)

// CodeNotAllowed is the error code for a credential that may not open a
// shell on the connection it asked for.
const CodeNotAllowed = "shell_not_allowed"

// MaxCommand bounds a command's length.
const MaxCommand = 64 << 10

var (
	envNameRe = regexp.MustCompile(`^(LANG|LC_[A-Z]+|COLORTERM)$`)
	termRe    = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,64}$`)
	signalRe  = regexp.MustCompile(`^(INT|TERM|HUP|KILL|QUIT|USR1|USR2)$`)
)

// AllowedEnv reports whether an env request is passed on.
func AllowedEnv(name string) bool { return envNameRe.MatchString(name) }

// AllowedSignal reports whether a signal may be sent.
func AllowedSignal(name string) bool { return signalRe.MatchString(name) }

// Handler serves GET /shell/{connection} with "Connection: Upgrade",
// "Upgrade: airlock-shell/1" and the ShellOpen in Airlock-Shell.
// Bearer auth takes an agent token allowed shells on the connection, or
// an owner's single-use shell grant from POST /api/v1/shells. Owner and
// CLI tokens themselves are refused, so an owner's shell always passes
// the owner's approval.
func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+wire.ShellPath+"{connection}", s.serveShell)
	mux.HandleFunc(wire.ShellPath, func(w http.ResponseWriter, _ *http.Request) {
		wire.WriteError(w, http.StatusNotFound, wire.CodeBadRequest, "use GET /shell/{connection}")
	})
	return mux
}

// ParseOpen decodes and checks an OpenRequest header.
func ParseOpen(h string) (wire.ShellOpen, transport.SessionRequest, error) {
	var o wire.ShellOpen
	if h != "" {
		b, err := base64.RawURLEncoding.DecodeString(h)
		if err != nil || len(b) > MaxCommand+4096 {
			return o, transport.SessionRequest{}, errors.New(wire.ShellHeader + " must be base64url JSON")
		}
		if err := json.Unmarshal(b, &o); err != nil {
			return o, transport.SessionRequest{}, errors.New(wire.ShellHeader + " must be base64url JSON")
		}
	}
	if len(o.Command) > MaxCommand || strings.ContainsRune(o.Command, 0) {
		return o, transport.SessionRequest{}, errors.New("command too long or contains NUL")
	}
	req := transport.SessionRequest{Command: o.Command}
	if o.PTY {
		term := o.Term
		if term == "" {
			term = "xterm-256color"
		}
		if !termRe.MatchString(term) {
			return o, req, errors.New("bad terminal type")
		}
		cols, rows := o.Cols, o.Rows
		if cols <= 0 || rows <= 0 {
			cols, rows = 80, 24
		}
		req.PTY = &transport.PTY{Term: term, Width: min(cols, 10000), Height: min(rows, 10000)}
	}
	for k, v := range o.Env {
		if AllowedEnv(k) && len(v) <= 256 {
			if req.Env == nil {
				req.Env = map[string]string{}
			}
			req.Env[k] = v
		}
	}
	return o, req, nil
}

func (s *Service) serveShell(w http.ResponseWriter, r *http.Request) {
	if !wire.Upgrades(r, wire.ShellProtocol) {
		w.Header().Set("Upgrade", wire.ShellProtocol)
		wire.WriteError(w, http.StatusUpgradeRequired, wire.CodeBadRequest, "the shell endpoint needs Upgrade: "+wire.ShellProtocol+" (use airlock shell)")
		return
	}
	_, req, err := ParseOpen(r.Header.Get(wire.ShellHeader))
	if err != nil {
		wire.WriteError(w, http.StatusBadRequest, wire.CodeBadRequest, err.Error())
		return
	}
	secret, ok := wire.Bearer(r)
	if !ok {
		wire.WriteError(w, http.StatusUnauthorized, wire.CodeUnauthorized, "missing bearer token")
		return
	}
	name, kind := r.PathValue("connection"), KindOf(req)
	who, err := s.cfg.Access.Bearer(secret, wire.ClientAddr(r), access.EndpointShell)
	if errors.Is(err, access.ErrUnknown) {
		wire.WriteError(w, http.StatusUnauthorized, wire.CodeUnauthorized, "the shell endpoint takes an agent token allowed shells, or a grant from airlock shell")
		return
	}
	var conn store.Connection
	if err == nil {
		who, conn, err = s.cfg.Access.Allow(who, access.Action{Connection: name, Shell: true})
	}
	if err != nil {
		// Every refusal looks the same to the client.
		s.Refused(who, name, kind, err)
		wire.WriteError(w, http.StatusForbidden, CodeNotAllowed, "this credential may not open a shell on that connection")
		return
	}

	ss, err := s.Start(r.Context(), who, conn, req, kind)
	if err != nil {
		status, code, msg := http.StatusServiceUnavailable, wire.CodeUnavailable, transport.Neutral
		switch {
		case errors.Is(err, ErrBusy):
			status, code, msg = http.StatusTooManyRequests, wire.CodeBusy, ErrBusy.Error()
		case errors.Is(err, ErrNotAllowed):
			status, code, msg = http.StatusForbidden, CodeNotAllowed, ErrNotAllowed.Error()
		}
		if who.Kind == access.KindOwner {
			msg = Detail(err)
		}
		wire.WriteError(w, status, code, msg)
		return
	}
	nc, err := wire.Accept(w, wire.ShellProtocol)
	if err != nil {
		ss.Close()
		if errors.Is(err, http.ErrNotSupported) {
			wire.WriteError(w, http.StatusInternalServerError, wire.CodeUnavailable, "this server cannot upgrade the connection (HTTP/2 or a proxy?)")
		}
		return
	}
	defer func() { _ = nc.Close() }()
	fw := &wire.FrameWriter{W: nc}
	stdin, stdinW := io.Pipe()
	go func() {
		br := bufio.NewReaderSize(nc, 64<<10)
		for {
			t, p, err := wire.ReadFrame(br)
			if err != nil {
				_ = stdinW.CloseWithError(io.ErrUnexpectedEOF)
				ss.End(ReasonClient)
				return
			}
			switch t {
			case wire.FrameStdin:
				if _, err := stdinW.Write(p); err != nil {
					return
				}
			case wire.FrameEOF:
				_ = stdinW.Close()
			case wire.FrameResize:
				var sz wire.TermSize
				if json.Unmarshal(p, &sz) == nil {
					ss.Resize(sz.Cols, sz.Rows)
				}
			case wire.FrameSignal:
				if AllowedSignal(string(p)) {
					ss.Signal(string(p))
				}
			}
		}
	}()
	res := ss.Run(stdin, wire.FrameStream{F: fw, Type: wire.FrameStdout}, wire.FrameStream{F: fw, Type: wire.FrameStderr})
	_ = fw.JSON(wire.FrameExit, wire.ShellExit{Code: res.Exit.Code, Signal: res.Exit.Signal, Reason: res.Reason, Recording: res.Recording})
}
