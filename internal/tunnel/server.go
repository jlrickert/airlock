package tunnel

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/jlrickert/airlock/internal/access"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/transport"
	"github.com/jlrickert/airlock/internal/wire"
)

// CodeNotAllowed is the error code for a credential that may not open
// the tunnel it asked for.
const CodeNotAllowed = "tunnel_not_allowed"

// Handler serves GET /tunnel/{connection}?port=N with
// "Connection: Upgrade" and "Upgrade: airlock-tunnel/1". Bearer auth takes
// an agent token that lists the service or port, or an owner's grant for
// exactly that connection and service or port. Owner and CLI tokens
// themselves are refused, so a tunnel always passes the owner's approval.
func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+wire.TunnelPath+"{connection}", s.serveTunnel)
	mux.HandleFunc(wire.TunnelPath, func(w http.ResponseWriter, _ *http.Request) {
		wire.WriteError(w, http.StatusNotFound, wire.CodeBadRequest, "use GET /tunnel/{connection}?service=NAME or ?port=N")
	})
	return mux
}

func (s *Service) serveTunnel(w http.ResponseWriter, r *http.Request) {
	if !wire.Upgrades(r, wire.TunnelProtocol) {
		w.Header().Set("Upgrade", wire.TunnelProtocol)
		wire.WriteError(w, http.StatusUpgradeRequired, wire.CodeBadRequest, "the tunnel endpoint needs Upgrade: "+wire.TunnelProtocol+" (use airlock tunnel open)")
		return
	}
	name := r.PathValue("connection")
	q := r.URL.Query()
	req := Request{Service: q.Get("service")}
	if req.Service == "" {
		var err error
		if req.Port, err = strconv.Atoi(q.Get("port")); err != nil || req.Port < 1 || req.Port > 65535 {
			wire.WriteError(w, http.StatusBadRequest, wire.CodeBadRequest, "give service=NAME or port=1-65535")
			return
		}
	} else if q.Has("port") || !store.ServiceNameRe.MatchString(req.Service) {
		wire.WriteError(w, http.StatusBadRequest, wire.CodeBadRequest, "give one of service=NAME and port=N")
		return
	}
	secret, ok := wire.Bearer(r)
	if !ok {
		wire.WriteError(w, http.StatusUnauthorized, wire.CodeUnauthorized, "missing bearer token")
		return
	}
	who, err := s.cfg.Access.Bearer(secret, wire.ClientAddr(r), access.EndpointTunnel)
	if errors.Is(err, access.ErrUnknown) {
		wire.WriteError(w, http.StatusUnauthorized, wire.CodeUnauthorized, "the tunnel endpoint takes an agent token with services or tunnel ports, or a grant from airlock tunnel open")
		return
	}
	if who.Kind == access.KindAgent {
		// An agent's command is known only by what its CLI says.
		req.Entry = CleanEntry(r.Header.Get(wire.TunnelEntryHeader))
		if id := r.Header.Get(wire.TunnelSessionHeader); sessionRe.MatchString(id) {
			who.Command = "cli_" + id
		}
	} else {
		// An owner's is what its grant was approved with.
		req.Entry = who.Entry()
	}
	var conn store.Connection
	if err == nil {
		who, conn, err = s.cfg.Access.Allow(who, req.Action(name))
	}
	if err != nil {
		// Every refusal looks the same to the client.
		s.Refused(who, name, req, err)
		wire.WriteError(w, http.StatusForbidden, CodeNotAllowed, "this credential may not open that tunnel")
		return
	}

	tun, err := s.Open(r.Context(), who, conn, req)
	if err != nil {
		status, code, msg := http.StatusServiceUnavailable, wire.CodeUnavailable, transport.Neutral
		if errors.Is(err, ErrBusy) {
			status, code, msg = http.StatusTooManyRequests, wire.CodeBusy, ErrBusy.Error()
		}
		if who.Kind == access.KindOwner {
			msg = Detail(err)
		}
		wire.WriteError(w, status, code, msg)
		return
	}
	client, err := wire.Accept(w, wire.TunnelProtocol)
	if err != nil {
		tun.Close()
		if errors.Is(err, http.ErrNotSupported) {
			wire.WriteError(w, http.StatusInternalServerError, wire.CodeUnavailable, "this server cannot upgrade the connection (HTTP/2 or a proxy?)")
		}
		return
	}
	tun.Serve(client)
}
