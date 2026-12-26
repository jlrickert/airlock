package api

import (
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/jlrickert/airlock/internal/access"
	"github.com/jlrickert/airlock/internal/approval"
	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/wire"
)

var errNoGUI = &httpError{status: http.StatusNotFound, body: wire.Error{Code: wire.CodeNotFound,
	Message: "this gateway has no web GUI to approve logins in; log in with --token-stdin and an owner token"}}

var errTooMany = &httpError{status: http.StatusTooManyRequests, body: wire.Error{Code: "rate_limited",
	Message: "too many login attempts; try again later"}}

// public serves an unauthenticated endpoint.
func (s *Server) public(h handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if err := h(w, r); err != nil {
			s.writeError(w, r, err)
		}
	})
}

func (s *Server) startDevice(w http.ResponseWriter, r *http.Request) error {
	if s.Devices == nil || s.WebURL == "" {
		return errNoGUI
	}
	key := "device:" + wire.ClientAddr(r)
	if !s.limiter().Allow(key) {
		return errTooMany
	}
	var in wire.DeviceStart
	if err := decode(r, &in); err != nil {
		return err
	}
	// Every start counts, so one address cannot fill the table.
	s.limiter().Fail(key)
	code, dev, interval, err := s.Devices.Start(in.Client, wire.ClientAddr(r))
	if errors.Is(err, approval.ErrFull) {
		return errTooMany
	}
	if err != nil {
		return err
	}
	uri := s.WebURL + "/device"
	return ok(w, wire.DeviceCode{
		DeviceCode: code, UserCode: dev.UserCode,
		VerificationURI: uri, VerificationURIComplete: uri + "?code=" + url.QueryEscape(dev.UserCode),
		ExpiresIn: int(time.Until(dev.Expires).Round(time.Second).Seconds()), Interval: int((interval + time.Second - 1) / time.Second),
	})
}

func (s *Server) deviceToken(w http.ResponseWriter, r *http.Request) error {
	if s.Devices == nil || s.WebURL == "" {
		return errNoGUI
	}
	key := "poll:" + wire.ClientAddr(r)
	if !s.limiter().Allow(key) {
		return errTooMany
	}
	var in wire.DeviceTokenRequest
	if err := decode(r, &in); err != nil {
		return err
	}
	outcome, secret, expires, err := s.Devices.Poll(in.DeviceCode, s.mintCLIToken)
	if err != nil {
		return err
	}
	if outcome != "" {
		if outcome == approval.Expired {
			// Unknown codes are guesses (or stale): count them.
			s.limiter().Fail(key)
		}
		writeJSON(w, http.StatusBadRequest, wire.DeviceError{Error: outcome})
		return nil
	}
	return ok(w, wire.DeviceToken{AccessToken: secret, TokenType: "Bearer",
		ExpiresIn: int(time.Until(expires).Round(time.Second).Seconds()), Expires: expires})
}

// mintCLIToken creates the session token for an approved device login.
func (s *Server) mintCLIToken(dev approval.Device) (string, time.Time, error) {
	who := audit.Actor{Name: audit.Owner, Kind: access.KindOwner, Via: audit.ViaAPI, Addr: dev.Addr}
	t, secret, err := s.Owner.CreateCLISession(who, dev.Client)
	if err != nil {
		return "", time.Time{}, err
	}
	return secret, t.Expires, nil
}

func (s *Server) endSession(w http.ResponseWriter, r *http.Request) error {
	t, _ := tokenFrom(r.Context())
	if t.Kind != store.TokenCLI {
		return badRequest("only CLI sessions end this way; revoke owner tokens with airlock token revoke")
	}
	if err := s.Owner.RevokeToken(who(r), t.Name); err != nil {
		return err
	}
	return noContent(w)
}
