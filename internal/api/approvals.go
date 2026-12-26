package api

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jlrickert/airlock/internal/approval"
	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/wire"
)

// exemptFromApproval are changes that give an agent nothing: reading a
// host key to show its fingerprint, checking a script without saving it,
// unsealing the vault, ending one's own CLI session, ending a tunnel
// grant, an open tunnel, an open shell or a login to the SSH endpoint,
// revoking an SSH certificate, stopping a job on a database, and planning
// one or testing a login, which only read.
var exemptFromApproval = map[string]bool{
	"POST " + wire.Prefix + "/hostkeys":              true,
	"POST " + wire.Prefix + "/scripts/validate":      true,
	"POST " + wire.Prefix + "/vault/unlock":          true,
	"DELETE " + wire.Prefix + "/session":             true,
	"DELETE " + wire.Prefix + "/tunnels/{id}":        true,
	"DELETE " + wire.Prefix + "/tunnels/open/{id}":   true,
	"DELETE " + wire.Prefix + "/shells/open/{id}":    true,
	"DELETE " + wire.Prefix + "/sshlogins/{id}":      true,
	"DELETE " + wire.Prefix + "/sshcerts/{serial}":   true,
	"DELETE " + wire.Prefix + "/jobs/{id}":           true,
	"POST " + wire.Prefix + "/jobs/{kind}/plan":      true,
	"POST " + wire.Prefix + "/dbservers/{name}/test": true,
}

func needsApproval(r *http.Request) bool {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	}
	// The catch-all answers 404 for unknown endpoints; nothing to hold.
	return r.Pattern != wire.Prefix+"/" && !exemptFromApproval[r.Pattern]
}

// hold keeps a change for approval and answers 202 with where to approve
// it. Once approved, the same handler runs it with the same token, if the
// token still exists then.
func (s *Server) hold(w http.ResponseWriter, r *http.Request, tok store.Token, h handler) error {
	if s.WebURL == "" {
		return &httpError{status: http.StatusServiceUnavailable, body: wire.Error{Code: wire.CodeApprovalUnavailable,
			Message: "changes need passkey approval, but this gateway has no web GUI to approve them in"}}
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxBody))
	if err != nil {
		return badRequest("request body too large or unreadable")
	}
	replay := func(ctx context.Context) approval.Result {
		rec := &recorder{header: http.Header{}}
		cur, err := s.Owner.Store.CurrentToken(tok)
		if err != nil {
			writeJSON(rec, http.StatusUnauthorized, map[string]wire.Error{"error": {Code: wire.CodeUnauthorized,
				Message: "the token that sent this change was revoked or expired before it was approved"}})
			return rec.result()
		}
		rr := r.Clone(context.WithValue(ctx, tokenKey{}, cur))
		rr.Body, rr.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
		if err := h(rec, rr); err != nil {
			s.writeError(rec, rr, err)
		}
		return rec.result()
	}
	c, err := s.Approvals.Add(approval.Change{Token: tok.Name, Method: r.Method, Path: shownPath(r.URL),
		ContentType: r.Header.Get("Content-Type"), Body: body, Addr: wire.ClientAddr(r)}, replay)
	if errors.Is(err, approval.ErrFull) {
		return &httpError{status: http.StatusTooManyRequests, body: wire.Error{Code: "rate_limited",
			Message: "too many changes are waiting for approval; approve or deny some first"}}
	}
	if err != nil {
		return err
	}
	s.Owner.Audit.Record(audit.Event{Type: approval.ChangeHeld, Actor: who(r), Subject: c.ID, Attrs: []any{"method", c.Method, "path", r.URL.Path}})
	writeJSON(w, http.StatusAccepted, wire.ApprovalStatus{Approval: s.approvalInfo(c)})
	return nil
}

// shownPath is the path an approval page shows: decoded, as the handler
// reads it, so an escaped name ("%64eploy") reads as the name it is.
func shownPath(u *url.URL) string {
	if u.RawQuery != "" {
		return u.Path + "?" + u.RawQuery
	}
	return u.Path
}

func (s *Server) approvalInfo(c approval.Change) wire.ApprovalInfo {
	return wire.ApprovalInfo{ID: c.ID, URL: s.WebURL + "/approvals/" + c.ID, Expires: c.Expires, State: c.State}
}

// approvalRequired reports whether a change with an owner credential must
// wait for the owner's passkey.
func (s *Server) approvalRequired(r *http.Request) (bool, error) {
	if s.Approvals == nil || !needsApproval(r) {
		return false, nil
	}
	return s.Owner.Store.CLIApprovalRequired()
}

// getApproval long-polls a held change for the token that sent it.
func (s *Server) getApproval(w http.ResponseWriter, r *http.Request) error {
	notFound := &httpError{status: http.StatusNotFound, body: wire.Error{Code: wire.CodeNotFound, Message: "no such approval"}}
	if s.Approvals == nil {
		return notFound
	}
	tok, _ := tokenFrom(r.Context())
	wait, err := parseWait(r.URL.Query().Get("wait"))
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(r.Context(), wait)
	defer cancel()
	c, res, err := s.Approvals.Wait(ctx, r.PathValue("id"), tok.Name)
	if errors.Is(err, approval.ErrUnknown) {
		return notFound
	}
	if err != nil {
		return err
	}
	out := wire.ApprovalStatus{Approval: s.approvalInfo(c)}
	if res != nil {
		out.Result = &wire.ApprovalResult{Status: res.Status, ContentType: res.ContentType, Body: res.Body}
	}
	return ok(w, out)
}

// parseWait reads a long-poll's wait=30s, capped at a minute.
func parseWait(v string) (time.Duration, error) {
	if v == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < 0 {
		return 0, badRequest("wait must be a duration such as 30s")
	}
	return min(d, time.Minute), nil
}

// recorder keeps what a replayed handler writes.
type recorder struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (r *recorder) Header() http.Header { return r.header }

func (r *recorder) WriteHeader(status int) {
	if r.status == 0 {
		r.status = status
	}
}

func (r *recorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.body.Write(b)
}

func (r *recorder) result() approval.Result {
	status := r.status
	if status == 0 {
		status = http.StatusOK
	}
	return approval.Result{Status: status, ContentType: strings.TrimSpace(r.header.Get("Content-Type")), Body: r.body.Bytes()}
}
