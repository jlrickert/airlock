package api

import (
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/jlrickert/airlock/internal/live"
	"github.com/jlrickert/airlock/internal/recording"
	"github.com/jlrickert/airlock/internal/wire"
)

var errNoShells = &httpError{status: http.StatusNotFound, body: wire.Error{Code: wire.CodeNotFound,
	Message: "shells are not enabled on this gateway"}}

// createShell issues a single-use shell grant for the calling owner or
// CLI session. Like every owner change it waits for the passkey when
// approval is on, so each airlock shell is approved once.
func (s *Server) createShell(w http.ResponseWriter, r *http.Request) error {
	var in wire.ShellRequest
	if err := decode(r, &in); err != nil {
		return err
	}
	tok, _ := tokenFrom(r.Context())
	g, err := s.Owner.GrantShell(who(r), tok, in.Connection)
	if err != nil {
		return err
	}
	return created(w, g)
}

func (s *Server) listShells(w http.ResponseWriter, _ *http.Request) error {
	if s.Owner.Shells == nil {
		return errNoShells
	}
	return ok(w, wire.ShellStatus{Sessions: s.Owner.Live.Shells(), Limits: limitView(s.Owner.Shells.Limits())})
}

// endShell ends an open session. It only takes access away, so it needs
// no approval.
func (s *Server) endShell(w http.ResponseWriter, r *http.Request) error {
	if s.Owner.Shells == nil {
		return errNoShells
	}
	if err := s.Owner.End(who(r), live.Shell, r.PathValue("id")); err != nil {
		return err
	}
	return noContent(w)
}

// listRecordings lists recordings (details only, no content).
func (s *Server) listRecordings(w http.ResponseWriter, r *http.Request) error {
	if s.Owner.Recordings == nil {
		return errNoShells
	}
	q := r.URL.Query()
	f := recording.Filter{Connection: q.Get("connection"), Who: q.Get("who")}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return badRequest("limit must be a positive number")
		}
		f.Limit = n
	}
	if v := q.Get("since"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			return badRequest("since must be an RFC 3339 time")
		}
		f.Since = t
	}
	l, err := s.Owner.Recordings.List(f)
	if err != nil {
		return err
	}
	return ok(w, nonNil(l))
}

// recordingAccess hands out a single-use pass to read a recording. A
// recording may hold anything typed in a session, passwords included, so
// reading one is approved like exporting credentials: the pass comes from
// a POST (held for the owner's passkey), and the content from a GET that
// presents it.
func (s *Server) recordingAccess(w http.ResponseWriter, r *http.Request) error {
	tok, _ := tokenFrom(r.Context())
	pass, err := s.Owner.RecordingPass(who(r), tok, r.PathValue("id"))
	if err != nil {
		return err
	}
	return created(w, pass)
}

// getRecording streams a recording's asciicast file to a holder of a
// pass from recordingAccess.
func (s *Server) getRecording(w http.ResponseWriter, r *http.Request) error {
	id := r.PathValue("id")
	tok, _ := tokenFrom(r.Context())
	f, info, err := s.Owner.ReadRecording(who(r), id, "api", &tok, r.Header.Get(wire.RecordingAccessHeader))
	if err != nil {
		return err
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/x-asciicast")
	w.Header().Set("Content-Length", strconv.FormatInt(info.Size, 10))
	w.Header().Set("Content-Disposition", `attachment; filename="`+id+`.cast"`)
	_, err = io.Copy(w, io.LimitReader(f, info.Size))
	return err
}
