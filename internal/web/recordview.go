package web

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jlrickert/airlock/internal/owner"
	"github.com/jlrickert/airlock/internal/recording"
	"github.com/jlrickert/airlock/internal/wire"
)

// The viewer page needs inline styles: xterm.js draws the terminal with
// <style> elements it adds. Scripts stay as strict as everywhere else.
const viewerCSP = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; " +
	"font-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; " +
	"base-uri 'none'; object-src 'none'"

// streamPoll is how often an open session's transcript is read again, and
// streamPing how often a quiet stream says it is still there.
var (
	streamPoll = 200 * time.Millisecond
	streamPing = 15 * time.Second
)

type recordingView struct {
	recording.Info
	CSRF string
	// Live is true while the session is open.
	Live bool
}

// shellOpen reports whether the session that writes a transcript is open.
func (s *Server) shellOpen(id string) bool {
	if s.cfg.Owner.Shells == nil {
		return false
	}
	for _, o := range s.cfg.Owner.Live.Shells() {
		if o.ID == id {
			return true
		}
	}
	return false
}

// recordingPage shows one transcript as the terminal showed it, live while
// the session is open. What was printed may be secret, so it needs a fresh
// sign-in (as Download does) and is audited.
func (s *Server) recordingPage(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	f, info, err := s.cfg.Owner.ReadRecording(who(r), id, "view", nil, "")
	if owner.Code(err) == wire.CodeNotFound {
		s.notFound(w, r)
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	_ = f.Close()
	v := s.newView(r, info.Who+" on "+info.Connection, "/recordings")
	v.Data = recordingView{Info: info, CSRF: v.CSRF, Live: s.shellOpen(id)}
	w.Header().Set("Content-Security-Policy", viewerCSP)
	s.render(w, "recording", v, http.StatusOK)
}

// recordingStream sends a transcript as server-sent events: "start" with
// the terminal's size and whether there was one, then "o" (output), "r" (a resize, WxH) and "m" (a
// note), and "end" once the session is over and all of it was sent.
// Input events are never sent: what was typed may be a password, and only
// the download holds it. While the session is open the file is read again
// as it grows.
func (s *Server) recordingStream(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !recording.ValidID(id) {
		s.notFound(w, r)
		return
	}
	f, _, err := s.cfg.Owner.Recordings.Open(id)
	if errors.Is(err, fs.ErrNotExist) {
		s.notFound(w, r)
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	defer f.Close()
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	rc := http.NewResponseController(w)
	send := func(event, data string) error {
		if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, data); err != nil {
			return err
		}
		return rc.Flush()
	}

	rd := bufio.NewReader(f)
	var line []byte
	first := true
	// drain sends every whole line there is now.
	drain := func() error {
		for {
			b, err := rd.ReadBytes('\n')
			line = append(line, b...)
			if errors.Is(err, io.EOF) {
				return nil
			}
			if err != nil {
				return err
			}
			if err := s.sendEvent(send, line, first); err != nil {
				return err
			}
			first, line = false, line[:0]
		}
	}
	tick := time.NewTicker(streamPoll)
	defer tick.Stop()
	quiet := time.Now()
	for {
		open := s.shellOpen(id)
		if err := drain(); err != nil {
			return
		}
		if !open {
			// The session was over before this read, so it has all of it.
			_ = send("end", "{}")
			return
		}
		select {
		case <-r.Context().Done():
			return
		case now := <-tick.C:
			if now.Sub(quiet) >= streamPing {
				if _, err := io.WriteString(w, ": still here\n\n"); err != nil || rc.Flush() != nil {
					return
				}
				quiet = now
			}
		}
	}
}

// sendEvent turns one line of a transcript into an event; the first line
// is the header.
func (s *Server) sendEvent(send func(event, data string) error, line []byte, header bool) error {
	if header {
		var hd struct {
			Width, Height int
			Env           map[string]string
		}
		if err := json.Unmarshal(line, &hd); err != nil {
			return err
		}
		if hd.Width <= 0 || hd.Height <= 0 {
			hd.Width, hd.Height = 80, 24
		}
		// A session with a terminal has TERM. Without one, a program ends
		// its lines with a bare line feed, which the viewer turns into a
		// new line as a terminal would have.
		tty := hd.Env["TERM"] != ""
		return send("start", fmt.Sprintf(`{"cols":%d,"rows":%d,"tty":%t}`, hd.Width, hd.Height, tty))
	}
	var ev []json.RawMessage
	if err := json.Unmarshal(line, &ev); err != nil || len(ev) != 3 {
		return nil // a damaged line is skipped
	}
	var code string
	if json.Unmarshal(ev[1], &code) != nil {
		return nil
	}
	switch code {
	case "o", "m":
		// The data is a JSON string already: one line, safe in an event.
		return send(code, string(ev[2]))
	case "r":
		var size string
		if json.Unmarshal(ev[2], &size) != nil {
			return nil
		}
		w, hgt, ok := strings.Cut(size, "x")
		cols, err1 := strconv.Atoi(w)
		rows, err2 := strconv.Atoi(hgt)
		if !ok || err1 != nil || err2 != nil || cols <= 0 || rows <= 0 {
			return nil
		}
		return send("r", fmt.Sprintf(`{"cols":%d,"rows":%d}`, cols, rows))
	}
	return nil // "i": what was typed stays in the file
}
