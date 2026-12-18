package api

import (
	"context"
	"net/http"
	"strconv"
	"time"

	"github.com/jlrickert/airlock/internal/audit"
)

// AuditPage is GET /audit's response. Pass Next as after to continue.
type AuditPage struct {
	Records []audit.Record `json:"records"`
	Next    uint64         `json:"next"`
}

// Audit limits.
const (
	AuditDefaultLimit = 100
	AuditMaxLimit     = 2000
	AuditMaxWait      = 60 * time.Second
)

// auditRecords serves recent audit records: the newest limit matches, or
// with after the matches newer than that sequence number. With wait it
// long-polls until a match arrives or wait passes.
func (s *Server) auditRecords(w http.ResponseWriter, r *http.Request) error {
	q := r.URL.Query()
	var after uint64
	if v := q.Get("after"); v != "" {
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			return badRequest("after must be a sequence number")
		}
		after = n
	}
	limit := AuditDefaultLimit
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > AuditMaxLimit {
			return badRequest("limit must be between 1 and %d", AuditMaxLimit)
		}
		limit = n
	}
	var wait time.Duration
	if v := q.Get("wait"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < 0 || d > AuditMaxWait {
			return badRequest("wait must be a duration up to %s", AuditMaxWait)
		}
		wait = d
	}
	page := AuditPage{Records: []audit.Record{}}
	if s.Audit == nil {
		return ok(w, page)
	}
	f := audit.Filter{Connection: q.Get("connection"), Tool: q.Get("tool")}
	var recs []audit.Record
	if wait > 0 {
		ctx, cancel := context.WithTimeout(r.Context(), wait)
		defer cancel()
		recs, page.Next = s.Audit.Wait(ctx, after, f, limit)
	} else {
		recs, page.Next = s.Audit.Read(after, f, limit)
	}
	page.Records = nonNil(recs)
	return ok(w, page)
}
