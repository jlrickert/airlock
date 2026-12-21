package api

import (
	"context"
	"net/http"
	"strconv"
	"time"

	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/wire"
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
	limit := wire.AuditDefaultLimit
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > wire.AuditMaxLimit {
			return badRequest("limit must be between 1 and %d", wire.AuditMaxLimit)
		}
		limit = n
	}
	var wait time.Duration
	if v := q.Get("wait"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < 0 || d > wire.AuditMaxWait {
			return badRequest("wait must be a duration up to %s", wire.AuditMaxWait)
		}
		wait = d
	}
	page := wire.AuditPage{Records: []audit.Record{}}
	if s.Records == nil {
		return ok(w, page)
	}
	f := audit.Filter{Connection: q.Get("connection"), Actor: q.Get("actor"), Tool: q.Get("tool"), Type: q.Get("type")}
	var recs []audit.Record
	if wait > 0 {
		ctx, cancel := context.WithTimeout(r.Context(), wait)
		defer cancel()
		recs, page.Next = s.Records.Wait(ctx, after, f, limit)
	} else {
		recs, page.Next = s.Records.Read(after, f, limit)
	}
	page.Records = nonNil(recs)
	return ok(w, page)
}
