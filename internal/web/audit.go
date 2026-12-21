package web

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jlrickert/airlock/internal/audit"
)

// auditKnown are the attributes the table shows in a column of their
// own, and the one every record has.
var auditKnown = map[string]bool{audit.KeyActor: true, audit.KeyTool: true, audit.KeyTarget: true, audit.KeyOK: true,
	audit.KeyError: true, "duration_ms": true, "log": true}

type auditRow struct {
	Time                      time.Time
	Type, Actor, Tool, Target string
	Duration, Error, Other    string
	OK, HasOK                 bool
}

func auditRowOf(rec audit.Record) auditRow {
	row := auditRow{Time: rec.Time, Type: rec.Type, Actor: rec.Str(audit.KeyActor), Tool: rec.Str(audit.KeyTool),
		Target: rec.Str(audit.KeyTarget), Error: rec.Str(audit.KeyError)}
	row.OK, row.HasOK = rec.Attrs[audit.KeyOK].(bool)
	switch ms := rec.Attrs["duration_ms"].(type) {
	case int64:
		row.Duration = strconv.FormatInt(ms, 10) + " ms"
	case float64:
		row.Duration = strconv.FormatFloat(ms, 'f', 0, 64) + " ms"
	case nil:
	default:
		row.Duration = fmt.Sprint(ms) + " ms"
	}
	var other []string
	for _, k := range slices.Sorted(maps.Keys(rec.Attrs)) {
		if !auditKnown[k] {
			other = append(other, fmt.Sprintf("%s=%v", k, rec.Attrs[k]))
		}
	}
	row.Other = strings.Join(other, " ")
	return row
}

// auditRowsOf is the records newest first, as the page shows them.
func auditRowsOf(recs []audit.Record) []auditRow {
	rows := make([]auditRow, len(recs))
	for i, rec := range recs {
		rows[len(recs)-1-i] = auditRowOf(rec)
	}
	return rows
}
