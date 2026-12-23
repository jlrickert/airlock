package database

import (
	"fmt"
	"slices"
	"strings"

	"github.com/jlrickert/siphon"
	"github.com/jlrickert/siphon/engine"
	"github.com/jlrickert/siphon/engine/mariadb"
	"github.com/jlrickert/siphon/engine/postgres"

	"github.com/jlrickert/airlock/internal/access"
	"github.com/jlrickert/airlock/internal/wire"
)

// chunkRows is the size above which a table is moved in several pieces at
// once.
const chunkRows = 100_000

func refuse(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrRequest}, args...)...)
}

// selection is what in chooses, as siphon takes it; nil is everything.
func selection(in wire.DatabaseSelection) siphon.Selection {
	include := func(b *bool) siphon.Include {
		switch {
		case b == nil:
			return siphon.IncludeAuto
		case *b:
			return siphon.IncludeYes
		}
		return siphon.IncludeNo
	}
	out := siphon.Objects{Tables: in.Tables, Exclude: in.Exclude, Views: include(in.Views), Routines: include(in.Routines),
		Events: include(in.Events), Triggers: include(in.Triggers)}
	if len(in.Tables)+len(in.Exclude) == 0 && in.Views == nil && in.Routines == nil && in.Events == nil && in.Triggers == nil {
		return nil
	}
	return out
}

// rows is how in narrows rows. A condition in SQL may read any table, so
// an agent may not give one.
func rows(db access.Database, in wire.DatabaseRows) (siphon.Rows, error) {
	if db.Held && len(in.Where) > 0 {
		return siphon.Rows{}, refuse("only the owner may give conditions in SQL; use limit, since and until")
	}
	return siphon.Rows{Limit: in.Limit, Since: in.Since, Until: in.Until, TimeColumn: in.TimeColumn,
		TimeColumns: in.TimeColumns, Where: in.Where}, nil
}

// reading is how the source is read. A snapshot takes more than tables,
// PostgreSQL's large objects among it, which no rule names: it is refused
// wherever rules keep a table back.
func reading(db access.Database, snapshot bool) (engine.Read, error) {
	switch {
	case !snapshot:
		return engine.PerTable{ChunkRows: chunkRows}, nil
	case db.Rules.Any():
		return nil, refuse("%s has tables this token may not take, so it cannot be read as one snapshot", db.Ref())
	}
	return engine.Snapshot{}, nil
}

func content(name string) (engine.Content, error) {
	switch name {
	case "", wire.ContentAll:
		return engine.ContentAll, nil
	case wire.ContentStructure:
		return engine.ContentStructure, nil
	case wire.ContentReplace:
		return engine.ContentDataReplace, nil
	case wire.ContentAppend:
		return engine.ContentDataAppend, nil
	}
	return 0, refuse("content must be one of %s", strings.Join(wire.DatabaseContentKinds(), ", "))
}

// stepName names a step for people: "data orders (part 2)".
func stepName(phase engine.Phase, covers engine.Coverage, chunk int) string {
	name := string(phase)
	if covers.Table != "" {
		name += " " + covers.Table
	}
	if chunk > 0 {
		name += fmt.Sprintf(" (part %d)", chunk)
	}
	return name
}

// planOf describes a prepared move.
func planOf(kind, from, to string, steps []engine.Step, notices []string) wire.JobPlan {
	out := wire.JobPlan{Kind: kind, From: from, To: to, Steps: make([]string, 0, len(steps)), Notices: notices}
	for _, s := range steps {
		out.Steps = append(out.Steps, stepName(s.Phase, s.Covers, s.Chunk))
		out.Bytes += s.Estimate
	}
	return out
}

// ownersNotices are the notices that name what is on a server or on the
// gateway, and not only what was asked for: an agent does not get them.
var ownersNotices = []string{siphon.NoticeCreatedDatabase, siphon.NoticeToolMissing,
	postgres.NoticeCharsetNotKept, postgres.NoticeCollationNotKept, mariadb.NoticeCharsetNotKept, mariadb.NoticeCollationNotKept}

// texts are the notices as who may read them.
func texts(who access.Principal, notices []engine.Notice) []string {
	var out []string
	for _, n := range notices {
		if !isOwner(who) && slices.Contains(ownersNotices, n.Code) {
			continue
		}
		text := n.Text
		if n.Code == siphon.NoticeCreatedDatabase {
			// siphon names the server by the whole of SERVER/DATABASE.
			text = "made the destination, which its server did not have"
		}
		if !slices.Contains(out, text) {
			out = append(out, text)
		}
	}
	return out
}
