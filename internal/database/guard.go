package database

import (
	"fmt"
	"strings"

	"github.com/jlrickert/siphon"

	"github.com/jlrickert/airlock/internal/wire"
)

// TablesError refuses an operation over tables the token may not take.
type TablesError struct {
	Database string
	Tables   []wire.WithheldTable
}

func (e *TablesError) Error() string {
	names := make([]string, len(e.Tables))
	for i, t := range e.Tables {
		names[i] = fmt.Sprintf("%s (%s)", t.Name, t.Why)
	}
	return fmt.Sprintf("tables of %s may not be taken: %s; exclude them", e.Database, strings.Join(names, ", "))
}

// guard is the rules as siphon asks them: of every table a move would
// take anything of, before it plans one.
func (r rules) guard(database string) siphon.Guard {
	return func(tables []siphon.GuardedTable) error {
		refused := &TablesError{Database: database}
		for _, t := range tables {
			if why := r.keeps(t.Object, t.Parents); why != "" {
				refused.Tables = append(refused.Tables, wire.WithheldTable{Name: t.String(), Why: why})
			}
		}
		if len(refused.Tables) > 0 {
			return refused
		}
		return nil
	}
}
