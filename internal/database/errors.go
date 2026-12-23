package database

import (
	"context"
	"errors"
	"fmt"

	"github.com/jlrickert/siphon"
	"github.com/jlrickert/siphon/engine"

	"github.com/jlrickert/airlock/internal/access"
	"github.com/jlrickert/airlock/internal/live"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/transport"
	"github.com/jlrickert/airlock/internal/vault"
	"github.com/jlrickert/airlock/internal/wire"
)

// Why a request is refused, besides what package access and siphon say.
var (
	// ErrRequest means the request asks for something that cannot be.
	ErrRequest = errors.New("invalid request")
	// ErrBusy means too much is running, or something already writes to
	// the destination.
	ErrBusy = errors.New("busy")
	// ErrNoJob and ErrNoBackup mean there is none by that ID, or none the
	// caller may see.
	ErrNoJob    = errors.New("no such job")
	ErrNoBackup = errors.New("no such backup")
	// ErrNoRoom means the backups have reached their size limit.
	ErrNoRoom = errors.New("the backups have reached their size limit")
)

// stopped is the error of a job that was ended before it was done.
type stopped string

func (s stopped) Error() string {
	switch string(s) {
	case live.ReasonRevoked:
		return "stopped: its token was revoked, or no longer allows it"
	case live.ReasonEnded:
		return "stopped by the owner"
	case live.ReasonShutdown:
		return "stopped: airlockd shut down"
	case live.ReasonMax:
		return "stopped: it ran for longer than a job may"
	}
	return "stopped"
}

// Neutral says why something failed in words an agent may read: about
// what it asked, and never what a server, a client program or the gateway
// said.
func Neutral(err error) string {
	var tables *TablesError
	var stop stopped
	var failed *siphon.Failure
	switch {
	case err == nil:
		return ""
	case errors.As(err, &tables):
		return tables.Error()
	case errors.As(err, &stop):
		return stop.Error()
	case errors.Is(err, ErrRequest), errors.Is(err, ErrBusy), errors.Is(err, ErrNoJob),
		errors.Is(err, ErrNoBackup), errors.Is(err, ErrNoRoom):
		return err.Error()
	case errors.Is(err, access.ErrGone):
		return "the token, or what it may do, changed"
	case errors.Is(err, access.ErrScope), errors.Is(err, access.ErrNoDest):
		return "the database is not available to this token for that; see db_list"
	case errors.As(err, &failed):
		return fmt.Sprintf("%d of %d steps failed; the owner can see why", len(failed.Steps), failed.Total)
	case errors.Is(err, siphon.ErrInvalidRequest), errors.Is(err, siphon.ErrNoSuchObject), errors.Is(err, engine.ErrUnsupported):
		// These are about the selection, in the caller's own words.
		var op *siphon.OpError
		if errors.As(err, &op) {
			return op.Err.Error()
		}
		return err.Error()
	case errors.Is(err, siphon.ErrSameDatabase):
		return siphon.ErrSameDatabase.Error()
	case errors.Is(err, siphon.ErrNoSuchDatabase):
		return "the database does not exist on its server; a destination can be made with create_database, when the token may create it"
	case errors.Is(err, siphon.ErrDatabaseExists):
		return "the database is there already"
	case errors.Is(err, siphon.ErrNotEmpty):
		return "the destination is not empty; replace restores over what it holds"
	case errors.Is(err, siphon.ErrRestoreWhole):
		return "the backup can only be restored whole"
	case errors.Is(err, siphon.ErrCorrupt), errors.Is(err, siphon.ErrNotBackup):
		return "the backup's files are damaged"
	case errors.Is(err, ErrPrograms), errors.Is(err, siphon.ErrToolNotFound):
		return "the gateway has no usable client programs for this engine"
	case errors.Is(err, vault.ErrSealed), errors.Is(err, transport.ErrUnreachable), errors.Is(err, transport.ErrAuth),
		errors.Is(err, transport.ErrHostKey), errors.Is(err, transport.ErrBreaker), errors.Is(err, transport.ErrTunnel),
		errors.Is(err, store.ErrNotFound), errors.Is(err, context.DeadlineExceeded):
		return "the database is not available right now"
	}
	return "it failed; the owner can see why"
}

// Code is the wire code that answers err to the owner, or "" when the
// failure is not one of this package's.
func Code(err error) string {
	var tables *TablesError
	var stop stopped
	var op *siphon.OpError
	switch {
	case errors.Is(err, ErrNoJob), errors.Is(err, ErrNoBackup):
		return wire.CodeNotFound
	case errors.Is(err, ErrBusy):
		return wire.CodeBusy
	case errors.As(err, &tables), errors.Is(err, ErrRequest), errors.Is(err, ErrNoRoom),
		errors.Is(err, access.ErrScope), errors.Is(err, access.ErrNoDest),
		errors.Is(err, siphon.ErrInvalidRequest), errors.Is(err, siphon.ErrNoSuchObject), errors.Is(err, engine.ErrUnsupported),
		errors.Is(err, siphon.ErrSameDatabase), errors.Is(err, siphon.ErrReadOnly), errors.Is(err, siphon.ErrNoSuchDatabase),
		errors.Is(err, siphon.ErrDatabaseExists),
		errors.Is(err, siphon.ErrNotEmpty), errors.Is(err, siphon.ErrRestoreWhole):
		return wire.CodeInvalid
	case errors.As(err, &op), errors.As(err, &stop), errors.Is(err, ErrPrograms), errors.Is(err, siphon.ErrCorrupt):
		return wire.CodeDatabase
	}
	return ""
}
