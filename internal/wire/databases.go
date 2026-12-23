package wire

import (
	"strings"
	"time"

	"github.com/jlrickert/airlock/internal/store"
)

// A database is named in all of these as store.DatabaseRef writes it:
// server/name.

// ServerDatabases are the databases a server holds, as whoever asks may
// see them.
type ServerDatabases struct {
	Server    string           `json:"server"`
	Engine    string           `json:"engine"`
	Version   string           `json:"version"`
	Databases []ServerDatabase `json:"databases"`
}

// ServerDatabase is one database of a server.
type ServerDatabase struct {
	Name string `json:"name"`
	// Bytes is the server's estimate.
	Bytes int64 `json:"bytes,omitempty"`
	// Actions are what an agent may do with it, and Limited whether some of
	// its tables are kept back. The owner may do everything.
	Actions []string `json:"actions,omitempty"`
	Limited bool     `json:"limited,omitempty"`
}

// DatabaseContents is what a database holds, as whoever asks may see it.
type DatabaseContents struct {
	Database string          `json:"database"`
	Engine   string          `json:"engine"`
	Version  string          `json:"version"`
	Tables   []DatabaseTable `json:"tables"`
	Views    []string        `json:"views,omitempty"`
	Routines []string        `json:"routines,omitempty"`
	Events   []string        `json:"events,omitempty"`
}

// DatabaseTable is one table. Of one that is withheld only its name is
// given, and why.
type DatabaseTable struct {
	Name string `json:"name"`
	// Withheld says why nothing of the table may be taken: "denied by
	// policy" or "not granted". The owner sees which tables policies keep
	// from agents, and may take them all the same.
	Withheld string `json:"withheld,omitempty"`
	// Rows and Bytes are the server's estimates.
	Rows       int64            `json:"rows,omitempty"`
	Bytes      int64            `json:"bytes,omitempty"`
	PrimaryKey []string         `json:"primary_key,omitempty"`
	Columns    []DatabaseColumn `json:"columns,omitempty"`
	// PartOf are the tables it is a partition or a child of.
	PartOf []string `json:"part_of,omitempty"`
}

// DatabaseColumn is one column of a table.
type DatabaseColumn struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

// WithheldTable is a table an operation was refused over.
type WithheldTable struct {
	Name string `json:"name"`
	Why  string `json:"why"`
}

// DatabaseTest is a login that worked.
type DatabaseTest struct {
	Server  string        `json:"server"`
	Engine  string        `json:"engine"`
	Version string        `json:"version"`
	Took    time.Duration `json:"took"`
}

// DatabaseSelection narrows what a transfer, a backup or a restore takes.
// The zero value is the whole database.
type DatabaseSelection struct {
	// Tables and Exclude are patterns: a name (orders, audit.log), a glob
	// (orders_*) or a regular expression between slashes (/^log_/). Naming
	// tables leaves out views, routines and events unless those are asked
	// for.
	Tables  []string `json:"tables,omitempty"`
	Exclude []string `json:"exclude,omitempty"`
	// Views, Routines, Events and Triggers take or leave out every object
	// of the kind; unset leaves it to the tables chosen.
	Views    *bool `json:"views,omitempty"`
	Routines *bool `json:"routines,omitempty"`
	Events   *bool `json:"events,omitempty"`
	Triggers *bool `json:"triggers,omitempty"`
}

// DatabaseRows narrows the rows taken of each table.
type DatabaseRows struct {
	// Limit keeps the newest rows of each table, at most this many.
	Limit int `json:"limit,omitempty"`
	// Since and Until keep the rows whose time column is in [Since, Until).
	Since time.Time `json:"since,omitzero"`
	Until time.Time `json:"until,omitzero"`
	// TimeColumn is the time column of every table that has one of that
	// name, TimeColumns those of particular tables.
	TimeColumn  string            `json:"time_column,omitempty"`
	TimeColumns map[string]string `json:"time_columns,omitempty"`
	// Where is a raw SQL condition for particular tables. Only the owner
	// may give one.
	Where map[string]string `json:"where,omitempty"`
}

// What a transfer moves.
const (
	ContentAll       = "all"          // definitions and rows, replacing tables of the same names
	ContentStructure = "structure"    // definitions only, replacing them
	ContentReplace   = "replace_rows" // rows only, into tables that are there, cleared first
	ContentAppend    = "append_rows"  // rows only, added to what is there
)

// DatabaseContentKinds are what a transfer can move, the default first.
func DatabaseContentKinds() []string {
	return []string{ContentAll, ContentStructure, ContentReplace, ContentAppend}
}

// DatabaseTransfer asks to copy one database, or part of it, into another
// of the same engine.
type DatabaseTransfer struct {
	From    string `json:"from"`
	To      string `json:"to"`
	Content string `json:"content,omitempty"`
	DatabaseSelection
	DatabaseRows
	// Snapshot reads everything in one transaction.
	Snapshot bool `json:"snapshot,omitempty"`
	// CreateDatabase makes the destination when its server does not have it.
	CreateDatabase bool `json:"create_database,omitempty"`
	// NoRecovery skips the backup of what the destination would lose. Only
	// the owner may.
	NoRecovery bool `json:"no_recovery,omitempty"`
	DryRun     bool `json:"dry_run,omitempty"`
}

// DatabaseBackup asks for a backup kept on airlockd.
type DatabaseBackup struct {
	Database string `json:"database"`
	DatabaseSelection
	DatabaseRows
	Snapshot bool `json:"snapshot,omitempty"`
	DryRun   bool `json:"dry_run,omitempty"`
}

// DatabaseRestore asks to load a backup, or part of it, into a database.
type DatabaseRestore struct {
	Backup string `json:"backup"`
	To     string `json:"to"`
	DatabaseSelection
	// Replace restores into a database that holds something: what the
	// backup holds replaces what is there of the same names.
	Replace        bool `json:"replace,omitempty"`
	CreateDatabase bool `json:"create_database,omitempty"`
	NoRecovery     bool `json:"no_recovery,omitempty"`
	DryRun         bool `json:"dry_run,omitempty"`
}

// DatabaseMake asks to make an empty database.
type DatabaseMake struct {
	Database string `json:"database"`
}

// DatabaseDrop asks to drop a database, after a backup of all it holds.
type DatabaseDrop struct {
	Database string `json:"database"`
	// NoRecovery skips that backup. Only the owner may.
	NoRecovery bool `json:"no_recovery,omitempty"`
	DryRun     bool `json:"dry_run,omitempty"`
}

// JobPlan is what a job is going to do.
type JobPlan struct {
	Kind string `json:"kind"`
	// From is the database read, or the backup; To the database written or
	// dropped.
	From string `json:"from,omitempty"`
	To   string `json:"to,omitempty"`
	// Steps are what moves, in order.
	Steps []string `json:"steps"`
	// First is what happens before anything moves.
	First   []string `json:"first,omitempty"`
	Notices []string `json:"notices,omitempty"`
	// Bytes is about how much moves, by the server's estimates.
	Bytes int64 `json:"bytes,omitempty"`
}

// Kinds of job.
const (
	JobTransfer = "transfer"
	JobBackup   = "backup"
	JobRestore  = "restore"
	JobDrop     = "drop"
)

// States of a job.
const (
	JobRunning = "running"
	JobDone    = "done"
	JobFailed  = "failed"
	JobStopped = "stopped"
)

// DatabaseJob is a transfer, backup, restore or drop that runs, or has
// run, since airlockd started.
type DatabaseJob struct {
	ID    string `json:"id"`
	Kind  string `json:"kind"`
	From  string `json:"from,omitempty"`
	To    string `json:"to,omitempty"`
	State string `json:"state"`
	// By and ByKind say who started it. Only the owner is told.
	By      string    `json:"by,omitempty"`
	ByKind  string    `json:"by_kind,omitempty"`
	Started time.Time `json:"started"`
	Ended   time.Time `json:"ended,omitzero"`
	// Now is what it is doing: the steps that are running.
	Now []string `json:"now,omitempty"`
	// Finished and Total count its steps; Bytes is what it has moved.
	Finished int   `json:"finished"`
	Total    int   `json:"total"`
	Bytes    int64 `json:"bytes"`
	// Backup is the backup it made; Recovery the one it took first of what
	// the destination would lose.
	Backup   string   `json:"backup,omitempty"`
	Recovery string   `json:"recovery,omitempty"`
	Notices  []string `json:"notices,omitempty"`
	// Error is why it failed or stopped, and Failed the steps that did.
	Error  string       `json:"error,omitempty"`
	Failed []JobFailure `json:"failed,omitempty"`
}

// Running reports whether the job has yet to end.
func (j DatabaseJob) Running() bool { return j.State == JobRunning }

// JobFailure is a step that failed. Error is what the client program or
// the server said, which only the owner is told.
type JobFailure struct {
	Step  string `json:"step"`
	Error string `json:"error,omitempty"`
}

// JobStart answers a request for a job: the plan for a dry run, the job
// otherwise.
type JobStart struct {
	DryRun bool         `json:"dry_run,omitempty"`
	Plan   *JobPlan     `json:"plan,omitempty"`
	Job    *DatabaseJob `json:"job,omitempty"`
}

// Kinds of backup.
const (
	BackupKept     = "backup"
	BackupRecovery = "recovery" // taken before something was replaced
)

// Backup is a finished backup kept on airlockd.
type Backup struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
	// Database is the database it was taken of. Gone says that its server
	// is no longer recorded; whether the database is still on it, airlock
	// does not know.
	Database  string    `json:"database"`
	Gone      bool      `json:"server_gone,omitempty"`
	Engine    string    `json:"engine"`
	Version   string    `json:"server_version"`
	By        string    `json:"by,omitempty"` // only the owner is told
	ByKind    string    `json:"by_kind,omitempty"`
	Created   time.Time `json:"created"`
	Bytes     int64     `json:"bytes"`
	Size      int64     `json:"size"` // on disk
	Partial   bool      `json:"partial,omitempty"`
	Snapshot  bool      `json:"snapshot,omitempty"`
	WholeOnly bool      `json:"whole_only,omitempty"` // cannot be restored in part
	Tables    []string  `json:"tables"`
	RowsFrom  []string  `json:"filtered,omitempty"` // tables whose rows were narrowed
	// Withheld are tables of it the caller may not restore.
	Withheld []WithheldTable `json:"withheld,omitempty"`
}

// BackupList lists backups, newest first, and the room they take.
type BackupList struct {
	Backups []Backup `json:"backups"`
	Used    int64    `json:"used,omitempty"`
	Max     int64    `json:"max,omitempty"`
}

// DatabasePassword sets the password a database server is logged in to
// with.
type DatabasePassword struct {
	Password string `json:"password"`
}

// DatabaseRules say who may do what with a database, or with those of a
// server.
type DatabaseRules struct {
	// Policies are the ones about it.
	Policies []store.DatabasePolicy `json:"policies"`
	Uses     []DatabaseUse          `json:"uses"`
}

// DatabaseOffer is what a token may do with the databases of a server
// whose names match a pattern of Databases; "*" is every one.
type DatabaseOffer struct {
	Actions   []string `json:"actions"`
	Databases []string `json:"databases"`
}

func (o DatabaseOffer) String() string {
	on := strings.Join(o.Databases, ", ")
	if on == "*" {
		on = "every database"
	}
	return strings.Join(o.Actions, ", ") + ": " + on
}

// DatabaseUse is what one agent token may do with a database, or with
// some on a server.
type DatabaseUse struct {
	Token string `json:"token"`
	// Actions are what it may do with the database asked about, and Offers
	// what with which databases of a server.
	Actions []string        `json:"actions,omitempty"`
	Offers  []DatabaseOffer `json:"offers,omitempty"`
	// Refused are actions a grant gives and the rules on tables take back: a
	// token may not change what it may not take every table of.
	Refused []string `json:"refused,omitempty"`
	// Limited: something is kept back from it.
	Limited bool `json:"limited,omitempty"`
	// Around are its other grants that may reach what is, and that airlock
	// cannot judge: scripts and file tools on the same server.
	Around []string `json:"around,omitempty"`
}
