package wire

import (
	"github.com/jlrickert/airlock/internal/protocol"
)

// Report is the result of Test.
type TestReport struct {
	Connection   string          `json:"connection"`
	Arch         string          `json:"arch"`
	RunnerMode   string          `json:"runner_mode"`
	RunnerStatus string          `json:"runner_status"`
	RunnerSHA256 string          `json:"runner_sha256"`
	Probe        *protocol.Probe `json:"probe,omitempty"`
	DurationMS   int64           `json:"duration_ms"`
}

// Runner statuses in a Report.
const (
	RunnerCurrent   = "current"   // kept runner already matched
	RunnerInstalled = "installed" // kept runner was missing and was uploaded
	RunnerReplaced  = "replaced"  // kept runner differed and was replaced
	RunnerUploaded  = "uploaded"  // ephemeral runner uploaded for this call
	RunnerNone      = "none"      // runner mode none: nothing is placed
)
