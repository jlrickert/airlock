package wire

import (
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
