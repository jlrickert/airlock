package wire

import "time"

// Approval error codes. The CLI exits with code 3 on denied and expired.
const (
	CodeApprovalDenied      = "approval_denied"
	CodeApprovalExpired     = "approval_expired"
	CodeApprovalUnavailable = "approval_unavailable"
)

// ApprovalInfo describes a change waiting for the owner's passkey.
type ApprovalInfo struct {
	ID      string    `json:"id"`
	URL     string    `json:"url"`
	Expires time.Time `json:"expires"`
	State   string    `json:"state"`
}

// ApprovalResult is the answer the change got once it ran.
type ApprovalResult struct {
	Status      int    `json:"status"`
	ContentType string `json:"content_type,omitempty"`
	Body        []byte `json:"body,omitempty"`
}

// ApprovalStatus is the 202 answer to a held change (Result empty) and
// the answer of GET /approvals/{id}.
type ApprovalStatus struct {
	Approval ApprovalInfo    `json:"approval"`
	Result   *ApprovalResult `json:"result,omitempty"`
}
