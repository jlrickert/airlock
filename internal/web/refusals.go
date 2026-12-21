package web

import (
	"errors"
	"net/http"
	"strings"

	"github.com/jlrickert/airlock/internal/owner"
	"github.com/jlrickert/airlock/internal/spec"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/wire"
)

// How a refused change is put to the owner: its message, and the status
// the page is answered with.

// upperFirst starts a message with a capital, unless it starts with a
// field name such as runner_mode.
func upperFirst(s string) string {
	first, _, _ := strings.Cut(s, " ")
	if s == "" || strings.ContainsAny(first, "_.") {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// userError says what went wrong with a store, vault or transport call in
// words for the owner, with the status to answer it with. ok is false for
// an error the page must not show: the gateway's log has it instead.
func userError(err error) (msg string, code int, ok bool) {
	c := owner.Code(err)
	status := statusOf(c)
	if c == wire.CodeInternal {
		return "", status, false
	}
	var pe *spec.ProblemError
	if errors.As(err, &pe) {
		return strings.Join(pe.Problems, " "), status, true
	}
	return strings.TrimPrefix(err.Error(), store.ErrInvalid.Error()+": "), status, true
}

// statusOf is the status a page answers an error code with. A request
// the owner can correct is 422, so the form shows again.
func statusOf(code string) int {
	switch code {
	case wire.CodeBadRequest, wire.CodeInvalid:
		return http.StatusUnprocessableEntity
	case wire.CodeUnauthorized:
		return http.StatusForbidden
	case wire.CodeNotFound:
		return http.StatusNotFound
	case wire.CodeConflict, wire.CodeInUse, wire.CodeStale:
		return http.StatusConflict
	case wire.CodeRateLimited:
		return http.StatusTooManyRequests
	case wire.CodeSealed:
		return http.StatusServiceUnavailable
	case wire.CodeUnreachable, wire.CodeAuthFailed, wire.CodeHostKey, wire.CodeBreaker, wire.CodeRunner:
		return http.StatusBadGateway
	}
	return http.StatusInternalServerError
}
