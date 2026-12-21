// Package output prepares tool output for an agent: the connection's
// rewrite rules first, then redaction of well-known secret shapes, then
// truncation on a UTF-8 boundary.
package output

import (
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/jlrickert/airlock/internal/store"
)

type redaction struct {
	re   *regexp.Regexp
	with string
}

// redactions are applied to every result. They catch common secret shapes;
// they are a safety net, not a guarantee.
var redactions = []redaction{
	{regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`), "[redacted private key]"},
	// Every airlock secret: tokens of each kind (store.TokenPrefixes) and
	// single-use grants.
	{regexp.MustCompile(`\bal[a-z]_[A-Za-z0-9_-]{43}\b`), "[redacted airlock token]"},
	{regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`), "[redacted aws key id]"},
	{regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{36,255}\b`), "[redacted github token]"},
	{regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{22,255}\b`), "[redacted github token]"},
	{regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}\b`), "[redacted slack token]"},
	{regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{20,}\b`), "[redacted api key]"},
}

// Rewrite applies the connection's rewrite rules in order.
func Rewrite(s string, rules []store.Rewrite) string {
	for _, r := range rules {
		if r.From != "" {
			s = strings.ReplaceAll(s, r.From, r.To)
		}
	}
	return s
}

// Redact replaces well-known secret shapes.
func Redact(s string) string {
	for _, r := range redactions {
		s = r.re.ReplaceAllString(s, r.with)
	}
	return s
}

// Truncate cuts s to at most max bytes without splitting a UTF-8
// sequence, and reports whether it cut anything.
func Truncate(s string, max int) (string, bool) {
	if max < 0 || len(s) <= max {
		return s, false
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut], true
}

// Clean applies rewrite, redaction and truncation, in that order. Invalid
// UTF-8 is replaced so the result is always valid text.
func Clean(s string, rules []store.Rewrite, max int) (string, bool) {
	s = strings.ToValidUTF8(s, "\uFFFD")
	return Truncate(Redact(Rewrite(s, rules)), max)
}
