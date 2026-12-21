package sshtransport

import (
	"cmp"
	"slices"
	"strings"

	"github.com/jlrickert/airlock/internal/protocol"
	"github.com/jlrickert/airlock/internal/store"
)

// redactMin is the shortest secret value replaced in output: shorter ones
// would blank out ordinary text.
const redactMin = 4

// redacted stands in for a secret value in output.
const redacted = "[redacted]"

// redactor hides secret values in text. The zero value changes nothing.
type redactor struct {
	r    *strings.Replacer
	vals []string // longest first
}

// tail also hides a secret's start at the end of output that was cut.
func (r redactor) tail(s string) string {
	for _, v := range r.vals {
		for n := len(v) - 1; n >= redactMin; n-- {
			if strings.HasSuffix(s, v[:n]) {
				return s[:len(s)-n] + redacted
			}
		}
	}
	return s
}

func (r redactor) apply(s string) string {
	if r.r == nil || s == "" {
		return s
	}
	return r.r.Replace(s)
}

// response redacts the text a script or the runner wrote.
func (r redactor) response(resp protocol.Response) protocol.Response {
	if r.r == nil {
		return resp
	}
	resp.Stdout = r.apply(resp.Stdout)
	resp.Stderr = r.apply(resp.Stderr)
	if resp.Truncated {
		resp.Stdout, resp.Stderr = r.tail(resp.Stdout), r.tail(resp.Stderr)
	}
	if resp.Error != nil {
		e := *resp.Error
		e.Message = r.apply(e.Message)
		resp.Error = &e
	}
	return resp
}

// err redacts an error's text, keeping what it wraps for errors.Is.
func (r redactor) err(err error) error {
	if r.r == nil || err == nil {
		return err
	}
	msg := err.Error()
	if red := r.apply(msg); red != msg {
		return redactedError{msg: red, err: err}
	}
	return err
}

type redactedError struct {
	msg string
	err error
}

func (e redactedError) Error() string { return e.msg }
func (e redactedError) Unwrap() error { return e.err }

// newRedactor replaces each value of redactMin characters or more, the
// longest first, so a secret that contains another is hidden whole.
func newRedactor(secrets map[string]string) redactor {
	var vals []string
	for _, v := range secrets {
		if len(v) >= redactMin {
			vals = append(vals, v)
		}
	}
	if len(vals) == 0 {
		return redactor{}
	}
	slices.SortFunc(vals, func(a, b string) int { return cmp.Or(len(b)-len(a), strings.Compare(a, b)) })
	vals = slices.Compact(vals)
	pairs := make([]string, 0, 2*len(vals))
	for _, v := range vals {
		pairs = append(pairs, v, redacted)
	}
	return redactor{r: strings.NewReplacer(pairs...), vals: vals}
}

// withSecrets opens the connection's secrets into req and returns the
// redactor for what comes back. A connection without secrets needs no
// open vault for this.
func (t *Transport) withSecrets(conn store.Connection, req protocol.Request) (protocol.Request, redactor, error) {
	req.Secrets = nil
	if len(conn.Secrets) == 0 {
		return req, redactor{}, nil
	}
	k, err := t.cfg.Vault.Keyring()
	if err != nil {
		return req, redactor{}, err
	}
	secrets, err := t.cfg.Store.ConnectionSecrets(conn.Name, k)
	if err != nil {
		return req, redactor{}, err
	}
	req.Secrets = secrets
	return req, newRedactor(secrets), nil
}
