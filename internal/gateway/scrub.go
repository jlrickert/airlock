package gateway

import (
	"cmp"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/jlrickert/airlock/internal/store"
)

const redacted = "[redacted]"

var (
	// runnerPathRe matches any word that mentions the runner's files.
	runnerPathRe = regexp.MustCompile(`\S*(\.airlock|airlock-run)\S*`)
	// absPathRe matches absolute paths. Agents only ever give paths
	// relative to a root, so an absolute path in a message came from the
	// target.
	absPathRe = regexp.MustCompile(`(^|[\s"'(=:,;])(/[^\s"'),;]*)`)
)

// scrub removes connection details from a runner message before an agent
// sees it: the host, port, user and home, root and interpreter paths, var
// values, the runner's own files and any absolute path. The runner's
// messages are written to be clean; this keeps the gateway from depending
// on that.
func scrub(msg string, conn store.Connection) string {
	var vals []string
	add := func(v string, minLen int) {
		if v = strings.TrimSpace(v); len(v) >= minLen {
			vals = append(vals, v)
		}
	}
	add(conn.Host, 1)
	add(conn.User, 1)
	if conn.Port != 0 {
		add(":"+strconv.Itoa(conn.Port), 1)
	}
	for _, p := range conn.Roots {
		add(p, 1)
	}
	for _, p := range conn.Interpreters {
		add(p, 1)
	}
	for _, v := range conn.Vars {
		add(v, 3) // shorter values would garble ordinary words
	}
	if len(vals) > 0 {
		slices.SortFunc(vals, func(a, b string) int { return cmp.Compare(len(b), len(a)) })
		quoted := make([]string, len(vals))
		for i, v := range vals {
			quoted[i] = regexp.QuoteMeta(v)
		}
		msg = regexp.MustCompile(`(?i)`+strings.Join(quoted, "|")).ReplaceAllString(msg, redacted)
	}
	msg = runnerPathRe.ReplaceAllString(msg, redacted)
	return absPathRe.ReplaceAllString(msg, "$1"+redacted)
}
