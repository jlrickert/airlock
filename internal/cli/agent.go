package cli

import (
	"encoding/json"
	"slices"
	"strings"
)

// routingParams are the arguments of a tool call that pick where it runs.
// On the command line they are --target and --dry-run.
var routingParams = []string{"target", "targets", "tags", "dry_run"}

// optionName is how a parameter is written as an option: --lines, and
// --dry-run style dashes are accepted for underscores.
func optionKey(opt string) string { return strings.ReplaceAll(opt, "-", "_") }

// toolOptions reads the options after "--" as the tool's parameters:
// --lines 5, --lines=5, --follow (a boolean), and a repeated option for an
// array.
func toolOptions(rest []string) (map[string]any, error) {
	out := map[string]any{}
	for i := 0; i < len(rest); i++ {
		arg := rest[i]
		if !strings.HasPrefix(arg, "--") || len(arg) == 2 {
			return nil, usagef("after --, parameters are options: --NAME VALUE (got %q)", arg)
		}
		name, val, hasVal := strings.Cut(arg[2:], "=")
		name = optionKey(name)
		if slices.Contains(routingParams, name) {
			return nil, usagef("--%s goes before the --: use --target or --dry-run", name)
		}
		next := func() (string, bool) {
			if hasVal {
				return val, true
			}
			if i+1 < len(rest) && !strings.HasPrefix(rest[i+1], "--") {
				i++
				return rest[i], true
			}
			return "", false
		}
		v, ok := next()
		var decoded any = true
		if ok {
			_ = json.Unmarshal(paramValue(v), &decoded)
		}
		if prev, dup := out[name]; dup {
			if list, isList := prev.([]any); isList {
				decoded = append(list, decoded)
			} else {
				decoded = []any{prev, decoded}
			}
		}
		out[name] = decoded
	}
	return out, nil
}

// briefly is the first line of a description, cut to fit a table.
func briefly(s string, limit int) string {
	s, _, _ = strings.Cut(strings.TrimSpace(s), "\n")
	if r := []rune(s); len(r) > limit {
		s = string(r[:limit-1]) + "…"
	}
	return s
}
