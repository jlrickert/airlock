package web

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jlrickert/airlock/internal/spec"
	"github.com/jlrickert/airlock/internal/store"
)

// parseServices reads the services field: one service per line, written
// "name = port 5432", "name = socket /run/x.sock" or
// "name = script NAME key=value ...", then optional time limits
// "idle_timeout=3h max_duration=72h", with an optional description after
// " # ".
func parseServices(text string) (map[string]store.Service, error) {
	var out map[string]store.Service
	for i, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		bad := func(why string) (map[string]store.Service, error) {
			return nil, fmt.Errorf("Services, line %d: %s", i+1, why)
		}
		var svc store.Service
		if body, desc, ok := strings.Cut(line, " # "); ok {
			line, svc.Description = strings.TrimSpace(body), strings.TrimSpace(desc)
		}
		name, rest, ok := strings.Cut(line, "=")
		var words []string
		for _, w := range strings.Fields(rest) {
			k, v, _ := strings.Cut(w, "=")
			var lim *spec.Duration
			switch k {
			case "idle_timeout":
				lim = &svc.IdleTimeout
			case "max_duration":
				lim = &svc.MaxDuration
			default:
				words = append(words, w)
				continue
			}
			d, err := time.ParseDuration(v)
			if v == "0" {
				d, err = 0, nil
			}
			if err != nil || d < 0 {
				return bad(k + " is a duration such as 90m or 72h")
			}
			*lim = spec.Duration(d)
		}
		if name = strings.TrimSpace(name); !ok || name == "" || len(words) < 2 {
			return bad("write it as name = port 5432, name = socket /path or name = script NAME")
		}
		switch words[0] {
		case store.ServicePort:
			n, err := strconv.Atoi(words[1])
			if err != nil || len(words) != 2 {
				return bad("a port service is name = port NUMBER")
			}
			svc.Port = n
		case store.ServiceSocket:
			if len(words) != 2 {
				return bad("a socket service is name = socket /absolute/path (no spaces)")
			}
			svc.Socket = words[1]
		case store.ServiceScript:
			svc.Script = words[1]
			for _, w := range words[2:] {
				k, v, ok := strings.Cut(w, "=")
				if !ok || k == "" {
					return bad("script parameters are written key=value")
				}
				if svc.Params == nil {
					svc.Params = map[string]json.RawMessage{}
				}
				if json.Valid([]byte(v)) {
					svc.Params[k] = json.RawMessage(v)
				} else {
					b, _ := json.Marshal(v)
					svc.Params[k] = b
				}
			}
		default:
			return bad("the kind is port, socket or script")
		}
		if out == nil {
			out = map[string]store.Service{}
		}
		if _, dup := out[name]; dup {
			return nil, fmt.Errorf("Services: %s is given twice", name)
		}
		out[name] = svc
	}
	return out, nil
}

// formatServices writes services the way parseServices reads them.
func formatServices(svcs map[string]store.Service) string {
	var b strings.Builder
	for _, name := range slices.Sorted(maps.Keys(svcs)) {
		svc := svcs[name]
		switch svc.Kind() {
		case store.ServicePort:
			fmt.Fprintf(&b, "%s = port %d", name, svc.Port)
		case store.ServiceSocket:
			fmt.Fprintf(&b, "%s = socket %s", name, svc.Socket)
		default:
			fmt.Fprintf(&b, "%s = script %s", name, svc.Script)
			for _, k := range slices.Sorted(maps.Keys(svc.Params)) {
				v := string(svc.Params[k])
				var s string
				if json.Unmarshal(svc.Params[k], &s) == nil && !json.Valid([]byte(s)) && !strings.ContainsAny(s, " \t") {
					v = s // a plain word reads back as the same string
				}
				fmt.Fprintf(&b, " %s=%s", k, v)
			}
		}
		b.WriteString(serviceLimits(svc))
		if svc.Description != "" {
			b.WriteString(" # " + svc.Description)
		}
		b.WriteByte('\n')
	}
	return b.String()
}

// serviceLimits writes a service's own time limits, each with a leading
// space, or nothing when it uses airlockd's.
func serviceLimits(svc store.Service) string {
	var s string
	if svc.IdleTimeout > 0 {
		s += " idle_timeout=" + spec.DurationText(time.Duration(svc.IdleTimeout))
	}
	if svc.MaxDuration > 0 {
		s += " max_duration=" + spec.DurationText(time.Duration(svc.MaxDuration))
	}
	return s
}

// serviceRow is one service on a connection's overview.
type serviceRow struct {
	Name, Kind, Exit, Params, Limits, Description string
}

func serviceRows(svcs map[string]store.Service) []serviceRow {
	var out []serviceRow
	for _, name := range slices.Sorted(maps.Keys(svcs)) {
		svc := svcs[name]
		row := serviceRow{Name: name, Kind: svc.Kind(), Exit: svc.Exit(), Limits: strings.TrimSpace(serviceLimits(svc)), Description: svc.Description}
		var ps []string
		for _, k := range slices.Sorted(maps.Keys(svc.Params)) {
			ps = append(ps, k+"="+string(svc.Params[k]))
		}
		row.Params = strings.Join(ps, " ")
		out = append(out, row)
	}
	return out
}
