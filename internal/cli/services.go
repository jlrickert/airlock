package cli

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/pflag"

	"github.com/jlrickert/airlock/internal/spec"
	"github.com/jlrickert/airlock/internal/store"
)

// serviceFlagHelp explains the value of --service and --set-service.
const serviceFlagHelp = "tunnel service NAME=port:N, NAME=socket:/abs/path or NAME=script:STREAM_SCRIPT (repeatable)"

// serviceEdits are the service flags of connection create and update.
type serviceEdits struct {
	// set is NAME=KIND:VALUE, replacing a service of that name but keeping
	// its description and limits; params is NAME.KEY=VALUE for script
	// services; descs is NAME=TEXT; unset removes by name; idle and max
	// are NAME=DURATION, 0 for airlockd's default.
	set, params, descs, unset, idle, max []string
}

// flags registers the flags that describe and limit services (set and
// unset are named differently by create and update).
func (e *serviceEdits) flags(f *pflag.FlagSet) {
	f.StringArrayVar(&e.params, "service-param", nil, "fixed parameter of a script service, SERVICE.PARAM=VALUE (repeatable)")
	f.StringArrayVar(&e.descs, "service-description", nil, "what a service is, shown to agents, SERVICE=TEXT (repeatable)")
	f.StringArrayVar(&e.idle, "service-idle-timeout", nil, "close a tunnel to SERVICE after this long without traffic, SERVICE=DURATION such as 2h; 0 for airlockd's default (repeatable)")
	f.StringArrayVar(&e.max, "service-max-duration", nil, "close a tunnel to SERVICE this long after it opened, SERVICE=DURATION such as 48h; 0 for airlockd's default (repeatable)")
}

// editServices applies the service flags to a connection's services.
func editServices(cur map[string]store.Service, e serviceEdits) (map[string]store.Service, error) {
	set, params, descs, unset := e.set, e.params, e.descs, e.unset
	out := maps.Clone(cur)
	if out == nil {
		out = map[string]store.Service{}
	}
	for _, name := range unset {
		if _, ok := out[name]; !ok {
			return nil, usagef("service %q is not set", name)
		}
		delete(out, name)
	}
	for _, kv := range set {
		name, spec, ok := strings.Cut(kv, "=")
		kind, val, ok2 := strings.Cut(spec, ":")
		if !ok || !ok2 || name == "" || val == "" {
			return nil, usagef("service %q must be NAME=port:N, NAME=socket:/path or NAME=script:SCRIPT", kv)
		}
		old := out[name]
		svc := store.Service{Description: old.Description, IdleTimeout: old.IdleTimeout, MaxDuration: old.MaxDuration}
		switch kind {
		case store.ServicePort:
			p, err := strconv.Atoi(val)
			if err != nil {
				return nil, usagef("service %s: port %q is not a number", name, val)
			}
			svc.Port = p
		case store.ServiceSocket:
			svc.Socket = val
		case store.ServiceScript:
			svc.Script = val
			if out[name].Script == val {
				svc.Params = out[name].Params
			}
		default:
			return nil, usagef("service %s: kind %q must be port, socket or script", name, kind)
		}
		out[name] = svc
	}
	for _, kv := range params {
		key, val, ok := strings.Cut(kv, "=")
		name, param, ok2 := strings.Cut(key, ".")
		if !ok || !ok2 || param == "" {
			return nil, usagef("--service-param %q must be SERVICE.PARAM=VALUE", kv)
		}
		svc, has := out[name]
		if !has || svc.Script == "" {
			return nil, usagef("--service-param %s: %q is not a script service", kv, name)
		}
		svc.Params = maps.Clone(svc.Params)
		if svc.Params == nil {
			svc.Params = map[string]json.RawMessage{}
		}
		svc.Params[param] = paramValue(val)
		out[name] = svc
	}
	for _, kv := range descs {
		name, text, ok := strings.Cut(kv, "=")
		svc, has := out[name]
		if !ok || !has {
			return nil, usagef("--service-description %q must be SERVICE=TEXT for a service of the connection", kv)
		}
		svc.Description = text
		out[name] = svc
	}
	for _, l := range []struct {
		flag string
		vals []string
		set  func(*store.Service, spec.Duration)
	}{
		{"--service-idle-timeout", e.idle, func(s *store.Service, d spec.Duration) { s.IdleTimeout = d }},
		{"--service-max-duration", e.max, func(s *store.Service, d spec.Duration) { s.MaxDuration = d }},
	} {
		for _, kv := range l.vals {
			name, val, ok := strings.Cut(kv, "=")
			svc, has := out[name]
			if !ok || !has {
				return nil, usagef("%s %q must be SERVICE=DURATION for a service of the connection", l.flag, kv)
			}
			d, err := time.ParseDuration(val)
			if val == "0" {
				d, err = 0, nil
			}
			if err != nil || d < 0 {
				return nil, usagef("%s %s: %q is not a duration such as 2h or 90m", l.flag, name, val)
			}
			l.set(&svc, spec.Duration(d))
			out[name] = svc
		}
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

// serviceLines describes services for the owner, one per line: where
// each ends, its params and its description.
func serviceLines(svcs map[string]store.Service) []string {
	var out []string
	for _, name := range slices.Sorted(maps.Keys(svcs)) {
		svc := svcs[name]
		line := fmt.Sprintf("%s = %s %s", name, svc.Kind(), svc.Exit())
		if svc.Kind() == store.ServicePort {
			line = fmt.Sprintf("%s = port %d", name, svc.Port)
		}
		for _, k := range slices.Sorted(maps.Keys(svc.Params)) {
			line += fmt.Sprintf(" %s=%s", k, svc.Params[k])
		}
		if svc.IdleTimeout > 0 {
			line += " idle_timeout=" + spec.DurationText(time.Duration(svc.IdleTimeout))
		}
		if svc.MaxDuration > 0 {
			line += " max_duration=" + spec.DurationText(time.Duration(svc.MaxDuration))
		}
		if svc.Description != "" {
			line += "  (" + svc.Description + ")"
		}
		out = append(out, line)
	}
	return out
}
