package store

import (
	"encoding/json"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/jlrickert/airlock/internal/spec"
)

// Service kinds: where a tunnel to the service ends on the server.
const (
	ServicePort   = "port"   // 127.0.0.1:PORT
	ServiceSocket = "socket" // a unix socket
	ServiceScript = "script" // a stream script's stdin and stdout
)

// ServiceNameRe is the rule for service names. They are shown to agents.
var ServiceNameRe = spec.ShortNameRe

// maxServices bounds the services on one connection.
const maxServices = 64

// Service is one named thing on a connection's server that a tunnel may
// end in. Exactly one of Port, Socket and Script is set.
type Service struct {
	// Description is shown to agents, like a connection's description.
	Description string `json:"description,omitempty"`
	// Port is a loopback TCP port on the server.
	Port int `json:"port,omitempty"`
	// Socket is the absolute path of a unix socket on the server.
	Socket string `json:"socket,omitempty"`
	// Script names a stream script; Params are its fixed parameters. The
	// client passes none.
	Script string                     `json:"script,omitempty"`
	Params map[string]json.RawMessage `json:"params,omitempty"`
	// IdleTimeout and MaxDuration, when set, replace airlockd's tunnel
	// limits for tunnels to this service: a restore that builds indexes
	// can be silent longer than the default idle timeout.
	IdleTimeout spec.Duration `json:"idle_timeout,omitempty"`
	MaxDuration spec.Duration `json:"max_duration,omitempty"`
}

// MaxServiceLimit bounds a service's idle_timeout and max_duration.
const MaxServiceLimit = 7 * 24 * time.Hour

// Kind is the service's kind, or "" when it has no single exit.
func (s Service) Kind() string {
	switch {
	case s.Port != 0 && s.Socket == "" && s.Script == "":
		return ServicePort
	case s.Socket != "" && s.Port == 0 && s.Script == "":
		return ServiceSocket
	case s.Script != "" && s.Port == 0 && s.Socket == "":
		return ServiceScript
	}
	return ""
}

// Exit says where the service ends, for the owner: never shown to agents.
func (s Service) Exit() string {
	switch s.Kind() {
	case ServicePort:
		return fmt.Sprintf("127.0.0.1:%d", s.Port)
	case ServiceSocket:
		return s.Socket
	case ServiceScript:
		return s.Script
	}
	return ""
}

// reservedService reports names a client could mean as the server's own
// loopback, which the SSH endpoint reads as a port forward.
func reservedService(name string) bool { return name == "localhost" }

func checkServices(tx *bolt.Tx, c *Connection) error {
	if len(c.Services) == 0 {
		c.Services = nil
		return nil
	}
	if len(c.Services) > maxServices {
		return invalid("a connection has at most %d services", maxServices)
	}
	for _, name := range slices.Sorted(maps.Keys(c.Services)) {
		svc := c.Services[name]
		if !ServiceNameRe.MatchString(name) || reservedService(name) {
			return invalid("service name %q must match %s and not be localhost", name, ServiceNameRe)
		}
		if len(svc.Description) > 200 || strings.ContainsAny(svc.Description, "\r\n\x00") {
			return invalid("service %s: description must be one line of at most 200 characters", name)
		}
		for what, d := range map[string]spec.Duration{"idle_timeout": svc.IdleTimeout, "max_duration": svc.MaxDuration} {
			if d < 0 || time.Duration(d) > MaxServiceLimit {
				return invalid("service %s: %s must be between 0 (airlockd's default) and %s", name, what, "168h")
			}
		}
		if svc.Kind() != ServiceScript && len(svc.Params) > 0 {
			return invalid("service %s: only script services take params", name)
		}
		switch svc.Kind() {
		case ServicePort:
			if svc.Port < 1 || svc.Port > 65535 {
				return invalid("service %s: port %d out of range", name, svc.Port)
			}
		case ServiceSocket:
			if err := checkSocketPath(svc.Socket); err != nil {
				return fmt.Errorf("service %s: %w", name, err)
			}
		case ServiceScript:
			def, err := streamScript(tx, svc.Script)
			if err != nil {
				return fmt.Errorf("service %s: %w", name, err)
			}
			if _, err := def.Params.Validate(svc.Params); err != nil {
				return invalid("service %s: params: %v", name, err)
			}
			if len(svc.Params) == 0 {
				svc.Params = nil
				c.Services[name] = svc
			}
		default:
			return invalid("service %s needs exactly one of port, socket and script", name)
		}
	}
	return nil
}

// checkSocketPath checks the path of a unix socket on a server.
func checkSocketPath(p string) error {
	if !path.IsAbs(p) || path.Clean(p) != p || len(p) > 255 ||
		strings.ContainsFunc(p, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return invalid("socket %q must be an absolute, clean path", p)
	}
	return nil
}

// streamScript returns the current definition of a stream script, ready
// to validate params.
func streamScript(tx *bolt.Tx, name string) (spec.Definition, error) {
	sc, found, err := getJSON[Script](tx.Bucket(bScripts), name)
	if err != nil {
		return spec.Definition{}, err
	}
	if !found {
		return spec.Definition{}, notFound("script", name)
	}
	v, err := scriptVersion(tx, name, sc.Current)
	if err != nil {
		return spec.Definition{}, err
	}
	def := v.Definition
	if !def.Stream {
		return spec.Definition{}, invalid("script %q is not a stream script (set \"stream\": true in its definition)", name)
	}
	if err := def.Validate(); err != nil {
		return spec.Definition{}, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	return def, nil
}

// StreamScript returns the current version of the stream script behind a
// script service, checked again as when the service was saved.
func (s *Store) StreamScript(svc Service) (ScriptVersion, error) {
	var out ScriptVersion
	err := s.db.View(func(tx *bolt.Tx) error {
		def, err := streamScript(tx, svc.Script)
		if err != nil {
			return err
		}
		if _, err := def.Params.Validate(svc.Params); err != nil {
			return invalid("params: %v", err)
		}
		sc, _, err := getJSON[Script](tx.Bucket(bScripts), svc.Script)
		if err != nil {
			return err
		}
		out, err = scriptVersion(tx, svc.Script, sc.Current)
		return err
	})
	return out, err
}

// PortService returns the name of a port service on the connection that
// ends in port, or "".
func (c *Connection) PortService(port int) string {
	for _, name := range slices.Sorted(maps.Keys(c.Services)) {
		if c.Services[name].Port == port {
			return name
		}
	}
	return ""
}

// AllowsLoopbackPort reports whether the owner may tunnel to the port:
// it is in tunnel_ports or a port service ends in it.
func (c *Connection) AllowsLoopbackPort(port int) bool {
	return slices.Contains(c.TunnelPorts, port) || c.PortService(port) != ""
}

// HasTunnels reports whether anything on the connection can be tunnelled
// to.
func (c *Connection) HasTunnels() bool { return len(c.TunnelPorts)+len(c.Services) > 0 }
