// Package daemon is airlockd: configuration, the HTTP server that carries
// /mcp and /api/v1, and the admin socket used by airlockd's own commands.
package daemon

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/jlrickert/airlock/internal/spec"
)

// DefaultConfigPath is used when --config and AIRLOCK_CONFIG are unset.
const DefaultConfigPath = "/etc/airlock/airlockd.json"

// Config is airlockd's configuration file.
type Config struct {
	// StateDir holds airlock.db and admin.sock. Mode 0700.
	StateDir string `json:"state_dir"`
	// Listen is the address for /mcp and /api/v1.
	Listen string `json:"listen"`
	// TLS serves HTTPS. Without it, Listen must be a loopback address
	// unless AllowPlainHTTP is set (for a TLS-terminating proxy).
	TLS            *TLS `json:"tls,omitempty"`
	AllowPlainHTTP bool `json:"allow_plain_http,omitempty"`
	// AuditLog is a file for JSON audit records; empty means stderr.
	AuditLog string `json:"audit_log,omitempty"`
	// LogLevel is debug, info, warn or error.
	LogLevel string `json:"log_level,omitempty"`

	Limits Limits `json:"limits"`
	SSH    SSH    `json:"ssh"`
	// BreakerFor is how long an authentication failure blocks a
	// connection; "0s" means until reset by hand.
	BreakerFor     *spec.Duration `json:"breaker_for,omitempty"`
	SessionTimeout spec.Duration  `json:"session_timeout,omitempty"`
}

// TLS names the certificate and key files.
type TLS struct {
	Cert string `json:"cert"`
	Key  string `json:"key"`
}

// Limits bound concurrent tool calls.
type Limits struct {
	PerConnection int `json:"per_connection,omitempty"`
	Total         int `json:"total,omitempty"`
}

// SSH tunes the SSH transport.
type SSH struct {
	DialTimeout spec.Duration `json:"dial_timeout,omitempty"`
	IdleTimeout spec.Duration `json:"idle_timeout,omitempty"`
}

// DBPath is the state file.
func (c *Config) DBPath() string { return filepath.Join(c.StateDir, "airlock.db") }

// maxSocketPath is the longest unix socket path that works on both Linux
// (107) and macOS (103).
const maxSocketPath = 103

// SocketPath is the admin socket.
func (c *Config) SocketPath() string { return filepath.Join(c.StateDir, "admin.sock") }

// Breaker returns the breaker duration (default 1h).
func (c *Config) Breaker() time.Duration {
	if c.BreakerFor == nil {
		return time.Hour
	}
	return time.Duration(*c.BreakerFor)
}

// LoadConfig reads and checks a configuration file.
func LoadConfig(path string) (*Config, error) {
	f, err := os.Open(path) // #nosec G304 G703 -- operator-supplied config path
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil {
		return nil, err
	}
	return ParseConfig(data)
}

// ParseConfig parses configuration JSON strictly and applies defaults.
func ParseConfig(data []byte) (*Config, error) {
	var c Config
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if dec.More() {
		return nil, errors.New("config: trailing data")
	}
	if c.LogLevel == "" {
		c.LogLevel = "info"
	}
	if err := c.check(); err != nil {
		return nil, err
	}
	return &c, nil
}

func (c *Config) check() error {
	var p []string
	if c.StateDir == "" || !filepath.IsAbs(c.StateDir) {
		p = append(p, "state_dir must be an absolute path")
	} else if n := len(c.SocketPath()); n > maxSocketPath {
		p = append(p, fmt.Sprintf("state_dir is too long: the admin socket path would be %d bytes; unix sockets allow %d", n, maxSocketPath))
	}
	host, port, err := net.SplitHostPort(c.Listen)
	if err != nil {
		p = append(p, fmt.Sprintf("listen %q must be host:port", c.Listen))
	} else if n, err := strconv.Atoi(port); err != nil || n < 0 || n > 65535 {
		p = append(p, fmt.Sprintf("listen port %q is invalid", port))
	} else if c.TLS == nil && !c.AllowPlainHTTP && !isLoopback(host) {
		p = append(p, "listen is not a loopback address: set tls, or allow_plain_http behind a TLS-terminating proxy")
	}
	if c.TLS != nil && (c.TLS.Cert == "" || c.TLS.Key == "") {
		p = append(p, "tls needs cert and key")
	}
	switch c.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		p = append(p, "log_level must be debug, info, warn or error")
	}
	if c.Limits.PerConnection < 0 || c.Limits.Total < 0 {
		p = append(p, "limits must not be negative")
	}
	if c.BreakerFor != nil && *c.BreakerFor < 0 {
		p = append(p, "breaker_for must not be negative")
	}
	if len(p) > 0 {
		return fmt.Errorf("config: %s", strings.Join(p, "; "))
	}
	return nil
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// ParseTTL reads a duration that may use a d (days) suffix, e.g. 30d.
func ParseTTL(s string) (time.Duration, error) {
	if days, ok := strings.CutSuffix(s, "d"); ok {
		n, err := strconv.Atoi(days)
		if err != nil || n < 0 {
			return 0, fmt.Errorf("invalid duration %q", s)
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("invalid duration %q", s)
	}
	return d, nil
}
