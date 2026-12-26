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
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jlrickert/airlock/internal/database"
	"github.com/jlrickert/airlock/internal/spec"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/stripe"
)

// DefaultConfigPath is used when --config and AIRLOCK_CONFIG are unset.
const DefaultConfigPath = "/etc/airlock/airlockd.json"

// Config is airlockd's configuration file.
type Config struct {
	// StateDir holds airlock.db and admin.sock. Mode 0700.
	StateDir string `json:"state_dir"`
	// AuditLog is a file for JSON audit records; empty means stderr.
	AuditLog string `json:"audit_log,omitempty"`
	// LogLevel is debug, info, warn or error.
	LogLevel string `json:"log_level,omitempty"`

	// API is the listener for agents and the airlock CLI: /mcp and /api/v1.
	API API `json:"api"`
	// Web turns on the owner's web GUI on its own listener.
	Web *Web `json:"web,omitempty"`
	// SSHEndpoint turns on the forwarding-only SSH endpoint for tunnels.
	SSHEndpoint *SSHEndpoint `json:"ssh_endpoint,omitempty"`
	// Metrics turns on a Prometheus /metrics listener.
	Metrics *Metrics `json:"metrics,omitempty"`

	// Tools bounds concurrent tool calls.
	Tools Tools `json:"tools"`
	// Servers tunes airlockd's SSH connections to servers.
	Servers Servers `json:"servers"`
	// Tunnels bounds tunnels to servers' loopback ports.
	Tunnels Tunnels `json:"tunnels"`
	// Shells bounds shells and run_command. Shells are only ever opened on
	// connections that allow them.
	Shells Shells `json:"shells"`
	// Recordings says where shell recordings go and how long they stay.
	Recordings Recordings `json:"recordings"`
	// Databases says how airlockd works on the databases behind the
	// connections.
	Databases Databases `json:"databases"`
	// Outputs bounds output kept for agents to read later (read_output),
	// when a tool or run_command prints more than it may return.
	Outputs Outputs `json:"outputs"`
}

// API configures the listener for /mcp and /api/v1.
type API struct {
	Listen string `json:"listen"`
	// TLS serves HTTPS. Without it, Listen must be a loopback address
	// unless AllowPlainHTTP is set (for a TLS-terminating proxy).
	TLS            *TLS `json:"tls,omitempty"`
	AllowPlainHTTP bool `json:"allow_plain_http,omitempty"`
	// TrustedProxies may set X-Forwarded-For.
	TrustedProxies []string `json:"trusted_proxies,omitempty"`
	// PublicURL is where agents reach this listener, such as
	// https://airlock.example.com:8443. It is only shown: the GUI puts it
	// in the commands it prints for a token. Optional.
	PublicURL string `json:"public_url,omitempty"`
	// SessionTimeout ends an MCP session idle this long; zero means 1h.
	SessionTimeout spec.Duration `json:"session_timeout,omitempty"`
}

// Metrics configures the Prometheus listener. It has no token: limit who
// can scrape it with AllowedCIDRs, which when empty allows loopback only.
type Metrics struct {
	Listen       string   `json:"listen"`
	AllowedCIDRs []string `json:"allowed_cidrs,omitempty"`
}

// SSHEndpoint configures the forwarding-only SSH endpoint.
type SSHEndpoint struct {
	Listen string `json:"listen"`
	// AllowedCIDRs limits client addresses; empty allows any.
	AllowedCIDRs []string `json:"allowed_cidrs,omitempty"`
	// MaxCertTTL is the longest certificate airlock sshcert issue may
	// ask for; zero means 24h.
	MaxCertTTL spec.Duration `json:"max_cert_ttl,omitempty"`
	// AcceptKeys is whether registered keys (airlock sshkey create) may log
	// in; nil means true. False leaves certificates as the only way in.
	AcceptKeys *bool `json:"accept_keys,omitempty"`
}

// KeysAccepted reports whether registered keys may log in.
func (e *SSHEndpoint) KeysAccepted() bool { return e.AcceptKeys == nil || *e.AcceptKeys }

// SSHHostKeyPath is the SSH endpoint's host key, made on first start.
func (c *Config) SSHHostKeyPath() string { return filepath.Join(c.StateDir, "ssh_host_ed25519_key") }

// Tunnels bounds tunnels. Zero fields take the defaults: 16 per
// connection, 30m idle, 12h at most, 8 lanes.
type Tunnels struct {
	PerConnection int           `json:"per_connection,omitempty"`
	IdleTimeout   spec.Duration `json:"idle_timeout,omitempty"`
	MaxDuration   spec.Duration `json:"max_duration,omitempty"`
	// Lanes is how many SSH channels, each on its own connection to the
	// server, carry one port or socket tunnel where the connection has a
	// runner: one channel moves at most 2 MiB a round trip. 1 turns lanes
	// off; at most 32.
	Lanes int `json:"lanes,omitempty"`
}

// DefaultTunnelLanes is tunnels.lanes when unset.
const DefaultTunnelLanes = 8

// TunnelLanes is tunnels.lanes with its default.
func (c *Config) TunnelLanes() int {
	if c.Tunnels.Lanes == 0 {
		return DefaultTunnelLanes
	}
	return c.Tunnels.Lanes
}

// Outputs bounds kept output. Zero fields take the defaults: kept 1h, at
// most 32MiB a call and 256MiB in all, in memory only.
type Outputs struct {
	TTL       spec.Duration `json:"ttl,omitempty"`
	MaxSize   spec.Size     `json:"max_size,omitempty"`
	MaxMemory spec.Size     `json:"max_memory,omitempty"`
}

// Shells bounds shells. Zero fields take the defaults: 4 per connection,
// 30m idle, 12h at most, and 1MiB of run_command output per stream.
type Shells struct {
	PerConnection int           `json:"per_connection,omitempty"`
	IdleTimeout   spec.Duration `json:"idle_timeout,omitempty"`
	MaxDuration   spec.Duration `json:"max_duration,omitempty"`
	MaxOutput     spec.Size     `json:"max_output,omitempty"`
}

// Recordings places shell recordings. Zero fields take the defaults:
// state_dir/recordings, kept 90 days, at most 1GiB each.
type Recordings struct {
	Dir       string        `json:"dir,omitempty"`
	Retention spec.Duration `json:"retention,omitempty"`
	MaxSize   spec.Size     `json:"max_size,omitempty"`
}

// Databases configures the work on databases.
type Databases struct {
	// Programs are the client programs that are not on airlockd's PATH, by
	// name: pg_dump, psql, mariadb-dump and mariadb.
	Programs map[string]string `json:"programs,omitempty"`
	// MaxJobs is how many transfers, backups and restores run at once (4),
	// and MaxDuration how long one may (12h).
	MaxJobs     int           `json:"max_jobs,omitempty"`
	MaxDuration spec.Duration `json:"max_duration,omitempty"`
	// BackupsDir is where backups are kept (state_dir/backups), and
	// MaxBackups how much room they may take in all (20GiB). They are not
	// encrypted, and airlockd backup leaves them out.
	BackupsDir string    `json:"backups_dir,omitempty"`
	MaxBackups spec.Size `json:"max_backups,omitempty"`
}

// BackupsPath is where database backups go.
func (c *Config) BackupsPath() string {
	if c.Databases.BackupsDir != "" {
		return c.Databases.BackupsDir
	}
	return filepath.Join(c.StateDir, "backups")
}

func (d *Databases) check() []string {
	var p, known []string
	if d.MaxJobs < 0 || d.MaxBackups < 0 {
		p = append(p, "databases limits must not be negative")
	}
	if d.BackupsDir != "" && !filepath.IsAbs(d.BackupsDir) {
		p = append(p, "databases.backups_dir must be an absolute path")
	}
	for _, names := range database.ProgramNames {
		known = append(known, names...)
	}
	slices.Sort(known)
	for name, path := range d.Programs {
		if !slices.Contains(known, name) {
			p = append(p, fmt.Sprintf("databases.programs: %q is not one of %s", name, strings.Join(known, ", ")))
		} else if !filepath.IsAbs(path) {
			p = append(p, fmt.Sprintf("databases.programs: %s must be an absolute path", name))
		}
	}
	return p
}

// RecordingsPath is where shell recordings go.
func (c *Config) RecordingsPath() string {
	if c.Recordings.Dir != "" {
		return c.Recordings.Dir
	}
	return filepath.Join(c.StateDir, "recordings")
}

// Web configures the GUI listener.
type Web struct {
	Listen string `json:"listen"`
	// BaseURL is where browsers reach the GUI. Its origin is checked on
	// every change, its host is the passkey relying party ID, and https
	// marks cookies Secure.
	BaseURL string `json:"base_url"`
	TLS     *TLS   `json:"tls,omitempty"`
	// AllowedCIDRs limits client addresses; empty allows any.
	AllowedCIDRs []string `json:"allowed_cidrs,omitempty"`
	// AllowPlainHTTP permits plain HTTP on a non-loopback listener, for a
	// TLS-terminating proxy.
	AllowPlainHTTP bool `json:"allow_plain_http,omitempty"`
	// TrustedProxies may set X-Forwarded-For.
	TrustedProxies []string `json:"trusted_proxies,omitempty"`
}

// TLS names the certificate and key files.
type TLS struct {
	Cert string `json:"cert"`
	Key  string `json:"key"`
}

// Tools bounds concurrent tool calls.
type Tools struct {
	PerConnection int `json:"per_connection,omitempty"`
	Total         int `json:"total,omitempty"`
}

// Servers tunes the SSH transport.
type Servers struct {
	DialTimeout spec.Duration `json:"dial_timeout,omitempty"`
	IdleTimeout spec.Duration `json:"idle_timeout,omitempty"`
	// BreakerFor is how long an authentication failure blocks a
	// connection; "0s" means until reset by hand.
	BreakerFor *spec.Duration `json:"breaker_for,omitempty"`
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
	if c.Servers.BreakerFor == nil {
		return time.Hour
	}
	return time.Duration(*c.Servers.BreakerFor)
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
	p = append(p, c.API.check()...)
	switch c.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		p = append(p, "log_level must be debug, info, warn or error")
	}
	if c.Tools.PerConnection < 0 || c.Tools.Total < 0 {
		p = append(p, "tools limits must not be negative")
	}
	if c.Tunnels.PerConnection < 0 {
		p = append(p, "tunnels limits must not be negative")
	}
	if c.Tunnels.Lanes < 0 || c.Tunnels.Lanes > stripe.MaxLanes {
		p = append(p, fmt.Sprintf("tunnels.lanes must be between 1 and %d (0 for the default, %d)", stripe.MaxLanes, DefaultTunnelLanes))
	}
	if sh := c.Shells; sh.PerConnection < 0 || sh.MaxOutput < 0 {
		p = append(p, "shells limits must not be negative")
	}
	if r := c.Recordings; r.MaxSize < 0 {
		p = append(p, "recordings.max_size must not be negative")
	}
	if o := c.Outputs; o.TTL > spec.Duration(24*time.Hour) {
		p = append(p, "outputs.ttl must be between 0 (the default, 1h) and 24h")
	}
	if o := c.Outputs; o.MaxSize < 0 || o.MaxSize > spec.MaxKeepOutput {
		p = append(p, fmt.Sprintf("outputs.max_size must be between 0 (the default, 32MiB) and %s", spec.MaxKeepOutput))
	}
	if o := c.Outputs; o.MaxMemory < 0 || (o.MaxMemory > 0 && o.MaxMemory < o.MaxSize) {
		p = append(p, "outputs.max_memory must not be negative or below outputs.max_size")
	}
	if d := c.Recordings.Dir; d != "" && !filepath.IsAbs(d) {
		p = append(p, "recordings.dir must be an absolute path")
	}
	p = append(p, c.Databases.check()...)
	if c.Web != nil {
		p = append(p, c.Web.check()...)
	}
	if e := c.SSHEndpoint; e != nil {
		if _, port, err := net.SplitHostPort(e.Listen); err != nil {
			p = append(p, fmt.Sprintf("ssh_endpoint.listen %q must be host:port", e.Listen))
		} else if n, err := strconv.Atoi(port); err != nil || n < 0 || n > 65535 {
			p = append(p, fmt.Sprintf("ssh_endpoint.listen port %q is invalid", port))
		}
		for _, c := range e.AllowedCIDRs {
			if _, err := netip.ParsePrefix(c); err != nil {
				p = append(p, fmt.Sprintf("ssh_endpoint: %q is not a CIDR", c))
			}
		}
		if d := time.Duration(e.MaxCertTTL); d != 0 && (d < time.Minute || d > 30*24*time.Hour) {
			p = append(p, "ssh_endpoint.max_cert_ttl must be between 1m and 30 days")
		}
	}
	if m := c.Metrics; m != nil {
		if _, port, err := net.SplitHostPort(m.Listen); err != nil {
			p = append(p, fmt.Sprintf("metrics.listen %q must be host:port", m.Listen))
		} else if n, err := strconv.Atoi(port); err != nil || n < 0 || n > 65535 {
			p = append(p, fmt.Sprintf("metrics.listen port %q is invalid", port))
		}
		for _, c := range m.AllowedCIDRs {
			if _, err := netip.ParsePrefix(c); err != nil {
				p = append(p, fmt.Sprintf("metrics: %q is not a CIDR", c))
			}
		}
	}
	if len(p) > 0 {
		return fmt.Errorf("config: %s", strings.Join(p, "; "))
	}
	return nil
}

func (a *API) check() []string {
	var p []string
	host, port, err := net.SplitHostPort(a.Listen)
	if err != nil {
		p = append(p, fmt.Sprintf("api.listen %q must be host:port", a.Listen))
	} else if n, err := strconv.Atoi(port); err != nil || n < 0 || n > 65535 {
		p = append(p, fmt.Sprintf("api.listen port %q is invalid", port))
	} else if a.TLS == nil && !a.AllowPlainHTTP && !isLoopback(host) {
		p = append(p, "api.listen is not a loopback address: set api.tls, or api.allow_plain_http behind a TLS-terminating proxy")
	}
	if a.TLS != nil && (a.TLS.Cert == "" || a.TLS.Key == "") {
		p = append(p, "api.tls needs cert and key")
	}
	if a.PublicURL != "" {
		if u, err := url.Parse(a.PublicURL); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" ||
			strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
			p = append(p, "api.public_url must be the address agents use, such as https://airlock.example.com:8443 (no path)")
		}
	}
	for _, c := range a.TrustedProxies {
		if _, err := netip.ParsePrefix(c); err != nil {
			p = append(p, fmt.Sprintf("api.trusted_proxies: %q is not a CIDR", c))
		}
	}
	return p
}

func (w *Web) check() []string {
	var p []string
	host, _, err := net.SplitHostPort(w.Listen)
	if err != nil {
		p = append(p, fmt.Sprintf("web.listen %q must be host:port", w.Listen))
	} else if w.TLS == nil && !w.AllowPlainHTTP && !isLoopback(host) {
		p = append(p, "web.listen is not a loopback address: set web.tls, or web.allow_plain_http behind a TLS-terminating proxy")
	}
	if w.TLS != nil && (w.TLS.Cert == "" || w.TLS.Key == "") {
		p = append(p, "web.tls needs cert and key")
	}
	u, err := url.Parse(w.BaseURL)
	switch {
	case err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.User != nil:
		p = append(p, "web.base_url must be an origin such as https://airlock.example.com:8444")
	case net.ParseIP(u.Hostname()) != nil:
		p = append(p, "web.base_url must use a host name, not an IP address: passkeys need one (use localhost for local testing)")
	case u.Scheme == "http" && !isLoopback(u.Hostname()):
		p = append(p, "web.base_url must be https unless the host is localhost")
	}
	for _, list := range [][]string{w.AllowedCIDRs, w.TrustedProxies} {
		for _, c := range list {
			if _, err := netip.ParsePrefix(c); err != nil {
				p = append(p, fmt.Sprintf("web: %q is not a CIDR", c))
			}
		}
	}
	return p
}

// prefixes parses CIDRs that check has accepted.
func prefixes(list []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(list))
	for _, c := range list {
		if p, err := netip.ParsePrefix(c); err == nil {
			out = append(out, store.UnmapPrefix(p))
		}
	}
	return out
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
