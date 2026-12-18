package store

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"
	"golang.org/x/crypto/ssh"

	"github.com/jlrickert/airlock/internal/spec"
)

// Runner placement modes.
const (
	RunnerKept      = "kept"
	RunnerEphemeral = "ephemeral"
)

// Rewrite replaces From with To in tool output before an agent sees it.
type Rewrite struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// Connection is one server airlock logs in to.
type Connection struct {
	Name         string            `json:"name"`
	Description  string            `json:"description,omitempty"`
	Labels       map[string]string `json:"labels,omitempty"`
	Groups       []string          `json:"groups"`
	Host         string            `json:"host"`
	Port         int               `json:"port"`
	User         string            `json:"user"`
	HostKey      string            `json:"host_key,omitempty"` // authorized_keys format
	Credential   string            `json:"credential"`
	RunnerMode   string            `json:"runner_mode"`
	Interpreters map[string]string `json:"interpreters,omitempty"` // type -> absolute path
	Vars         map[string]string `json:"vars,omitempty"`
	Roots        map[string]string `json:"roots,omitempty"` // root name -> absolute path
	Rewrite      []Rewrite         `json:"rewrite,omitempty"`
	TunnelPorts  []int             `json:"tunnel_ports,omitempty"`
	Arch         string            `json:"arch,omitempty"`
	Created      time.Time         `json:"created"`
	Updated      time.Time         `json:"updated"`
}

var (
	labelRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,62}$`)
	rootRe  = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
	hostRe  = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,253}$`)
	userRe  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9._-]{0,63}$`)
)

// MatchLabels reports whether the connection has every label in sel.
func (c *Connection) MatchLabels(sel map[string]string) bool {
	for k, v := range sel {
		if c.Labels[k] != v {
			return false
		}
	}
	return true
}

func checkConnection(tx *bolt.Tx, c *Connection) error {
	if err := checkName("connection", c.Name); err != nil {
		return err
	}
	if !hostRe.MatchString(c.Host) {
		return invalid("host %q is not a valid host name or address", c.Host)
	}
	if c.Port == 0 {
		c.Port = 22
	}
	if c.Port < 1 || c.Port > 65535 {
		return invalid("port %d out of range", c.Port)
	}
	if !userRe.MatchString(c.User) {
		return invalid("user %q is not a valid login name", c.User)
	}
	if c.RunnerMode == "" {
		c.RunnerMode = RunnerKept
	}
	if c.RunnerMode != RunnerKept && c.RunnerMode != RunnerEphemeral {
		return invalid("runner_mode must be kept or ephemeral")
	}
	if c.HostKey = strings.TrimSpace(c.HostKey); c.HostKey != "" {
		if strings.ContainsAny(c.HostKey, "\r\n") {
			return invalid("host_key must be one line")
		}
		pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(c.HostKey))
		if err != nil {
			return invalid("host_key: %v", err)
		}
		c.HostKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk)))
	}
	for k, v := range c.Labels {
		if !labelRe.MatchString(k) || !labelRe.MatchString(v) {
			return invalid("label %s=%s must match %s", k, v, labelRe)
		}
	}
	for t, p := range c.Interpreters {
		if _, ok := spec.DefaultInterpreters[t]; !ok {
			return invalid("interpreters: unknown type %q", t)
		}
		if !path.IsAbs(p) || path.Clean(p) != p {
			return invalid("interpreters: %s path %q must be absolute and clean", t, p)
		}
	}
	for k, v := range c.Vars {
		if !spec.VarNameRe.MatchString(k) {
			return invalid("var name %q must match %s", k, spec.VarNameRe)
		}
		if strings.ContainsRune(v, 0) {
			return invalid("var %s contains a NUL byte", k)
		}
	}
	for name, p := range c.Roots {
		if !rootRe.MatchString(name) {
			return invalid("root name %q must match %s", name, rootRe)
		}
		if !path.IsAbs(p) || path.Clean(p) != p {
			return invalid("root %s path %q must be absolute and clean", name, p)
		}
	}
	for _, r := range c.Rewrite {
		if r.From == "" {
			return invalid("rewrite: from must not be empty")
		}
	}
	c.TunnelPorts = slices.Compact(slices.Sorted(slices.Values(c.TunnelPorts)))
	for _, p := range c.TunnelPorts {
		if p < 1 || p > 65535 {
			return invalid("tunnel port %d out of range", p)
		}
	}
	c.Groups = normalizeList(c.Groups)
	if c.Groups == nil {
		c.Groups = []string{}
	}
	groups := tx.Bucket(bGroups)
	for _, g := range c.Groups {
		if groups.Get([]byte(g)) == nil {
			return notFound("group", g)
		}
	}
	if tx.Bucket(bCredentials).Get([]byte(c.Credential)) == nil {
		return notFound("credential", c.Credential)
	}
	return nil
}

// CreateConnection adds a connection.
func (s *Store) CreateConnection(c Connection) (Connection, error) {
	err := s.update(func(tx *bolt.Tx) error {
		conns := tx.Bucket(bConnections)
		if conns.Get([]byte(c.Name)) != nil {
			return exists("connection", c.Name)
		}
		if err := checkConnection(tx, &c); err != nil {
			return err
		}
		c.Created = s.now()
		c.Updated = c.Created
		return putJSON(conns, []byte(c.Name), c)
	})
	return c, err
}

// UpdateConnection applies fn to a connection and saves it.
func (s *Store) UpdateConnection(name string, fn func(*Connection) error) (Connection, error) {
	var c Connection
	err := s.update(func(tx *bolt.Tx) error {
		conns := tx.Bucket(bConnections)
		var found bool
		var err error
		c, found, err = getJSON[Connection](conns, name)
		if err != nil {
			return err
		}
		if !found {
			return notFound("connection", name)
		}
		if err := fn(&c); err != nil {
			return err
		}
		if c.Name != name {
			return invalid("connections cannot be renamed")
		}
		if err := checkConnection(tx, &c); err != nil {
			return err
		}
		c.Updated = s.now()
		return putJSON(conns, []byte(name), c)
	})
	return c, err
}

// GetConnection returns one connection.
func (s *Store) GetConnection(name string) (Connection, error) {
	var c Connection
	err := s.db.View(func(tx *bolt.Tx) error {
		var found bool
		var err error
		c, found, err = getJSON[Connection](tx.Bucket(bConnections), name)
		if err == nil && !found {
			err = notFound("connection", name)
		}
		return err
	})
	return c, err
}

// ListConnections returns all connections sorted by name.
func (s *Store) ListConnections() ([]Connection, error) {
	var out []Connection
	err := s.db.View(func(tx *bolt.Tx) error {
		var err error
		out, err = listJSON[Connection](tx.Bucket(bConnections))
		return err
	})
	return out, err
}

// DeleteConnection removes a connection and its breaker. Tokens naming it
// keep the name and simply no longer match anything.
func (s *Store) DeleteConnection(name string) error {
	return s.update(func(tx *bolt.Tx) error {
		conns := tx.Bucket(bConnections)
		if conns.Get([]byte(name)) == nil {
			return notFound("connection", name)
		}
		if err := tx.Bucket(bBreakers).Delete([]byte(name)); err != nil {
			return fmt.Errorf("delete breaker: %w", err)
		}
		return conns.Delete([]byte(name))
	})
}

// SetConnectionArch records the architecture detected on a connection.
// It is a cache, so it neither bumps Updated nor notifies watchers.
func (s *Store) SetConnectionArch(name, arch string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		conns := tx.Bucket(bConnections)
		c, found, err := getJSON[Connection](conns, name)
		if err != nil || !found || c.Arch == arch {
			return err
		}
		c.Arch = arch
		return putJSON(conns, []byte(name), c)
	})
}

// ImportConnections creates or (with replace) replaces a batch of
// connections in one transaction: all or nothing.
func (s *Store) ImportConnections(batch []Connection, replace bool) ([]ImportResult, error) {
	var out []ImportResult
	err := s.update(func(tx *bolt.Tx) error {
		conns := tx.Bucket(bConnections)
		now := s.now()
		seen := map[string]bool{}
		for _, c := range batch {
			if seen[c.Name] {
				return invalid("connection %s appears twice", c.Name)
			}
			seen[c.Name] = true
			old, found, err := getJSON[Connection](conns, c.Name)
			if err != nil {
				return err
			}
			action := ActionCreated
			c.Created, c.Arch = now, ""
			if found {
				if !replace {
					return exists("connection", c.Name)
				}
				action, c.Created = ActionReplaced, old.Created
				if old.Host == c.Host && old.Port == c.Port {
					c.Arch = old.Arch
				}
			}
			if err := checkConnection(tx, &c); err != nil {
				return fmt.Errorf("connection %s: %w", c.Name, err)
			}
			c.Updated = now
			if err := putJSON(conns, []byte(c.Name), c); err != nil {
				return err
			}
			out = append(out, ImportResult{Name: c.Name, Action: action})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
