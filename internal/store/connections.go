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

var bConnections = bucket("connections")

// Runner placement modes.
const (
	RunnerKept      = "kept"
	RunnerEphemeral = "ephemeral"
	// RunnerNone installs nothing: scripts run through a fixed shell
	// command, and built-in tools are not offered.
	RunnerNone = "none"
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
	Tags         []string          `json:"tags,omitempty"`
	Host         string            `json:"host"`
	Port         int               `json:"port"`
	User         string            `json:"user"`
	HostKey      string            `json:"host_key,omitempty"` // authorized_keys format
	Credential   string            `json:"credential"`
	RunnerMode   string            `json:"runner_mode"`
	Interpreters map[string]string `json:"interpreters,omitempty"` // type -> absolute path
	Vars         map[string]string `json:"vars,omitempty"`
	// Secrets are the names of the connection's secrets and when each was
	// last set. Their values are sealed apart (secrets.go) and never read
	// back; only SetConnectionSecret and DeleteConnectionSecret change them.
	Secrets     map[string]time.Time `json:"secrets,omitempty"`
	Roots       map[string]string    `json:"roots,omitempty"` // root name -> absolute path
	Rewrite     []Rewrite            `json:"rewrite,omitempty"`
	TunnelPorts []int                `json:"tunnel_ports,omitempty"`
	// Services are named things on the server a tunnel may end in: a
	// loopback port, a unix socket, or a stream script. Agent tokens list
	// service names; they never learn where a service ends.
	Services map[string]Service `json:"services,omitempty"`
	// AllowShell lets the owner open shells and run commands on the
	// connection, and agent tokens with Shell too. Off by default.
	AllowShell bool      `json:"allow_shell,omitempty"`
	Arch       string    `json:"arch,omitempty"`
	Created    time.Time `json:"created"`
	Updated    time.Time `json:"updated"`
}

var (
	hostRe = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,253}$`)
	userRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9._-]{0,63}$`)
)

// HasAnyTag reports whether the connection has any of tags. No tags
// means no filter: every connection matches.
func (c *Connection) HasAnyTag(tags []string) bool {
	return len(tags) == 0 || spec.FirstTag(c.Tags, tags) != ""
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
	if c.RunnerMode == "" {
		c.RunnerMode = RunnerKept
	}
	if err := checkLogin(c.User, c.Port, c.RunnerMode); err != nil {
		return err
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
	c.Tags = spec.NormalizeTags(c.Tags)
	if err := spec.CheckTags(c.Tags); err != nil {
		return invalid("%v", err)
	}
	for t, p := range c.Interpreters {
		if _, ok := spec.DefaultInterpreters[t]; !ok {
			return invalid("interpreters: unknown type %q", t)
		}
		if err := spec.CheckInterpreterPath(p); err != nil {
			return invalid("interpreters: %s: %v", t, err)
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
	if err := checkRoots(c.Roots); err != nil {
		return err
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
	if err := checkServices(tx, c); err != nil {
		return err
	}
	if tx.Bucket(bCredentials).Get([]byte(c.Credential)) == nil {
		return notFound("credential", c.Credential)
	}
	return nil
}

// checkLogin checks the user, port and runner mode of a connection, which
// the defaults for new connections (settings.go) share.
func checkLogin(user string, port int, runnerMode string) error {
	if port < 1 || port > 65535 {
		return invalid("port %d out of range", port)
	}
	if !userRe.MatchString(user) {
		return invalid("user %q is not a valid login name", user)
	}
	if runnerMode != RunnerKept && runnerMode != RunnerEphemeral && runnerMode != RunnerNone {
		return invalid("runner_mode must be kept, ephemeral or none")
	}
	return nil
}

// checkRoots checks a connection's roots: short names for absolute,
// clean paths.
func checkRoots(roots map[string]string) error {
	for name, p := range roots {
		if !spec.ShortNameRe.MatchString(name) {
			return invalid("root name %q must match %s", name, spec.ShortNameRe)
		}
		if !path.IsAbs(p) || path.Clean(p) != p {
			return invalid("root %s path %q must be absolute and clean", name, p)
		}
	}
	return nil
}

// CheckConnection runs the checks a save runs, saving nothing: for an
// editor's live check.
func (s *Store) CheckConnection(c Connection) error {
	return s.db.View(func(tx *bolt.Tx) error { return checkConnection(tx, &c) })
}

// own sets the fields only the store changes, whatever the caller put in
// them: the secret names, when the connection was created, and the
// architecture detected on its server, which is forgotten when the host
// or port changes. old is nil for a new connection.
func (c *Connection) own(old *Connection, now time.Time) {
	c.Secrets, c.Created, c.Arch = nil, now, ""
	if old != nil {
		c.Secrets, c.Created = old.Secrets, old.Created
		if old.Host == c.Host && old.Port == c.Port {
			c.Arch = old.Arch
		}
	}
	c.Updated = now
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
		c.own(nil, s.now())
		if err := putJSON(conns, []byte(c.Name), c); err != nil {
			return err
		}
		return checkBypasses(tx)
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
		old := c
		if err := fn(&c); err != nil {
			return err
		}
		if c.Name != name {
			return invalid("connections cannot be renamed")
		}
		if err := checkConnection(tx, &c); err != nil {
			return err
		}
		c.own(&old, s.now())
		if err := putJSON(conns, []byte(name), c); err != nil {
			return err
		}
		return checkBypasses(tx)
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
// keep the name and simply no longer match anything. One with database servers
// on it is ErrInUse.
func (s *Store) DeleteConnection(name string) error {
	return s.update(func(tx *bolt.Tx) error {
		conns := tx.Bucket(bConnections)
		if conns.Get([]byte(name)) == nil {
			return notFound("connection", name)
		}
		if dbs, err := connectionDatabaseServers(tx, name); err != nil {
			return err
		} else if len(dbs) > 0 {
			return fmt.Errorf("connection %q has database servers (%s): %w", name, strings.Join(dbs, ", "), ErrInUse)
		}
		if err := tx.Bucket(bBreakers).Delete([]byte(name)); err != nil {
			return fmt.Errorf("delete breaker: %w", err)
		}
		if err := deleteSecrets(tx, name); err != nil {
			return fmt.Errorf("delete secrets: %w", err)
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
			action, prev := ActionCreated, (*Connection)(nil)
			if found {
				if !replace {
					return exists("connection", c.Name)
				}
				action, prev = ActionReplaced, &old
			}
			if err := checkConnection(tx, &c); err != nil {
				return fmt.Errorf("connection %s: %w", c.Name, err)
			}
			c.own(prev, now)
			if err := putJSON(conns, []byte(c.Name), c); err != nil {
				return err
			}
			out = append(out, ImportResult{Name: c.Name, Action: action})
		}
		return checkBypasses(tx)
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
