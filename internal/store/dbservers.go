package store

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	bolt "go.etcd.io/bbolt"

	"github.com/jlrickert/airlock/internal/spec"
	"github.com/jlrickert/airlock/internal/vault"
)

// bDatabaseServers holds database servers by name, bDatabasePasswords the
// sealed password of each by the server's ID.
var (
	bDatabaseServers   = bucket("database_servers")
	bDatabasePasswords = bucket("database_server_passwords")
)

// Database engines.
const (
	EnginePostgreSQL = "postgresql"
	EngineMariaDB    = "mariadb"
)

// enginePorts are the engines' default ports.
var enginePorts = map[string]int{EnginePostgreSQL: 5432, EngineMariaDB: 3306}

// Engines are the database engines, in the order they are offered.
func Engines() []string { return []string{EnginePostgreSQL, EngineMariaDB} }

// How airlockd speaks to a database server it connects to itself.
const (
	// TLSVerify takes only TLS, with a certificate that holds for the host.
	TLSVerify = "verify"
	// TLSUnverified takes only TLS, whatever the certificate.
	TLSUnverified = "unverified"
	// TLSPlain is no encryption.
	TLSPlain = "plain"
)

// TLSModes are those, the default first.
func TLSModes() []string { return []string{TLSVerify, TLSUnverified, TLSPlain} }

// DatabaseServer is a database server, with the login airlockd uses for
// it. It is on a connection's server, or one that server can reach, or
// airlockd connects to it itself. Which databases it holds is asked of it,
// and never kept.
type DatabaseServer struct {
	// ID tells the server from another recorded later under its name. The
	// backups of its databases are kept by it.
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Tags        []string `json:"tags,omitempty"`
	// Connection is empty for a server airlockd connects to itself.
	Connection string `json:"connection,omitempty"`
	Engine     string `json:"engine"`
	// Host and Port are the database server as the connection's server
	// sees it, or as airlockd does. Agents never learn either.
	Host string `json:"host,omitempty"`
	Port int    `json:"port,omitempty"`
	// TLS is one of TLSModes, and CA the PEM certificates of the
	// authorities to go by instead of the system's, for a server airlockd
	// connects to itself. Neither is set for one behind a connection: that
	// is inside SSH, with TLS when the server offers it.
	TLS string `json:"tls,omitempty"`
	CA  string `json:"ca,omitempty"`
	// Compress asks a MariaDB server to compress what goes between it and
	// airlockd.
	Compress bool `json:"compress,omitempty"`
	// User is who logs in to it.
	User string `json:"user"`
	// PasswordSet is when the password was last set; it is sealed apart
	// and never read back.
	PasswordSet time.Time `json:"password_set,omitzero"`
	// ReadOnly refuses whatever changes a database on the server, the
	// owner's requests too.
	ReadOnly bool      `json:"read_only,omitempty"`
	Created  time.Time `json:"created"`
	Updated  time.Time `json:"updated"`
}

// Direct reports whether airlockd connects to the server itself.
func (d DatabaseServer) Direct() bool { return d.Connection == "" }

// Via is the connection d is reached through, out of conns: an empty one
// when airlockd connects to it itself, and false when it is gone.
func (d *DatabaseServer) Via(conns []Connection) (Connection, bool) {
	if d.Direct() {
		return Connection{}, true
	}
	i := slices.IndexFunc(conns, func(c Connection) bool { return c.Name == d.Connection })
	if i < 0 {
		return Connection{}, false
	}
	return conns[i], true
}

// dbNameRe is what a database server's own names for a database and a
// user may be here. They go into a login, never into a shell.
var dbNameRe = regexp.MustCompile(`^[^\x00-\x1f\x7f]{1,128}$`)

// DatabaseRef names a database: the server it is on, by its name in
// airlock, and its own name there. It is written server/name.
type DatabaseRef struct{ Server, Name string }

func (r DatabaseRef) String() string { return r.Server + "/" + r.Name }

// ParseDatabaseRef reads server/name. The name may hold slashes of its
// own.
func ParseDatabaseRef(s string) (DatabaseRef, error) {
	server, name, ok := strings.Cut(s, "/")
	if !ok || name == "" || !NameRe.MatchString(server) {
		return DatabaseRef{}, invalid("%q is not a database: write SERVER/DATABASE", s)
	}
	return DatabaseRef{Server: server, Name: name}, nil
}

// ownDatabases are the databases a server keeps for itself.
var ownDatabases = map[string][]string{
	EnginePostgreSQL: {"postgres", "template0", "template1"},
	EngineMariaDB:    {"information_schema", "mysql", "performance_schema", "sys"},
}

// CheckDatabaseName refuses a name that is not one of an engine's
// databases, or that the engine would take for another: PostgreSQL cuts a
// long name short, so a rule on the name asked for would not be one on the
// database used.
func CheckDatabaseName(engine, name string) error {
	if !utf8.ValidString(name) || !dbNameRe.MatchString(name) || strings.TrimSpace(name) != name {
		return invalid("%q cannot be a database's name", name)
	}
	if engine == EnginePostgreSQL && len(name) > 63 || engine == EngineMariaDB && utf8.RuneCountInString(name) > 64 {
		return invalid("a database's name is at most 63 bytes on PostgreSQL, and 64 characters on MariaDB")
	}
	for _, own := range ownDatabases[engine] {
		if strings.EqualFold(own, name) {
			return invalid("the database %s is the server's own", name)
		}
	}
	return nil
}

// loopback reports whether host is the server's own loopback.
func loopback(host string) bool {
	if a, err := netip.ParseAddr(host); err == nil {
		return a.Unmap().IsLoopback()
	}
	return strings.EqualFold(host, "localhost")
}

// sameHost reports whether two hosts, as airlockd sees them, are one, as
// far as their names say.
func sameHost(a, b string) bool {
	return strings.EqualFold(a, b) || loopback(a) && loopback(b)
}

// maxCA is how much a server's certificate authorities may take.
const maxCA = 64 << 10

// CheckCA refuses what is not PEM certificates, a private key pasted along
// with them above all.
func CheckCA(s string) error {
	if len(s) > maxCA {
		return invalid("the CA is more than %d KiB", maxCA>>10)
	}
	n := 0
	for rest := []byte(s); len(bytes.TrimSpace(rest)) > 0; n++ {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			return invalid("the CA must be PEM certificates")
		}
		if block.Type != "CERTIFICATE" {
			return invalid("the CA must be certificates only, and there is a %s in it", strings.ToLower(block.Type))
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return invalid("the CA has a certificate that cannot be read: %v", err)
		}
	}
	return nil
}

// checkPlace checks how d is reached, and fills in what was left out.
func checkPlace(d *DatabaseServer) error {
	d.CA = strings.TrimSpace(strings.ReplaceAll(d.CA, "\r\n", "\n"))
	if !d.Direct() {
		if d.TLS != "" || d.CA != "" {
			return invalid("TLS and a CA are for a server airlockd connects to itself: this one is reached inside SSH")
		}
		if d.Host == "" {
			d.Host = "127.0.0.1"
		}
	} else {
		if d.Host == "" {
			return invalid("a server that is reached directly needs a host")
		}
		if d.TLS == "" {
			d.TLS = TLSVerify
		}
		if !slices.Contains(TLSModes(), d.TLS) {
			return invalid("tls must be one of %s", strings.Join(TLSModes(), ", "))
		}
		if d.CA != "" && d.TLS != TLSVerify {
			return invalid("a CA is of use only with tls %s", TLSVerify)
		}
		if err := CheckCA(d.CA); err != nil {
			return err
		}
	}
	if d.Port == 0 {
		d.Port = enginePorts[d.Engine]
	}
	if !hostRe.MatchString(d.Host) {
		return invalid("host %q is not a valid host name or address", d.Host)
	}
	if d.Port < 1 || d.Port > 65535 {
		return invalid("port %d out of range", d.Port)
	}
	return nil
}

func checkDatabaseServer(tx *bolt.Tx, d *DatabaseServer) error {
	if err := checkName("database server", d.Name); err != nil {
		return err
	}
	if len(d.Description) > 200 || strings.ContainsAny(d.Description, "\r\n\x00") {
		return invalid("description must be one line of at most 200 characters")
	}
	d.Tags = spec.NormalizeTags(d.Tags)
	if err := spec.CheckTags(d.Tags); err != nil {
		return invalid("%v", err)
	}
	if !d.Direct() && tx.Bucket(bConnections).Get([]byte(d.Connection)) == nil {
		return notFound("connection", d.Connection)
	}
	if _, known := enginePorts[d.Engine]; !known {
		return invalid("engine must be one of %s", strings.Join(Engines(), ", "))
	}
	if d.Compress && d.Engine != EngineMariaDB {
		return invalid("only MariaDB and MySQL can compress a session")
	}
	if err := checkPlace(d); err != nil {
		return err
	}
	if !dbNameRe.MatchString(d.User) {
		return invalid("user must be the user that logs in to the server")
	}
	return checkRecordedOnce(tx, d)
}

// checkRecordedOnce refuses a second record of one server: the policies on
// its databases would be the ones of whichever record was asked.
func checkRecordedOnce(tx *bolt.Tx, d *DatabaseServer) error {
	conns, err := listJSON[Connection](tx.Bucket(bConnections))
	if err != nil {
		return err
	}
	all, err := listJSON[DatabaseServer](tx.Bucket(bDatabaseServers))
	if err != nil {
		return err
	}
	for _, o := range all {
		if o.Name == d.Name {
			continue
		}
		if d.Engine == o.Engine && d.Port == o.Port && sameHost(d.machine(conns), o.machine(conns)) {
			return invalid("this server is recorded already, as %s", o.Name)
		}
	}
	return nil
}

// machine is the host the database server is on, as far as its record
// says: its connection's for one on that server's loopback.
func (d *DatabaseServer) machine(conns []Connection) string {
	if via, ok := d.Via(conns); ok && !d.Direct() && loopback(d.Host) {
		return via.Host
	}
	return d.Host
}

// CheckDatabaseServer runs the checks a save runs, saving nothing.
func (s *Store) CheckDatabaseServer(d DatabaseServer) error {
	return s.db.View(func(tx *bolt.Tx) error { return checkDatabaseServer(tx, &d) })
}

// CreateDatabaseServer adds a database server. Its password is set apart.
func (s *Store) CreateDatabaseServer(d DatabaseServer) (DatabaseServer, error) {
	err := s.update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bDatabaseServers)
		if b.Get([]byte(d.Name)) != nil {
			return exists("database server", d.Name)
		}
		if err := checkDatabaseServer(tx, &d); err != nil {
			return err
		}
		id := make([]byte, 8)
		if _, err := rand.Read(id); err != nil {
			return err
		}
		d.ID, d.PasswordSet, d.Created = hex.EncodeToString(id), time.Time{}, s.now()
		d.Updated = d.Created
		if err := putJSON(b, []byte(d.Name), d); err != nil {
			return err
		}
		return checkBypasses(tx)
	})
	return d, err
}

// UpdateDatabaseServer applies fn to a database server and saves it.
func (s *Store) UpdateDatabaseServer(name string, fn func(*DatabaseServer) error) (DatabaseServer, error) {
	var d DatabaseServer
	err := s.update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bDatabaseServers)
		old, err := getDatabaseServer(tx, name)
		if err != nil {
			return err
		}
		d = old
		if err := fn(&d); err != nil {
			return err
		}
		if d.Name != name {
			return invalid("database servers cannot be renamed")
		}
		if err := checkDatabaseServer(tx, &d); err != nil {
			return err
		}
		d.ID, d.PasswordSet, d.Created, d.Updated = old.ID, old.PasswordSet, old.Created, s.now()
		if err := putJSON(b, []byte(name), d); err != nil {
			return err
		}
		return checkBypasses(tx)
	})
	return d, err
}

func getDatabaseServer(tx *bolt.Tx, name string) (DatabaseServer, error) {
	d, found, err := getJSON[DatabaseServer](tx.Bucket(bDatabaseServers), name)
	if err == nil && !found {
		err = notFound("database server", name)
	}
	return d, err
}

// GetDatabaseServer returns one database server.
func (s *Store) GetDatabaseServer(name string) (DatabaseServer, error) {
	var d DatabaseServer
	err := s.db.View(func(tx *bolt.Tx) error {
		var err error
		d, err = getDatabaseServer(tx, name)
		return err
	})
	return d, err
}

// ListDatabaseServers returns all database servers sorted by name.
func (s *Store) ListDatabaseServers() ([]DatabaseServer, error) {
	var out []DatabaseServer
	err := s.db.View(func(tx *bolt.Tx) error {
		var err error
		out, err = listJSON[DatabaseServer](tx.Bucket(bDatabaseServers))
		return err
	})
	return out, err
}

// DeleteDatabaseServer removes a server's record and its password. Its
// databases, and their backups, stay.
func (s *Store) DeleteDatabaseServer(name string) error {
	return s.update(func(tx *bolt.Tx) error {
		d, err := getDatabaseServer(tx, name)
		if err != nil {
			return err
		}
		if err := tx.Bucket(bDatabasePasswords).Delete([]byte(d.ID)); err != nil {
			return fmt.Errorf("delete password: %w", err)
		}
		return tx.Bucket(bDatabaseServers).Delete([]byte(name))
	})
}

func passwordAAD(id string) string { return vault.AAD("database_server_passwords", id, "password") }

// SetDatabasePassword seals the password airlockd logs in to the server
// with, replacing any it had. An empty one removes it.
func (s *Store) SetDatabasePassword(name string, password []byte, k *vault.Keyring) (DatabaseServer, error) {
	var d DatabaseServer
	if len(password) > 0 {
		if err := checkSecret("PASSWORD", password); err != nil {
			return d, err
		}
	}
	err := s.db.Update(func(tx *bolt.Tx) error {
		var err error
		if d, err = getDatabaseServer(tx, name); err != nil {
			return err
		}
		b := tx.Bucket(bDatabasePasswords)
		d.PasswordSet, d.Updated = time.Time{}, s.now()
		if len(password) == 0 {
			err = b.Delete([]byte(d.ID))
		} else {
			var sealed []byte
			if sealed, err = k.Seal(passwordAAD(d.ID), password); err != nil {
				return err
			}
			d.PasswordSet = d.Updated
			err = b.Put([]byte(d.ID), sealed)
		}
		if err != nil {
			return err
		}
		return putJSON(tx.Bucket(bDatabaseServers), []byte(name), d)
	})
	return d, err
}

// DatabasePassword opens a server's password, for the connector that
// logs in with it. Nothing else should call it. It is empty when none is
// set.
func (s *Store) DatabasePassword(d DatabaseServer, k *vault.Keyring) ([]byte, error) {
	var out []byte
	err := s.db.View(func(tx *bolt.Tx) error {
		sealed := tx.Bucket(bDatabasePasswords).Get([]byte(d.ID))
		if sealed == nil {
			return nil
		}
		var err error
		if out, err = k.Open(passwordAAD(d.ID), sealed); err != nil {
			return fmt.Errorf("password of database server %s: %w", d.Name, err)
		}
		return nil
	})
	return out, err
}

// connectionDatabaseServers names the database servers on a connection.
func connectionDatabaseServers(tx *bolt.Tx, conn string) ([]string, error) {
	all, err := listJSON[DatabaseServer](tx.Bucket(bDatabaseServers))
	var names []string
	for _, d := range all {
		if d.Connection == conn {
			names = append(names, d.Name)
		}
	}
	return names, err
}
