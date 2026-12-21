package store

import (
	"bytes"
	"fmt"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/jlrickert/airlock/internal/spec"
	"github.com/jlrickert/airlock/internal/vault"
)

// Connection secrets are values a connection's scripts get as
// AIRLOCK_SECRET_NAME. They are sealed with the vault, can be set and
// removed, and are never read back: only the transport opens them, to hand
// them to a script. The connection keeps their names and when each was set.

var bConnSecrets = bucket("connection_secrets")

// MaxSecretSize bounds one secret's value.
const MaxSecretSize = 64 << 10

func secretKey(conn, name string) []byte { return []byte(conn + "\x00" + name) }

func secretAAD(conn, name string) string {
	return vault.AAD("connection_secrets", conn+"/"+name, "value")
}

// checkSecret checks a secret's name and value.
func checkSecret(name string, value []byte) error {
	if !spec.VarNameRe.MatchString(name) {
		return invalid("secret name %q must match %s", name, spec.VarNameRe)
	}
	switch {
	case len(value) == 0:
		return invalid("secret %s is empty", name)
	case len(value) > MaxSecretSize:
		return invalid("secret %s is over %d bytes", name, MaxSecretSize)
	case bytes.IndexByte(value, 0) >= 0:
		return invalid("secret %s contains a NUL byte", name)
	}
	return nil
}

// SetConnectionSecret seals value and stores it as the connection's secret
// name, replacing any value it had.
func (s *Store) SetConnectionSecret(conn, name string, value []byte, k *vault.Keyring) (Connection, error) {
	if err := checkSecret(name, value); err != nil {
		return Connection{}, err
	}
	sealed, err := k.Seal(secretAAD(conn, name), value)
	if err != nil {
		return Connection{}, err
	}
	var c Connection
	err = s.db.Update(func(tx *bolt.Tx) error {
		conns := tx.Bucket(bConnections)
		var found bool
		if c, found, err = getJSON[Connection](conns, conn); err != nil {
			return err
		} else if !found {
			return notFound("connection", conn)
		}
		if err := tx.Bucket(bConnSecrets).Put(secretKey(conn, name), sealed); err != nil {
			return err
		}
		now := s.now()
		if c.Secrets == nil {
			c.Secrets = map[string]time.Time{}
		}
		c.Secrets[name] = now
		c.Updated = now
		return putJSON(conns, []byte(conn), c)
	})
	return c, err
}

// DeleteConnectionSecret removes one of a connection's secrets.
func (s *Store) DeleteConnectionSecret(conn, name string) (Connection, error) {
	var c Connection
	err := s.db.Update(func(tx *bolt.Tx) error {
		conns := tx.Bucket(bConnections)
		var found bool
		var err error
		if c, found, err = getJSON[Connection](conns, conn); err != nil {
			return err
		} else if !found {
			return notFound("connection", conn)
		}
		if _, ok := c.Secrets[name]; !ok {
			return notFound("secret", name)
		}
		if err := tx.Bucket(bConnSecrets).Delete(secretKey(conn, name)); err != nil {
			return err
		}
		delete(c.Secrets, name)
		if len(c.Secrets) == 0 {
			c.Secrets = nil
		}
		c.Updated = s.now()
		return putJSON(conns, []byte(conn), c)
	})
	return c, err
}

// ConnectionSecrets opens every secret of a connection, for the transport
// to hand to a script. Nothing else should call it.
func (s *Store) ConnectionSecrets(conn string, k *vault.Keyring) (map[string]string, error) {
	out := map[string]string{}
	err := s.db.View(func(tx *bolt.Tx) error {
		prefix := []byte(conn + "\x00")
		cur := tx.Bucket(bConnSecrets).Cursor()
		for key, sealed := cur.Seek(prefix); key != nil && bytes.HasPrefix(key, prefix); key, sealed = cur.Next() {
			name := strings.TrimPrefix(string(key), string(prefix))
			v, err := k.Open(secretAAD(conn, name), sealed)
			if err != nil {
				return fmt.Errorf("secret %s of %s: %w", name, conn, err)
			}
			out[name] = string(v)
		}
		return nil
	})
	if err != nil || len(out) == 0 {
		return nil, err
	}
	return out, nil
}

// deleteSecrets drops every secret value of a connection.
func deleteSecrets(tx *bolt.Tx, conn string) error {
	b := tx.Bucket(bConnSecrets)
	prefix := []byte(conn + "\x00")
	var keys [][]byte
	cur := b.Cursor()
	for key, _ := cur.Seek(prefix); key != nil && bytes.HasPrefix(key, prefix); key, _ = cur.Next() {
		keys = append(keys, bytes.Clone(key))
	}
	for _, key := range keys {
		if err := b.Delete(key); err != nil {
			return err
		}
	}
	return nil
}
