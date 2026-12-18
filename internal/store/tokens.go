package store

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/jlrickert/airlock/internal/spec"
)

// Token kinds and their secret prefixes.
const (
	TokenAgent  = "agent"
	TokenOwner  = "owner"
	AgentPrefix = "alk_"
	OwnerPrefix = "alo_"
)

// ListTargetsTool is the always-present MCP tool that lists connections.
const ListTargetsTool = "list_targets"

// ErrExpired means the token exists but has expired.
var ErrExpired = errors.New("token expired")

// Token is an API credential. Only its SHA-256 is stored. Agent tokens are
// accepted on /mcp only and are scoped; owner tokens are accepted on /api
// only and carry full rights.
type Token struct {
	Name          string            `json:"name"`
	Kind          string            `json:"kind"`
	Hash          string            `json:"hash,omitempty"`
	Hint          string            `json:"hint"`
	Connections   []string          `json:"connections,omitempty"`
	Labels        map[string]string `json:"labels,omitempty"`
	Tools         []string          `json:"tools,omitempty"`
	AllTools      bool              `json:"all_tools,omitempty"`
	CIDRs         []string          `json:"cidrs,omitempty"`
	RatePerMinute int               `json:"rate_per_minute,omitempty"`
	Expires       time.Time         `json:"expires,omitzero"`
	Created       time.Time         `json:"created"`
	Updated       time.Time         `json:"updated"`
}

// AllowsConnection reports whether the token reaches the connection: by
// name, or by matching every label in a non-empty label selector.
func (t *Token) AllowsConnection(c *Connection) bool {
	if containsStr(t.Connections, c.Name) {
		return true
	}
	return len(t.Labels) > 0 && c.MatchLabels(t.Labels)
}

// AllowsTool reports whether the token may call the tool.
func (t *Token) AllowsTool(name string) bool {
	return name == ListTargetsTool || t.AllTools || containsStr(t.Tools, name)
}

// AllowsAddr reports whether a request from addr may use the token.
func (t *Token) AllowsAddr(addr netip.Addr) bool {
	if len(t.CIDRs) == 0 {
		return true
	}
	addr = addr.Unmap()
	for _, c := range t.CIDRs {
		if p, err := netip.ParsePrefix(c); err == nil && p.Contains(addr) {
			return true
		}
	}
	return false
}

// Expired reports whether the token has expired at now.
func (t *Token) Expired(now time.Time) bool { return !t.Expires.IsZero() && !now.Before(t.Expires) }

// HashToken returns the stored form of a token secret.
func HashToken(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

func newSecret(prefix string) string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return prefix + base64.RawURLEncoding.EncodeToString(b)
}

func checkToken(t *Token) error {
	if err := checkName("token", t.Name); err != nil {
		return err
	}
	switch t.Kind {
	case TokenAgent:
	case TokenOwner:
		if len(t.Connections)+len(t.Labels)+len(t.Tools) > 0 || t.AllTools {
			return invalid("owner tokens have no scope")
		}
	default:
		return invalid("token kind must be agent or owner")
	}
	t.Connections = normalizeList(t.Connections)
	for _, c := range t.Connections {
		if err := checkName("connection", c); err != nil {
			return err
		}
	}
	for k, v := range t.Labels {
		if !labelRe.MatchString(k) || !labelRe.MatchString(v) {
			return invalid("label %s=%s must match %s", k, v, labelRe)
		}
	}
	t.Tools = normalizeList(t.Tools)
	for _, n := range t.Tools {
		if !spec.NameRe.MatchString(n) {
			return invalid("tool name %q must match %s", n, spec.NameRe)
		}
	}
	for i, c := range t.CIDRs {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			a, aerr := netip.ParseAddr(c)
			if aerr != nil {
				return invalid("cidr %q: %v", c, err)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		t.CIDRs[i] = p.Masked().String()
	}
	t.CIDRs = normalizeList(t.CIDRs)
	if t.RatePerMinute < 0 {
		return invalid("rate must not be negative")
	}
	return nil
}

// CreateToken stores a new token and returns it with its secret, which is
// not kept and cannot be shown again.
func (s *Store) CreateToken(t Token) (Token, string, error) {
	prefix := AgentPrefix
	if t.Kind == TokenOwner {
		prefix = OwnerPrefix
	}
	if err := checkToken(&t); err != nil {
		return t, "", err
	}
	secret := newSecret(prefix)
	t.Hash = HashToken(secret)
	t.Hint = secret[:len(prefix)+4] + "…" + secret[len(secret)-4:]
	t.Created = s.now()
	t.Updated = t.Created
	if t.Expired(t.Created) {
		return t, "", invalid("expiry is in the past")
	}
	err := s.update(func(tx *bolt.Tx) error {
		tokens := tx.Bucket(bTokens)
		if tokens.Get([]byte(t.Name)) != nil {
			return exists("token", t.Name)
		}
		if err := tx.Bucket(bTokenHashes).Put([]byte(t.Hash), []byte(t.Name)); err != nil {
			return err
		}
		return putJSON(tokens, []byte(t.Name), t)
	})
	if err != nil {
		return t, "", err
	}
	return t, secret, nil
}

// LookupToken finds the token for a presented secret. Unknown secrets
// return ErrNotFound and expired ones ErrExpired.
func (s *Store) LookupToken(secret string) (Token, error) {
	var t Token
	if !strings.HasPrefix(secret, AgentPrefix) && !strings.HasPrefix(secret, OwnerPrefix) {
		return t, fmt.Errorf("token: %w", ErrNotFound)
	}
	h := HashToken(secret)
	err := s.db.View(func(tx *bolt.Tx) error {
		name := tx.Bucket(bTokenHashes).Get([]byte(h))
		if name == nil {
			return fmt.Errorf("token: %w", ErrNotFound)
		}
		var found bool
		var err error
		t, found, err = getJSON[Token](tx.Bucket(bTokens), string(name))
		if err == nil && (!found || t.Hash != h) {
			err = fmt.Errorf("token: %w", ErrNotFound)
		}
		return err
	})
	if err != nil {
		return Token{}, err
	}
	if t.Expired(s.now()) {
		return Token{}, ErrExpired
	}
	return t, nil
}

// UpdateToken applies fn to a token's scope and saves it. The name, kind
// and secret cannot change.
func (s *Store) UpdateToken(name string, fn func(*Token) error) (Token, error) {
	var t Token
	err := s.update(func(tx *bolt.Tx) error {
		tokens := tx.Bucket(bTokens)
		var found bool
		var err error
		t, found, err = getJSON[Token](tokens, name)
		if err != nil {
			return err
		}
		if !found {
			return notFound("token", name)
		}
		orig := t
		if err := fn(&t); err != nil {
			return err
		}
		if t.Name != orig.Name || t.Kind != orig.Kind || t.Hash != orig.Hash || t.Hint != orig.Hint {
			return invalid("a token's name, kind and secret cannot change")
		}
		if err := checkToken(&t); err != nil {
			return err
		}
		t.Updated = s.now()
		return putJSON(tokens, []byte(name), t)
	})
	return t, err
}

// GetToken returns one token.
func (s *Store) GetToken(name string) (Token, error) {
	var t Token
	err := s.db.View(func(tx *bolt.Tx) error {
		var found bool
		var err error
		t, found, err = getJSON[Token](tx.Bucket(bTokens), name)
		if err == nil && !found {
			err = notFound("token", name)
		}
		return err
	})
	return t, err
}

// ListTokens returns all tokens sorted by name.
func (s *Store) ListTokens() ([]Token, error) {
	var out []Token
	err := s.db.View(func(tx *bolt.Tx) error {
		var err error
		out, err = listJSON[Token](tx.Bucket(bTokens))
		return err
	})
	return out, err
}

// RevokeToken deletes a token; its secret stops working at once.
func (s *Store) RevokeToken(name string) error {
	return s.update(func(tx *bolt.Tx) error {
		tokens := tx.Bucket(bTokens)
		t, found, err := getJSON[Token](tokens, name)
		if err != nil {
			return err
		}
		if !found {
			return notFound("token", name)
		}
		if err := tx.Bucket(bTokenHashes).Delete([]byte(t.Hash)); err != nil {
			return err
		}
		return tokens.Delete([]byte(name))
	})
}
