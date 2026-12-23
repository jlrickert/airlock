package store

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/jlrickert/airlock/internal/spec"
)

// bTokens holds tokens by name, bTokenHashes each token's name by the hash
// of its secret.
var (
	bTokens      = bucket("tokens")
	bTokenHashes = bucket("token_hashes")
)

// Token kinds and their secret prefixes. Every airlock secret starts
// "al", a letter and an underscore, which is what package output redacts.
const (
	TokenAgent  = "agent"
	TokenOwner  = "owner"
	TokenCLI    = "cli"
	AgentPrefix = "alk_"
	OwnerPrefix = "alo_"
	CLIPrefix   = "alc_"
)

// TokenPrefixes maps each token kind to its secret's prefix.
func TokenPrefixes() map[string]string {
	return map[string]string{TokenAgent: AgentPrefix, TokenOwner: OwnerPrefix, TokenCLI: CLIPrefix}
}

// CLISessionMax is the longest a CLI session token (from airlock login's
// device flow) may live.
const CLISessionMax = 12 * time.Hour

// ErrExpired means the token exists but has expired.
var ErrExpired = errors.New("token expired")

// Token is an API credential. Only its secret's SHA-256 is stored, and
// that never leaves this package. Agent tokens are
// accepted on /mcp only and are scoped; owner tokens and CLI session tokens
// are accepted on /api only and carry full rights. CLI session tokens come
// only from an approved device login and expire within CLISessionMax.
type Token struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
	Hint string `json:"hint"`
	// Connections are the connections the token reaches, and Tools the
	// tools it may call on them. Tools are matched against each tool's
	// tags including the automatic ones (spec.AutoTag): deny writes for
	// read-only tools.
	Connections   Scope    `json:"connections,omitzero"`
	Tools         Scope    `json:"tools,omitzero"`
	CIDRs         []string `json:"cidrs,omitempty"`
	RatePerMinute int      `json:"rate_per_minute,omitempty"`
	// TunnelPorts are the loopback ports an agent token may open tunnels
	// to, on connections it reaches whose own tunnel_ports also list them.
	// Empty means no tunnels.
	TunnelPorts []int `json:"tunnel_ports,omitempty"`
	// Services are the connection services, by name, an agent token may
	// open tunnels to on connections it reaches that have them.
	Services []string `json:"services,omitempty"`
	// Shell lets an agent token open shells and run commands on the
	// connections it reaches that allow shells. Off by default.
	Shell bool `json:"shell,omitempty"`
	// Databases are what an agent token may do with databases, and with
	// which of their tables. Empty means none.
	Databases []DatabaseGrant `json:"databases,omitempty"`
	Expires   time.Time       `json:"expires,omitzero"`
	Created   time.Time       `json:"created"`
	Updated   time.Time       `json:"updated"`

	// hash is the SHA-256 of the secret, set on tokens read from the
	// store.
	hash string
}

// Generation tells one token from a later one made under the same name:
// it changes with the secret. It is empty for a token that did not come
// from the store, and is for comparing only, never for showing.
func (t Token) Generation() string { return t.hash }

// tokenRecord is a token as stored: the public fields and the hash of
// its secret.
type tokenRecord struct {
	Token
	Hash string `json:"hash"`
}

func getToken(b *bolt.Bucket, name string) (Token, bool, error) {
	r, found, err := getJSON[tokenRecord](b, name)
	r.hash = r.Hash
	return r.Token, found, err
}

func putToken(b *bolt.Bucket, t Token) error {
	return putJSON(b, []byte(t.Name), tokenRecord{Token: t, Hash: t.hash})
}

func listTokens(b *bolt.Bucket) ([]Token, error) {
	recs, err := listJSON[tokenRecord](b)
	out := make([]Token, len(recs))
	for i, r := range recs {
		r.hash = r.Hash
		out[i] = r.Token
	}
	return out, err
}

// Expired reports whether the token has expired at now.
func (t *Token) Expired(now time.Time) bool { return !t.Expires.IsZero() && !now.Before(t.Expires) }

// HashToken returns the stored form of a token secret.
func HashToken(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

func hasTokenPrefix(secret string) bool {
	for _, p := range TokenPrefixes() {
		if strings.HasPrefix(secret, p) {
			return true
		}
	}
	return false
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
	case TokenOwner, TokenCLI:
		// The API does not apply address or rate limits, so a token
		// must not claim them.
		if !t.Connections.Empty() || !t.Tools.Empty() || len(t.TunnelPorts)+len(t.Services)+len(t.CIDRs)+len(t.Databases) > 0 || t.Shell || t.RatePerMinute != 0 {
			return invalid("%s tokens have no scope, address or rate limits", t.Kind)
		}
	default:
		return invalid("token kind must be agent or owner, or cli for a CLI session")
	}
	if err := t.Connections.check("connection", NameRe); err != nil {
		return err
	}
	if err := t.Tools.check("tool", spec.NameRe); err != nil {
		return err
	}
	for i := range t.Databases {
		if err := t.Databases[i].check(); err != nil {
			return err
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
		t.CIDRs[i] = UnmapPrefix(p).String()
	}
	t.CIDRs = normalizeList(t.CIDRs)
	if t.RatePerMinute < 0 {
		return invalid("rate must not be negative")
	}
	t.TunnelPorts = slices.Compact(slices.Sorted(slices.Values(t.TunnelPorts)))
	for _, p := range t.TunnelPorts {
		if p < 1 || p > 65535 {
			return invalid("tunnel port %d out of range", p)
		}
	}
	t.Services = normalizeList(t.Services)
	for _, n := range t.Services {
		if !ServiceNameRe.MatchString(n) {
			return invalid("service name %q must match %s", n, ServiceNameRe)
		}
	}
	return nil
}

// CreateToken stores a new token and returns it with its secret, which is
// not kept and cannot be shown again.
func (s *Store) CreateToken(t Token) (Token, string, error) {
	if err := checkToken(&t); err != nil {
		return t, "", err
	}
	prefix := TokenPrefixes()[t.Kind]
	secret := newSecret(prefix)
	t.hash = HashToken(secret)
	t.Hint = secret[:len(prefix)+4] + "…" + secret[len(secret)-4:]
	t.Created = s.now()
	t.Updated = t.Created
	if t.Kind == TokenCLI && t.Expires.IsZero() {
		t.Expires = t.Created.Add(CLISessionMax)
	}
	if t.Expired(t.Created) {
		return t, "", invalid("expiry is in the past")
	}
	if err := checkCLIExpiry(&t); err != nil {
		return t, "", err
	}
	err := s.update(func(tx *bolt.Tx) error {
		tokens := tx.Bucket(bTokens)
		if tokens.Get([]byte(t.Name)) != nil {
			return exists("token", t.Name)
		}
		if t.Kind == TokenCLI {
			if err := sweepExpired(tx, t.Created); err != nil {
				return err
			}
		}
		if err := tx.Bucket(bTokenHashes).Put([]byte(t.hash), []byte(t.Name)); err != nil {
			return err
		}
		if err := putToken(tokens, t); err != nil {
			return err
		}
		return checkBypasses(tx)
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
	if !hasTokenPrefix(secret) {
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
		t, found, err = getToken(tx.Bucket(bTokens), string(name))
		if err == nil && (!found || t.hash != h) {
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
		t, found, err = getToken(tokens, name)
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
		if t.Name != orig.Name || t.Kind != orig.Kind || t.hash != orig.hash || t.Hint != orig.Hint {
			return invalid("a token's name, kind and secret cannot change")
		}
		if err := checkToken(&t); err != nil {
			return err
		}
		if err := checkCLIExpiry(&t); err != nil {
			return err
		}
		t.Updated = s.now()
		if err := putToken(tokens, t); err != nil {
			return err
		}
		return checkBypasses(tx)
	})
	return t, err
}

// GetToken returns one token.
func (s *Store) GetToken(name string) (Token, error) {
	var t Token
	err := s.db.View(func(tx *bolt.Tx) error {
		var found bool
		var err error
		t, found, err = getToken(tx.Bucket(bTokens), name)
		if err == nil && !found {
			err = notFound("token", name)
		}
		return err
	})
	return t, err
}

// CurrentToken returns the stored token when it is still the one prev was
// read as: the same secret, not expired. A token revoked since, or made
// again under the same name, is ErrNotFound; an expired one ErrExpired.
func (s *Store) CurrentToken(prev Token) (Token, error) {
	t, err := s.GetToken(prev.Name)
	if err != nil {
		return Token{}, err
	}
	if t.hash != prev.hash {
		return Token{}, notFound("token", prev.Name)
	}
	if t.Expired(s.now()) {
		return Token{}, ErrExpired
	}
	return t, nil
}

// ListTokens returns all tokens sorted by name.
func (s *Store) ListTokens() ([]Token, error) {
	var out []Token
	err := s.db.View(func(tx *bolt.Tx) error {
		var err error
		out, err = listTokens(tx.Bucket(bTokens))
		return err
	})
	return out, err
}

// RevokeToken deletes a token; its secret stops working at once, and SSH
// keys bound to it are removed with it.
func (s *Store) RevokeToken(name string) error {
	defer s.forgetTokenUse(name)
	return s.update(func(tx *bolt.Tx) error {
		tokens := tx.Bucket(bTokens)
		t, found, err := getToken(tokens, name)
		if err != nil {
			return err
		}
		if !found {
			return notFound("token", name)
		}
		if err := tx.Bucket(bTokenHashes).Delete([]byte(t.hash)); err != nil {
			return err
		}
		keys := tx.Bucket(bSSHKeys)
		bound, err := listJSON[SSHKey](keys)
		if err != nil {
			return err
		}
		for _, k := range bound {
			if k.Token == name {
				if err := keys.Delete([]byte(k.Name)); err != nil {
					return err
				}
			}
		}
		return tokens.Delete([]byte(name))
	})
}

// checkCLIExpiry keeps a CLI session token within CLISessionMax of its
// creation, so it can never be stretched into a long-lived owner token.
func checkCLIExpiry(t *Token) error {
	if t.Kind != TokenCLI {
		return nil
	}
	if t.Expires.IsZero() || t.Expires.After(t.Created.Add(CLISessionMax)) {
		return invalid("CLI session tokens expire within %s", CLISessionMax)
	}
	return nil
}

// sweepExpired deletes expired CLI session tokens, so logins do not pile
// up. Expired agent and owner tokens stay listed until revoked.
func sweepExpired(tx *bolt.Tx, now time.Time) error {
	tokens := tx.Bucket(bTokens)
	all, err := listTokens(tokens)
	if err != nil {
		return err
	}
	var gone []Token
	for _, t := range all {
		if t.Kind == TokenCLI && t.Expired(now) {
			gone = append(gone, t)
		}
	}
	for _, t := range gone {
		if err := tx.Bucket(bTokenHashes).Delete([]byte(t.hash)); err != nil {
			return err
		}
		if err := tokens.Delete([]byte(t.Name)); err != nil {
			return err
		}
	}
	return nil
}
