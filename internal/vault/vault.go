// Package vault seals secrets with a data key that exists only in memory.
//
// A random 256-bit data key (DEK) encrypts every secret with AES-256-GCM.
// The DEK is stored only wrapped by a key-encryption key (KEK) derived from
// a secret supplied at runtime: HKDF-SHA256 when the secret is a raw 32-byte
// key, argon2id when it is a passphrase. Each sealed value is bound to where
// it lives through its additional data, so a ciphertext copied to another
// record fails to open.
package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"

	"golang.org/x/crypto/argon2"
)

// KDF names.
const (
	KDFRaw      = "hkdf-sha256"
	KDFArgon2id = "argon2id"
)

// Argon2Params are the argon2id settings for a passphrase.
type Argon2Params struct {
	Time      uint32 `json:"time"`
	MemoryKiB uint32 `json:"memory_kib"`
	Threads   uint8  `json:"threads"`
}

// DefaultArgon2 is used for new vaults.
var DefaultArgon2 = Argon2Params{Time: 3, MemoryKiB: 64 * 1024, Threads: 4}

// Header is what is stored about a vault: how to derive the KEK, the
// wrapped DEK, and nothing secret.
type Header struct {
	Version    int          `json:"version"`
	KDF        string       `json:"kdf"`
	Salt       []byte       `json:"salt"`
	Argon2     Argon2Params `json:"argon2"`
	WrappedDEK []byte       `json:"wrapped_dek"`
}

// ErrWrongSecret means the secret did not unwrap the data key.
var ErrWrongSecret = errors.New("vault: wrong secret")

// ErrSealed means the vault is not unlocked.
var ErrSealed = errors.New("vault: sealed")

const wrapAAD = "airlock/v1|vault|dek"

// MinPassphrase is the shortest passphrase accepted for a new vault.
const MinPassphrase = 16

// Secret is the runtime secret, either a raw key or a passphrase.
type Secret struct {
	raw        []byte
	passphrase []byte
}

// ParseSecret reads a secret: base64 (standard or URL alphabet) that decodes
// to exactly 32 bytes is a raw key; anything else is a passphrase.
func ParseSecret(b []byte) Secret {
	s := strings.TrimSpace(string(b))
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.RawURLEncoding} {
		if k, err := enc.DecodeString(s); err == nil && len(k) == 32 {
			return Secret{raw: k}
		}
	}
	return Secret{passphrase: []byte(s)}
}

// IsRaw reports whether the secret is a raw key.
func (s Secret) IsRaw() bool { return s.raw != nil }

// Wipe zeroes the secret's bytes.
func (s Secret) Wipe() {
	clear(s.raw)
	clear(s.passphrase)
}

// GenerateKey returns a new raw key, base64-encoded.
func GenerateKey() string {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		panic(err)
	}
	return base64.StdEncoding.EncodeToString(k)
}

func deriveKEK(h *Header, s Secret) ([]byte, error) {
	switch h.KDF {
	case KDFRaw:
		if s.raw == nil {
			return nil, ErrWrongSecret
		}
		return hkdf.Key(sha256.New, s.raw, h.Salt, "airlock vault kek", 32)
	case KDFArgon2id:
		if s.passphrase == nil {
			return nil, ErrWrongSecret
		}
		p := h.Argon2
		if p.Time < 1 || p.Time > 20 || p.MemoryKiB < 8*1024 || p.MemoryKiB > 1024*1024 || p.Threads < 1 {
			return nil, fmt.Errorf("vault: argon2 settings out of range")
		}
		return argon2.IDKey(s.passphrase, h.Salt, p.Time, p.MemoryKiB, p.Threads, 32), nil
	}
	return nil, fmt.Errorf("vault: unknown kdf %q", h.KDF)
}

func gcm(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func seal(key []byte, aad string, plaintext []byte) ([]byte, error) {
	a, err := gcm(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, a.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return a.Seal(nonce, nonce, plaintext, []byte(aad)), nil
}

func open(key []byte, aad string, sealed []byte) ([]byte, error) {
	a, err := gcm(key)
	if err != nil {
		return nil, err
	}
	if len(sealed) < a.NonceSize()+a.Overhead() {
		return nil, errors.New("vault: sealed value too short")
	}
	return a.Open(nil, sealed[:a.NonceSize()], sealed[a.NonceSize():], []byte(aad))
}

// Init creates a new vault for the secret.
func Init(s Secret) (*Header, *Keyring, error) {
	if !s.IsRaw() && len(s.passphrase) < MinPassphrase {
		return nil, nil, fmt.Errorf("vault: a passphrase needs at least %d characters", MinPassphrase)
	}
	dek := make([]byte, 32)
	if _, err := rand.Read(dek); err != nil {
		return nil, nil, err
	}
	h, err := wrap(dek, s)
	if err != nil {
		return nil, nil, err
	}
	return h, &Keyring{dek: dek}, nil
}

func wrap(dek []byte, s Secret) (*Header, error) {
	h := &Header{Version: 1, Salt: make([]byte, 16)}
	if _, err := rand.Read(h.Salt); err != nil {
		return nil, err
	}
	if s.IsRaw() {
		h.KDF = KDFRaw
	} else {
		h.KDF = KDFArgon2id
		h.Argon2 = DefaultArgon2
	}
	kek, err := deriveKEK(h, s)
	if err != nil {
		return nil, err
	}
	defer clear(kek)
	h.WrappedDEK, err = seal(kek, wrapAAD, dek)
	return h, err
}

// Unlock opens the data key with the secret.
func Unlock(h *Header, s Secret) (*Keyring, error) {
	if h == nil || h.Version != 1 {
		return nil, errors.New("vault: unsupported header")
	}
	kek, err := deriveKEK(h, s)
	if err != nil {
		return nil, err
	}
	defer clear(kek)
	dek, err := open(kek, wrapAAD, h.WrappedDEK)
	if err != nil {
		return nil, ErrWrongSecret
	}
	return &Keyring{dek: dek}, nil
}

// Keyring holds the unwrapped data key.
type Keyring struct {
	mu  sync.RWMutex
	dek []byte
}

// Rekey wraps the same data key under a new secret.
func (k *Keyring) Rekey(s Secret) (*Header, error) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	if k.dek == nil {
		return nil, ErrSealed
	}
	if !s.IsRaw() && len(s.passphrase) < MinPassphrase {
		return nil, fmt.Errorf("vault: a passphrase needs at least %d characters", MinPassphrase)
	}
	return wrap(k.dek, s)
}

// Seal encrypts plaintext bound to aad.
func (k *Keyring) Seal(aad string, plaintext []byte) ([]byte, error) {
	if k == nil {
		return nil, ErrSealed
	}
	k.mu.RLock()
	defer k.mu.RUnlock()
	if k.dek == nil {
		return nil, ErrSealed
	}
	return seal(k.dek, aad, plaintext)
}

// Open decrypts a value sealed with the same aad.
func (k *Keyring) Open(aad string, sealed []byte) ([]byte, error) {
	if k == nil {
		return nil, ErrSealed
	}
	k.mu.RLock()
	defer k.mu.RUnlock()
	if k.dek == nil {
		return nil, ErrSealed
	}
	pt, err := open(k.dek, aad, sealed)
	if err != nil {
		return nil, errors.New("vault: value does not open (tampered or moved)")
	}
	return pt, nil
}

// Close forgets the data key.
func (k *Keyring) Close() {
	k.mu.Lock()
	defer k.mu.Unlock()
	clear(k.dek)
	k.dek = nil
}

// AAD builds the additional data that binds a sealed value to its place.
func AAD(bucket, id, purpose string) string {
	return "airlock/v1|" + bucket + "|" + id + "|" + purpose
}

// Equal compares two secrets in constant time.
func Equal(a, b []byte) bool { return subtle.ConstantTimeCompare(a, b) == 1 }

// State holds the keyring of a running gateway, which may be sealed.
type State struct {
	mu sync.RWMutex
	k  *Keyring
}

// Keyring returns the unlocked keyring, or ErrSealed.
func (s *State) Keyring() (*Keyring, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.k == nil {
		return nil, ErrSealed
	}
	return s.k, nil
}

// Set installs an unlocked keyring. A nil keyring seals the state.
func (s *State) Set(k *Keyring) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.k != nil && s.k != k {
		s.k.Close()
	}
	s.k = k
}

// Sealed reports whether no keyring is installed.
func (s *State) Sealed() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.k == nil
}
