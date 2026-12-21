package passwd

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

// Params are argon2id cost settings. A hash records the settings it was
// made with, so they can be raised later; an older hash keeps verifying
// and is replaced at the next sign-in.
type Params struct {
	Memory  uint32 `json:"memory"` // KiB
	Time    uint32 `json:"time"`
	Threads uint8  `json:"threads"`
}

// Default matches the vault's passphrase KDF: 64 MiB, three passes, four
// lanes. airlock has one user, so a slow hash costs little.
var Default = Params{Memory: 64 * 1024, Time: 3, Threads: 4}

const (
	saltLen = 16
	keyLen  = 32

	// MinLen and MaxLen bound a password.
	MinLen = 12
	MaxLen = 256
)

// Hash returns an argon2id hash of password in PHC string format:
// $argon2id$v=19$m=…,t=…,p=…$salt$key.
func Hash(password string, p Params) (string, error) {
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(password), salt, p.Time, p.Memory, p.Threads, keyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, p.Memory, p.Time, p.Threads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key)), nil
}

var errBadHash = errors.New("stored password hash is malformed")

func parse(encoded string) (p Params, salt, key []byte, err error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return p, nil, nil, errBadHash
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return p, nil, nil, errBadHash
	}
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &p.Memory, &p.Time, &p.Threads); err != nil {
		return p, nil, nil, errBadHash
	}
	if salt, err = base64.RawStdEncoding.DecodeString(parts[4]); err != nil {
		return p, nil, nil, errBadHash
	}
	if key, err = base64.RawStdEncoding.DecodeString(parts[5]); err != nil || len(key) == 0 || len(key) > 64 {
		return p, nil, nil, errBadHash
	}
	// Refuse settings no hash of ours would carry, so a corrupted record
	// cannot make one attempt consume unbounded memory or time.
	if p.Memory == 0 || p.Memory > 1<<21 || p.Time == 0 || p.Time > 16 || p.Threads == 0 {
		return p, nil, nil, errBadHash
	}
	return p, salt, key, nil
}

// Verify reports whether password matches the hash, and whether the hash
// was made with settings other than want and should be replaced.
func Verify(encoded, password string, want Params) (ok, stale bool) {
	p, salt, key, err := parse(encoded)
	if err != nil {
		return false, false
	}
	got := argon2.IDKey([]byte(password), salt, p.Time, p.Memory, p.Threads, uint32(len(key))) // #nosec G115 -- len(key) <= 64
	if subtle.ConstantTimeCompare(got, key) != 1 {
		return false, false
	}
	return true, p != want
}

// Check applies the password rules. Its error text is meant for the owner.
func Check(password string) error {
	switch {
	case len(password) < MinLen:
		return fmt.Errorf("the password must be at least %d characters long", MinLen)
	case len(password) > MaxLen:
		return fmt.Errorf("the password must be at most %d characters long", MaxLen)
	}
	return nil
}

// aad binds a sealed secret to its use.
func aad(purpose string) []byte { return []byte("airlock/v1|owner|" + purpose) }

// Sealed is a secret encrypted under a key derived from a password. It
// records the parameters its key was derived with, so it still opens
// after Default changes.
type Sealed struct {
	Params     Params `json:"params"`
	Salt       []byte `json:"salt"`
	Nonce      []byte `json:"nonce"`
	Ciphertext []byte `json:"ciphertext"`
}

func gcm(password string, salt []byte, p Params) (cipher.AEAD, error) {
	key := argon2.IDKey([]byte(password), salt, p.Time, p.Memory, p.Threads, keyLen)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Seal encrypts secret under a key derived from password.
func Seal(password, purpose string, secret []byte) (*Sealed, error) {
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	g, err := gcm(password, salt, Default)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, g.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return &Sealed{Params: Default, Salt: salt, Nonce: nonce, Ciphertext: g.Seal(nil, nonce, secret, aad(purpose))}, nil
}

// Open decrypts a secret sealed with Seal.
func Open(password, purpose string, s *Sealed) ([]byte, error) {
	if s.Params.Time == 0 || s.Params.Memory == 0 || s.Params.Threads == 0 {
		return nil, errors.New("sealed secret is malformed")
	}
	g, err := gcm(password, s.Salt, s.Params)
	if err != nil {
		return nil, err
	}
	if len(s.Nonce) != g.NonceSize() {
		return nil, errors.New("sealed secret is malformed")
	}
	out, err := g.Open(nil, s.Nonce, s.Ciphertext, aad(purpose))
	if err != nil {
		return nil, errors.New("sealed secret does not open with this password")
	}
	return out, nil
}
