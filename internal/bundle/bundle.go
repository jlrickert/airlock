// Package bundle encrypts exports with a passphrase: argon2id derives a
// key, AES-256-GCM seals the payload. Credential exports are always
// bundles, never plaintext.
package bundle

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"

	"golang.org/x/crypto/argon2"
)

// Format identifies a bundle.
const Format = "airlock-bundle"

// MinPassphrase is the shortest accepted bundle passphrase.
const MinPassphrase = 12

// Params are the argon2id settings used for new bundles.
var Params = KDF{Time: 3, MemoryKiB: 64 * 1024, Threads: 4}

// KDF holds argon2id settings.
type KDF struct {
	Time      uint32 `json:"time"`
	MemoryKiB uint32 `json:"memory_kib"`
	Threads   uint8  `json:"threads"`
}

// Bundle is the stored form.
type Bundle struct {
	Format     string `json:"format"`
	Version    int    `json:"version"`
	Kind       string `json:"kind"`
	KDF        KDF    `json:"kdf"`
	Salt       []byte `json:"salt"`
	Ciphertext []byte `json:"ciphertext"`
}

// ErrPassphrase means the passphrase did not open the bundle.
var ErrPassphrase = errors.New("bundle: wrong passphrase or damaged bundle")

func aad(kind string) []byte { return []byte(Format + "/v1|" + kind) }

// Seal encrypts plaintext. kind names the payload, e.g. "credentials".
func Seal(kind string, passphrase, plaintext []byte) ([]byte, error) {
	if len(passphrase) < MinPassphrase {
		return nil, fmt.Errorf("bundle: passphrase needs at least %d characters", MinPassphrase)
	}
	b := Bundle{Format: Format, Version: 1, Kind: kind, KDF: Params, Salt: make([]byte, 16)}
	if _, err := rand.Read(b.Salt); err != nil {
		return nil, err
	}
	a, err := aead(passphrase, b.Salt, b.KDF)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, a.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	b.Ciphertext = a.Seal(nonce, nonce, plaintext, aad(kind))
	return json.MarshalIndent(b, "", "  ")
}

// Open decrypts a bundle of the given kind.
func Open(kind string, passphrase, data []byte) ([]byte, error) {
	var b Bundle
	if err := json.Unmarshal(data, &b); err != nil || b.Format != Format {
		return nil, errors.New("bundle: not an airlock bundle")
	}
	if b.Version != 1 || b.Kind != kind {
		return nil, fmt.Errorf("bundle: expected a version 1 %s bundle", kind)
	}
	k := b.KDF
	if k.Time < 1 || k.Time > 20 || k.MemoryKiB < 8*1024 || k.MemoryKiB > 1024*1024 || k.Threads < 1 {
		return nil, errors.New("bundle: argon2 settings out of range")
	}
	a, err := aead(passphrase, b.Salt, k)
	if err != nil {
		return nil, err
	}
	if len(b.Ciphertext) < a.NonceSize()+a.Overhead() {
		return nil, ErrPassphrase
	}
	pt, err := a.Open(nil, b.Ciphertext[:a.NonceSize()], b.Ciphertext[a.NonceSize():], aad(kind))
	if err != nil {
		return nil, ErrPassphrase
	}
	return pt, nil
}

func aead(passphrase, salt []byte, k KDF) (cipher.AEAD, error) {
	key := argon2.IDKey(passphrase, salt, k.Time, k.MemoryKiB, k.Threads, 32)
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
