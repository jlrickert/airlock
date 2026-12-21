// Package sshkey parses and generates the private keys airlock stores in
// its vault.
package sshkey

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"
)

// Key is a private key normalized for storage.
type Key struct {
	// Private is the key as unencrypted OpenSSH PEM; the vault encrypts it.
	Private []byte
	// Public is the authorized_keys line, without a trailing newline.
	Public string
	// Fingerprint is the SHA256 fingerprint.
	Fingerprint string
}

// ErrPassphrase means the key is encrypted and the passphrase is missing
// or wrong.
var ErrPassphrase = errors.New("ssh key: passphrase missing or wrong")

// ErrInvalid means the input is not a usable private key.
var ErrInvalid = errors.New("ssh key: not a usable private key")

// Parse reads a PEM private key (OpenSSH, PKCS#1, PKCS#8 or SEC1),
// decrypting it with passphrase when needed.
func Parse(pemBytes, passphrase []byte) (Key, error) {
	var raw any
	var err error
	if len(passphrase) > 0 {
		raw, err = ssh.ParseRawPrivateKeyWithPassphrase(pemBytes, passphrase)
		if errors.Is(err, x509.IncorrectPasswordError) { //nolint:staticcheck // x/crypto/ssh reports a wrong passphrase with it
			return Key{}, ErrPassphrase
		}
	} else {
		raw, err = ssh.ParseRawPrivateKey(pemBytes)
		var missing *ssh.PassphraseMissingError
		if errors.As(err, &missing) {
			return Key{}, ErrPassphrase
		}
	}
	if err != nil {
		return Key{}, fmt.Errorf("%w: %v", ErrInvalid, err) //nolint:errorlint // the parser's error is detail only
	}
	return normalize(raw, "")
}

// Generate creates a new ed25519 key.
func Generate(comment string) (Key, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return Key{}, err
	}
	return normalize(priv, comment)
}

func normalize(raw crypto.PrivateKey, comment string) (Key, error) {
	if k, ok := raw.(*ed25519.PrivateKey); ok {
		raw = *k
	}
	signer, err := ssh.NewSignerFromKey(raw)
	if err != nil {
		return Key{}, fmt.Errorf("%w: %v", ErrInvalid, err) //nolint:errorlint // the parser's error is detail only
	}
	block, err := ssh.MarshalPrivateKey(raw, comment)
	if err != nil {
		return Key{}, fmt.Errorf("ssh key: %w", err)
	}
	pub := signer.PublicKey()
	return Key{
		Private:     pem.EncodeToMemory(block),
		Public:      strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))),
		Fingerprint: ssh.FingerprintSHA256(pub),
	}, nil
}

// Signer loads a stored private key.
func Signer(private []byte) (ssh.Signer, error) {
	return ssh.ParsePrivateKey(private)
}
