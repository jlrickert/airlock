package sshkey

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestGenerateRoundTrip(t *testing.T) {
	k, err := Generate("airlock")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(k.Public, "ssh-ed25519 ") || !strings.HasPrefix(k.Fingerprint, "SHA256:") {
		t.Fatalf("%+v", k)
	}
	again, err := Parse(k.Private, nil)
	if err != nil {
		t.Fatal(err)
	}
	if again.Fingerprint != k.Fingerprint {
		t.Fatal("fingerprint changed on reparse")
	}
	if _, err := Signer(k.Private); err != nil {
		t.Fatal(err)
	}
}

func TestEncryptedKey(t *testing.T) {
	k, err := Generate("")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := ssh.ParseRawPrivateKey(k.Private)
	block, err := ssh.MarshalPrivateKeyWithPassphrase(raw, "", []byte("s3cret"))
	if err != nil {
		t.Fatal(err)
	}
	enc := pem.EncodeToMemory(block)
	if _, err := Parse(enc, nil); !errors.Is(err, ErrPassphrase) {
		t.Fatalf("missing passphrase: %v", err)
	}
	if _, err := Parse(enc, []byte("wrong")); !errors.Is(err, ErrPassphrase) {
		t.Fatalf("wrong passphrase: %v", err)
	}
	got, err := Parse(enc, []byte("s3cret"))
	if err != nil {
		t.Fatal(err)
	}
	if got.Fingerprint != k.Fingerprint {
		t.Fatal("decrypted key differs")
	}
	if strings.Contains(string(got.Private), "aes256") {
		t.Fatal("stored key still encrypted")
	}
}

func TestPKCS8ECDSA(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	k, err := Parse(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(k.Public, "ecdsa-sha2-nistp384 ") {
		t.Fatalf("public %q", k.Public)
	}
}

func TestGarbage(t *testing.T) {
	if _, err := Parse([]byte("not a key"), nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("garbage: %v", err)
	}
}
