package vault

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func fastArgon(t *testing.T) {
	old := DefaultArgon2
	DefaultArgon2 = Argon2Params{Time: 1, MemoryKiB: 8 * 1024, Threads: 1}
	t.Cleanup(func() { DefaultArgon2 = old })
}

func TestParseSecret(t *testing.T) {
	if !ParseSecret([]byte(GenerateKey() + "\n")).IsRaw() {
		t.Fatal("generated key should parse as raw")
	}
	if ParseSecret([]byte("correct horse battery staple")).IsRaw() {
		t.Fatal("passphrase parsed as raw")
	}
	// base64 of 16 bytes is not a raw key.
	if ParseSecret([]byte("AAAAAAAAAAAAAAAAAAAAAA==")).IsRaw() {
		t.Fatal("short base64 parsed as raw")
	}
}

func TestRoundTripRawAndPassphrase(t *testing.T) {
	fastArgon(t)
	for _, s := range []Secret{ParseSecret([]byte(GenerateKey())), ParseSecret([]byte("a long enough passphrase"))} {
		h, k, err := Init(s)
		if err != nil {
			t.Fatal(err)
		}
		aad := AAD("credentials", "web", "secret")
		ct, err := k.Seal(aad, []byte("hunter2"))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(ct, []byte("hunter2")) {
			t.Fatal("plaintext visible")
		}
		k2, err := Unlock(h, s)
		if err != nil {
			t.Fatal(err)
		}
		pt, err := k2.Open(aad, ct)
		if err != nil || string(pt) != "hunter2" {
			t.Fatalf("open: %q %v", pt, err)
		}
		if _, err := k2.Open(AAD("credentials", "db", "secret"), ct); err == nil {
			t.Fatal("moved ciphertext opened")
		}
		ct[len(ct)-1] ^= 1
		if _, err := k2.Open(aad, ct); err == nil {
			t.Fatal("tampered ciphertext opened")
		}
	}
}

func TestWrongSecret(t *testing.T) {
	fastArgon(t)
	h, _, err := Init(ParseSecret([]byte(GenerateKey())))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Unlock(h, ParseSecret([]byte(GenerateKey()))); !errors.Is(err, ErrWrongSecret) {
		t.Fatalf("want ErrWrongSecret, got %v", err)
	}
	if _, err := Unlock(h, ParseSecret([]byte("a long enough passphrase"))); !errors.Is(err, ErrWrongSecret) {
		t.Fatalf("passphrase against raw vault: %v", err)
	}
}

func TestShortPassphraseRefused(t *testing.T) {
	if _, _, err := Init(ParseSecret([]byte("short"))); err == nil {
		t.Fatal("short passphrase accepted")
	}
}

func TestRekeyKeepsData(t *testing.T) {
	fastArgon(t)
	old := ParseSecret([]byte(GenerateKey()))
	_, k, err := Init(old)
	if err != nil {
		t.Fatal(err)
	}
	ct, _ := k.Seal("x", []byte("data"))
	next := ParseSecret([]byte("a brand new passphrase!"))
	h2, err := k.Rekey(next)
	if err != nil {
		t.Fatal(err)
	}
	if h2.KDF != KDFArgon2id {
		t.Fatalf("kdf %s", h2.KDF)
	}
	k2, err := Unlock(h2, next)
	if err != nil {
		t.Fatal(err)
	}
	if pt, err := k2.Open("x", ct); err != nil || string(pt) != "data" {
		t.Fatalf("after rekey: %q %v", pt, err)
	}
}

func TestClosedKeyring(t *testing.T) {
	_, k, err := Init(ParseSecret([]byte(GenerateKey())))
	if err != nil {
		t.Fatal(err)
	}
	k.Close()
	if _, err := k.Seal("x", nil); !errors.Is(err, ErrSealed) {
		t.Fatalf("seal after close: %v", err)
	}
	var nilK *Keyring
	if _, err := nilK.Open("x", nil); !errors.Is(err, ErrSealed) {
		t.Fatalf("nil keyring: %v", err)
	}
}

func TestLoadSecretOrder(t *testing.T) {
	dir := t.TempDir()
	key := GenerateKey()
	if err := os.WriteFile(filepath.Join(dir, CredentialName), []byte(key), 0o600); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "k")
	if err := os.WriteFile(file, []byte("file passphrase value"), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("CREDENTIALS_DIRECTORY", dir)
	t.Setenv(EnvKeyFile, file)
	t.Setenv(EnvKey, "env passphrase value")
	_, src, err := LoadSecret()
	if err != nil || src != "systemd credential" {
		t.Fatalf("got %q %v", src, err)
	}

	t.Setenv("CREDENTIALS_DIRECTORY", "")
	_, src, err = LoadSecret()
	if err != nil || src != EnvKeyFile {
		t.Fatalf("got %q %v", src, err)
	}

	t.Setenv(EnvKeyFile, "")
	s, src, err := LoadSecret()
	if err != nil || src != EnvKey || s.IsRaw() {
		t.Fatalf("got %q %v", src, err)
	}
	if _, ok := os.LookupEnv(EnvKey); ok {
		t.Fatal("env key not unset after read")
	}
	if _, _, err := LoadSecret(); !errors.Is(err, ErrNoSecret) {
		t.Fatalf("want ErrNoSecret, got %v", err)
	}
}
