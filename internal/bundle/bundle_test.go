package bundle

import (
	"bytes"
	"errors"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	Params = KDF{Time: 1, MemoryKiB: 8 * 1024, Threads: 1}
	pass := []byte("correct horse battery")
	b, err := Seal("credentials", pass, []byte(`[{"name":"x"}]`))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, []byte(`"name"`)) {
		t.Fatal("plaintext visible")
	}
	pt, err := Open("credentials", pass, b)
	if err != nil || string(pt) != `[{"name":"x"}]` {
		t.Fatalf("%q %v", pt, err)
	}
	if _, err := Open("credentials", []byte("wrong passphrase!"), b); !errors.Is(err, ErrPassphrase) {
		t.Fatalf("wrong passphrase: %v", err)
	}
	if _, err := Open("connections", pass, b); err == nil {
		t.Fatal("kind not checked")
	}
	if _, err := Seal("credentials", []byte("short"), nil); err == nil {
		t.Fatal("short passphrase accepted")
	}
}
