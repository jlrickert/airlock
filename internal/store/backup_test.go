package store

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jlrickert/airlock/internal/spec"
	"github.com/jlrickert/airlock/internal/vault"
)

func TestBackupAndCheck(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(filepath.Join(dir, "airlock.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Check(); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Check without a vault: %v", err)
	}
	h, _, err := vault.Init(vault.ParseSecret([]byte(vault.GenerateKey())))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.InitVault(h); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.CreateToken(Token{Name: "agent", Kind: TokenAgent, Tools: Scope{All: true}}); err != nil {
		t.Fatal(err)
	}

	// The backup is taken while the store is open and in use.
	var buf bytes.Buffer
	var size int64
	n, err := s.Backup(&buf, func(n int64) { size = n })
	if err != nil || n != int64(buf.Len()) || n == 0 || size != n {
		t.Fatalf("Backup: %d bytes (buffer %d), %v", n, buf.Len(), err)
	}
	if _, _, err := s.CreateToken(Token{Name: "later", Kind: TokenAgent, Tools: Scope{All: true}}); err != nil {
		t.Fatal(err)
	}
	copyPath := filepath.Join(dir, "backup.db")
	if err := os.WriteFile(copyPath, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	b, err := OpenReadOnly(copyPath)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if err := b.Check(); err != nil {
		t.Fatalf("Check of the backup: %v", err)
	}
	if _, err := b.GetToken("agent"); err != nil {
		t.Fatalf("token missing from the backup: %v", err)
	}
	if _, err := b.GetToken("later"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a later change is in the backup: %v", err)
	}
	if hdr, err := b.VaultHeader(); err != nil || hdr == nil || hdr.KDF != h.KDF {
		t.Fatalf("vault header: %+v %v", hdr, err)
	}
	if _, _, err := b.CreateToken(Token{Name: "x", Kind: TokenAgent, Tools: Scope{All: true}}); err == nil {
		t.Fatal("a read-only store accepted a change")
	}

	if _, err := OpenReadOnly(filepath.Join(dir, "missing.db")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("OpenReadOnly of a missing file: %v", err)
	}
	junk := filepath.Join(dir, "junk.db")
	if err := os.WriteFile(junk, []byte("not a database"), 0o600); err != nil {
		t.Fatal(err)
	}
	if j, err := OpenReadOnly(junk); err == nil {
		j.Close()
		t.Fatal("junk opened")
	}
}

// A backup cut short is refused, not a crash.
func TestCheckTruncated(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(filepath.Join(dir, "airlock.db"))
	if err != nil {
		t.Fatal(err)
	}
	h, _, _ := vault.Init(vault.ParseSecret([]byte(vault.GenerateKey())))
	if err := s.InitVault(h); err != nil {
		t.Fatal(err)
	}
	for i := range 60 {
		def, _, _ := spec.Starter(fmt.Sprintf("tool_%d", i), "shell")
		if _, err := s.SaveScript(def, []byte(strings.Repeat("echo hi\n", 1000)), ScriptEdit{Mode: SaveCreate}); err != nil {
			t.Fatal(err)
		}
	}
	var buf bytes.Buffer
	if _, err := s.Backup(&buf, nil); err != nil {
		t.Fatal(err)
	}
	s.Close()
	full := buf.Bytes()
	for _, cut := range []int{len(full) / 2, len(full) - 4096, len(full) * 3 / 4} {
		p := filepath.Join(dir, fmt.Sprintf("cut-%d.db", cut))
		if err := os.WriteFile(p, full[:cut], 0o600); err != nil {
			t.Fatal(err)
		}
		b, err := OpenReadOnly(p)
		if err != nil {
			continue // refused on open: fine
		}
		if err := b.Check(); !errors.Is(err, ErrInvalid) {
			t.Errorf("cut at %d of %d: %v", cut, len(full), err)
		}
		b.Close()
	}
}
