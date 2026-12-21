package store

import (
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/jlrickert/airlock/internal/vault"
)

func TestSSHCerts(t *testing.T) {
	s := open(t)
	if _, err := s.GetSSHCA(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("authority before first use: %v", err)
	}
	if _, _, err := s.SSHCASigner(nil); !errors.Is(err, vault.ErrSealed) {
		t.Fatalf("sealed: %v", err)
	}
	k := keyring(t)
	signer, ca, err := s.SSHCASigner(k)
	if err != nil {
		t.Fatal(err)
	}
	again, ca2, err := s.SSHCASigner(k)
	if err != nil || ca2.Fingerprint != ca.Fingerprint || string(again.PublicKey().Marshal()) != string(signer.PublicKey().Marshal()) {
		t.Fatalf("the authority changed: %v", err)
	}
	if got, err := s.GetSSHCA(); err != nil || got.PublicKey != ca.PublicKey {
		t.Fatalf("public authority %+v %v", got, err)
	}
	// Another vault key cannot open it.
	if _, _, err := s.SSHCASigner(keyring(t)); err == nil {
		t.Fatal("opened with another vault key")
	}

	now := time.Now().UTC()
	if _, err := s.IssueSSHCert(SSHCert{Expires: now.Add(time.Hour)}, func(uint64) error { return nil }); !errors.Is(err, ErrInvalid) {
		t.Fatalf("no connections: %v", err)
	}
	if _, err := s.IssueSSHCert(SSHCert{Connections: []string{"web-1"}, Expires: now.Add(-time.Second)}, func(uint64) error { return nil }); !errors.Is(err, ErrInvalid) {
		t.Fatalf("already expired: %v", err)
	}
	boom := errors.New("boom")
	if _, err := s.IssueSSHCert(SSHCert{Connections: []string{"web-1"}, Expires: now.Add(time.Hour)}, func(uint64) error { return boom }); !errors.Is(err, boom) {
		t.Fatalf("sign failure: %v", err)
	}
	if list, _ := s.ListSSHCerts(); len(list) != 0 {
		t.Fatalf("a failed signing left %+v", list)
	}
	var signed uint64
	c, err := s.IssueSSHCert(SSHCert{Connections: []string{"web-2", "web-1", "web-2"}, Fingerprint: "SHA256:x", IssuedBy: "cli-1", Expires: now.Add(time.Hour)},
		func(serial uint64) error { signed = serial; return nil })
	if err != nil || c.Serial == 0 || c.Serial != signed || c.KeyID != "owner:"+strconv.FormatUint(c.Serial, 10) || len(c.Connections) != 2 || c.Connections[0] != "web-1" {
		t.Fatalf("issued %+v %v", c, err)
	}
	c2, err := s.IssueSSHCert(SSHCert{Connections: []string{"web-1"}, Expires: now.Add(time.Minute)}, func(uint64) error { return nil })
	if err != nil || c2.Serial <= c.Serial {
		t.Fatalf("second serial %d after %d: %v", c2.Serial, c.Serial, err)
	}
	list, err := s.ListSSHCerts()
	if err != nil || len(list) != 2 || list[0].Serial != c2.Serial {
		t.Fatalf("list %+v %v", list, err)
	}
	if got, err := s.GetSSHCert(c.Serial); err != nil || !got.Live(now) || got.Live(now.Add(2*time.Hour)) {
		t.Fatalf("get %+v %v", got, err)
	}
	if _, err := s.GetSSHCert(999); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown serial: %v", err)
	}

	r, err := s.RevokeSSHCert(c.Serial)
	if err != nil || r.Revoked.IsZero() || r.Live(now) {
		t.Fatalf("revoked %+v %v", r, err)
	}
	if r2, err := s.RevokeSSHCert(c.Serial); err != nil || !r2.Revoked.Equal(r.Revoked) {
		t.Fatalf("revoking twice moved the time: %v", err)
	}
	if _, err := s.RevokeSSHCert(999); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoke unknown: %v", err)
	}

	// Long-expired certificates drop off the list at the next issue.
	s.now = func() time.Time { return time.Now().UTC().Add(certKeep + 2*time.Hour) }
	c3, err := s.IssueSSHCert(SSHCert{Connections: []string{"web-1"}, Expires: s.now().Add(time.Hour)}, func(uint64) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if list, _ := s.ListSSHCerts(); len(list) != 1 || list[0].Serial != c3.Serial || c3.Serial <= c2.Serial {
		t.Fatalf("after pruning %+v", list)
	}
}
