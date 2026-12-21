package sshd

import (
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/sshca"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/vault"
)

// issuer signs certificates with the endpoint's authority, as the API does.
type issuer struct {
	t  *testing.T
	e  *env
	ca ssh.Signer
}

func newIssuer(t *testing.T, e *env) *issuer {
	t.Helper()
	_, k, err := vault.Init(vault.ParseSecret([]byte(vault.GenerateKey())))
	if err != nil {
		t.Fatal(err)
	}
	ca, _, err := e.st.SSHCASigner(k)
	if err != nil {
		t.Fatal(err)
	}
	return &issuer{t: t, e: e, ca: ca}
}

// issue records and signs a certificate for key, valid for conns.
func (i *issuer) issue(key ssh.Signer, ttl time.Duration, conns ...string) (ssh.Signer, store.SSHCert) {
	i.t.Helper()
	var cert *ssh.Certificate
	rec, err := i.e.st.IssueSSHCert(store.SSHCert{Fingerprint: ssh.FingerprintSHA256(key.PublicKey()), Connections: conns,
		Expires: time.Now().Add(ttl)}, func(serial uint64) error {
		var err error
		cert, err = sshca.Sign(i.ca, sshca.Request{Key: key.PublicKey(), Serial: serial, KeyID: "owner:" + strconv.FormatUint(serial, 10),
			Principals: conns, Now: time.Now(), TTL: ttl, Extensions: []string{sshca.PermitPTY, sshca.PermitPortForwarding}})
		return err
	})
	if err != nil {
		i.t.Fatal(err)
	}
	cs, err := ssh.NewCertSigner(cert, key)
	if err != nil {
		i.t.Fatal(err)
	}
	return cs, rec
}

func TestCertificateLogin(t *testing.T) {
	e := setup(t)
	is := newIssuer(t, e)
	key := newSigner(t) // not a registered key
	if _, err := e.login("web-1", key); err == nil {
		t.Fatal("an unregistered key logged in without a certificate")
	}
	cs, rec := is.issue(key, time.Hour, "web-1")
	c, err := e.login("web-1", cs)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fc, err := c.Dial("tcp", net.JoinHostPort("localhost", strconv.Itoa(e.port)))
	if err != nil {
		t.Fatal(err)
	}
	fc.Close()
	eventually(t, func() bool { return strings.Contains(e.audit.String(), `"msg":"tunnel_close"`) })
	serial := strconv.FormatUint(rec.Serial, 10)
	for _, want := range []string{`"ok":true`, `"key":"owner:` + serial + `"`, `"serial":` + serial, `"actor_kind":"sshcert"`,
		`"fingerprint":"` + rec.Fingerprint + `"`} {
		if !e.audited(audit.SSHLogin, want) {
			t.Errorf("login record lacks %s:\n%s", want, e.audit)
		}
	}

	// Not one of its connections, though web-3 is served.
	if _, err := e.login("web-3", cs); err == nil {
		t.Fatal("a certificate reached a connection it does not name")
	}
	// The same record, signed by someone else's authority.
	other := newSigner(t)
	forged, err := sshca.Sign(other, sshca.Request{Key: key.PublicKey(), Serial: rec.Serial, KeyID: rec.KeyID,
		Principals: []string{"web-1"}, Now: time.Now(), TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	fs, _ := ssh.NewCertSigner(forged, key)
	if _, err := e.login("web-1", fs); err == nil {
		t.Fatal("a certificate from another authority logged in")
	}
	// The real authority's signature on a certificate with no record.
	loose, err := sshca.Sign(is.ca, sshca.Request{Key: key.PublicKey(), Serial: 9999, Principals: []string{"web-1"}, Now: time.Now(), TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	ls, _ := ssh.NewCertSigner(loose, key)
	if _, err := e.login("web-1", ls); err == nil {
		t.Fatal("a certificate that was never recorded logged in")
	}
	// Another key cannot use this key's record.
	thief := newSigner(t)
	stolen, err := sshca.Sign(is.ca, sshca.Request{Key: thief.PublicKey(), Serial: rec.Serial, Principals: []string{"web-1"}, Now: time.Now(), TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	ts, _ := ssh.NewCertSigner(stolen, thief)
	if _, err := e.login("web-1", ts); err == nil {
		t.Fatal("a certificate for another key used this record")
	}
}

func TestRevokedCertificateEndsSession(t *testing.T) {
	e := setup(t)
	is := newIssuer(t, e)
	cs, rec := is.issue(newSigner(t), time.Hour, "web-1")
	c, err := e.login("web-1", cs)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := e.st.RevokeSSHCert(rec.Serial); err != nil {
		t.Fatal(err)
	}
	if _, err := e.login("web-1", cs); err == nil {
		t.Fatal("a revoked certificate logged in")
	}
	if nc, err := c.Dial("tcp", net.JoinHostPort("localhost", strconv.Itoa(e.port))); err == nil {
		nc.Close()
		t.Fatal("a revoked certificate opened a new tunnel")
	}
	done := make(chan error, 1)
	go func() { done <- c.Wait() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("session outlived its certificate")
	}
	eventually(t, func() bool {
		return e.audited(audit.SSHLogout, `"reason":"revoked"`, `"detail":"certificate expired or revoked"`)
	})
}

func TestExpiredCertificateEndsSession(t *testing.T) {
	e := setup(t)
	var ahead atomic.Int64
	e.srv.cfg.Now = func() time.Time { return time.Now().Add(time.Duration(ahead.Load())) }
	is := newIssuer(t, e)
	cs, _ := is.issue(newSigner(t), 10*time.Minute, "web-1")
	c, err := e.login("web-1", cs)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ahead.Store(int64(11 * time.Minute))
	done := make(chan error, 1)
	go func() { done <- c.Wait() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("session outlived its certificate")
	}
	if _, err := e.login("web-1", cs); err == nil {
		t.Fatal("an expired certificate logged in")
	}
}

func TestCertsOnly(t *testing.T) {
	e := setup(t)
	e.srv.cfg.CertsOnly = true
	if _, err := e.login("web-1", e.signer); err == nil {
		t.Fatal("a registered key logged in with keys turned off")
	}
	// A certificate for that same key works.
	cs, _ := newIssuer(t, e).issue(e.signer, time.Hour, "web-1")
	c, err := e.login("web-1", cs)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}

// A certificate limited to certain addresses is held to them. airlock does
// not issue such certificates today; the endpoint honours the option anyway.
func TestCertificateSourceAddress(t *testing.T) {
	e := setup(t)
	is := newIssuer(t, e)
	key := newSigner(t)
	login := func(source string) error {
		var cert *ssh.Certificate
		_, err := e.st.IssueSSHCert(store.SSHCert{Fingerprint: ssh.FingerprintSHA256(key.PublicKey()), Connections: []string{"web-1"},
			Expires: time.Now().Add(time.Hour)}, func(serial uint64) error {
			var err error
			cert, err = sshca.Sign(is.ca, sshca.Request{Key: key.PublicKey(), Serial: serial, Principals: []string{"web-1"},
				Now: time.Now(), TTL: time.Hour, SourceAddresses: []netip.Prefix{netip.MustParsePrefix(source)}})
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		cs, _ := ssh.NewCertSigner(cert, key)
		c, err := e.login("web-1", cs)
		if err == nil {
			c.Close()
		}
		return err
	}
	if err := login("203.0.113.7/32"); err == nil {
		t.Fatal("a certificate for another address logged in")
	}
	if err := login("127.0.0.0/8"); err != nil {
		t.Fatalf("a certificate for this address was refused: %v", err)
	}
}
