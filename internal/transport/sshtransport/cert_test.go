package sshtransport

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jlrickert/airlock/internal/spec"
	"github.com/jlrickert/airlock/internal/sshkey"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/transport"
)

// useCA points the fixture's connection at a new ssh_ca credential and
// returns the authority's public key.
func (f *fixture) useCA(sources ...string) ssh.PublicKey {
	f.t.Helper()
	k, err := f.tr.cfg.Vault.Keyring()
	if err != nil {
		f.t.Fatal(err)
	}
	ca, err := sshkey.Generate("airlock-ca:ca")
	if err != nil {
		f.t.Fatal(err)
	}
	if _, err := f.st.PutCredential(store.Credential{Name: "ca", Kind: store.CredentialSSHCA, PublicKey: ca.Public, Fingerprint: ca.Fingerprint,
		CertTTL: spec.Duration(2 * time.Minute), SourceAddresses: sources}, ca.Private, k, true); err != nil {
		f.t.Fatal(err)
	}
	f.update(func(c *store.Connection) { c.Credential = "ca" })
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(ca.Public))
	if err != nil {
		f.t.Fatal(err)
	}
	return pub
}

func (f *fixture) update(fn func(*store.Connection)) {
	f.t.Helper()
	c, err := f.st.UpdateConnection(f.conn.Name, func(c *store.Connection) error { fn(c); return nil })
	if err != nil {
		f.t.Fatal(err)
	}
	f.conn = c
}

func (f *fixture) trust(ca ssh.PublicKey) {
	f.srv.mu.Lock()
	f.srv.ca = ca
	f.srv.mu.Unlock()
}

func (f *fixture) lastCert() (*ssh.Certificate, int) {
	f.srv.mu.Lock()
	defer f.srv.mu.Unlock()
	if len(f.srv.certs) == 0 {
		return nil, 0
	}
	return f.srv.certs[len(f.srv.certs)-1], len(f.srv.certs)
}

func (f *fixture) echo(ctx context.Context) error {
	s, err := f.tr.OpenSession(ctx, f.conn, transport.SessionRequest{Command: "echo hi"})
	if err != nil {
		return err
	}
	defer s.Close()
	_ = s.Stdin().Close()
	out, _, _ := readAll(f.t, s)
	if out != "hi\n" {
		f.t.Fatalf("out %q", out)
	}
	return nil
}

func TestCertificateLogin(t *testing.T) {
	f := setup(t, store.RunnerKept)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	f.trust(f.useCA("127.0.0.0/8", "::1/128"))

	if err := f.echo(ctx); err != nil {
		t.Fatal(err)
	}
	first, n := f.lastCert()
	if n != 1 {
		t.Fatalf("%d certificate logins, want 1", n)
	}
	if first.CertType != ssh.UserCert || strings.Join(first.ValidPrincipals, ",") != "deploy" ||
		!strings.HasPrefix(first.KeyId, "airlock:web-1:") || len(first.KeyId) != len("airlock:web-1:")+16 {
		t.Fatalf("certificate %+v", first)
	}
	// Two minutes, plus the minute it is backdated.
	if life := first.ValidBefore - first.ValidAfter; life != 180 {
		t.Fatalf("lifetime %ds, want 180", life)
	}
	// Neither tunnel ports nor shells on the connection: nothing permitted beyond commands.
	if len(first.Extensions) != 0 || first.CriticalOptions["source-address"] != "127.0.0.0/8,::1/128" {
		t.Fatalf("extensions %v, options %v", first.Extensions, first.CriticalOptions)
	}
	// The pooled client is reused: no new certificate for a second session.
	if err := f.echo(ctx); err != nil {
		t.Fatal(err)
	}
	if _, n := f.lastCert(); n != 1 {
		t.Fatalf("%d logins after reuse, want 1", n)
	}

	// What the connection allows changes what the next login's certificate
	// permits, and every login has its own key.
	f.update(func(c *store.Connection) { c.AllowShell, c.TunnelPorts = true, []int{5432} })
	if err := f.echo(ctx); err != nil {
		t.Fatal(err)
	}
	second, n := f.lastCert()
	if n != 2 {
		t.Fatalf("%d logins, want 2", n)
	}
	if _, ok := second.Extensions["permit-pty"]; !ok || len(second.Extensions) != 2 {
		t.Fatalf("extensions %v", second.Extensions)
	}
	if _, ok := second.Extensions["permit-port-forwarding"]; !ok {
		t.Fatalf("extensions %v", second.Extensions)
	}
	if bytes.Equal(first.Key.Marshal(), second.Key.Marshal()) || first.KeyId == second.KeyId {
		t.Fatal("two logins shared a key or a key ID")
	}
}

func TestCertificateRefused(t *testing.T) {
	// A server that does not trust the authority refuses, and the
	// connection is blocked like any rejected login.
	f := setup(t, store.RunnerKept)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	f.useCA()
	if err := f.echo(ctx); !errors.Is(err, transport.ErrAuth) {
		t.Fatalf("untrusted authority: %v", err)
	}
	if err := f.echo(ctx); !errors.Is(err, transport.ErrBreaker) {
		t.Fatalf("second try: %v, want blocked", err)
	}

	// A certificate limited to other addresses is refused by the server.
	f = setup(t, store.RunnerKept)
	f.trust(f.useCA("203.0.113.7/32"))
	if err := f.echo(ctx); !errors.Is(err, transport.ErrAuth) {
		t.Fatalf("wrong source address: %v", err)
	}
}
