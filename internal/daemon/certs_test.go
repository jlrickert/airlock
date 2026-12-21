package daemon

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// writePair writes a self-signed certificate for name into dir.
func writePair(t *testing.T, dir, name string) *TLS {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		DNSNames: []string{name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kd, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	p := &TLS{Cert: filepath.Join(dir, "cert.pem"), Key: filepath.Join(dir, "key.pem")}
	if err := os.WriteFile(p.Cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.Key, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func servedName(t *testing.T, f *certFiles) string {
	t.Helper()
	c, err := f.tlsConfig().GetCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	return c.Leaf.DNSNames[0]
}

func TestCertReload(t *testing.T) {
	dir := t.TempDir()
	p := writePair(t, dir, "one.example.com")
	f, err := loadCert(p)
	if err != nil {
		t.Fatal(err)
	}
	if got := servedName(t, f); got != "one.example.com" {
		t.Fatalf("served %s", got)
	}
	writePair(t, dir, "two.example.com")
	if err := f.reload(); err != nil {
		t.Fatal(err)
	}
	if got := servedName(t, f); got != "two.example.com" {
		t.Fatalf("after reload served %s", got)
	}
	// A broken renewal keeps the old pair.
	if err := os.WriteFile(p.Key, []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := f.reload(); err == nil {
		t.Fatal("reload of a broken key succeeded")
	}
	if got := servedName(t, f); got != "two.example.com" {
		t.Fatalf("after a failed reload served %s", got)
	}
}

func TestCertMissingSaysWhich(t *testing.T) {
	p := &TLS{Cert: "/nonexistent/cert.pem", Key: "/nonexistent/key.pem"}
	_, err := loadCert(p)
	if err == nil || !strings.Contains(err.Error(), "/nonexistent/key.pem") || !strings.Contains(err.Error(), "readable by the user") {
		t.Fatalf("err = %v", err)
	}
}

func TestCheckCerts(t *testing.T) {
	dir := t.TempDir()
	cfg := &Config{API: API{TLS: writePair(t, dir, "airlock.example.com")}}
	out, err := cfg.checkCerts()
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 1 || !strings.Contains(out[0], "tls certificate: airlock.example.com, expires ") {
		t.Fatalf("out = %q", out)
	}
	cfg.Web = &Web{TLS: &TLS{Cert: filepath.Join(dir, "nope.pem"), Key: filepath.Join(dir, "nope.key")}}
	if _, err := cfg.checkCerts(); err == nil || !strings.HasPrefix(err.Error(), "web.tls: ") {
		t.Fatalf("err = %v", err)
	}
}
