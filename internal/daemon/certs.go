package daemon

import (
	"crypto/tls"
	"fmt"
	"strings"
	"sync"
)

// certFiles serves one certificate and key pair, loaded before airlockd
// listens and again on reload. A renewed certificate takes effect with
// systemctl reload; open tunnels and sessions stay up.
type certFiles struct {
	cert, key string

	mu sync.RWMutex
	c  *tls.Certificate
}

// loadCert reads the pair or says which file could not be used.
func loadCert(t *TLS) (*certFiles, error) {
	f := &certFiles{cert: t.Cert, key: t.Key}
	if err := f.reload(); err != nil {
		return nil, err
	}
	return f, nil
}

// reload reads the files again. On error the previous pair stays in use.
func (f *certFiles) reload() error {
	c, err := tls.LoadX509KeyPair(f.cert, f.key)
	if err != nil {
		return fmt.Errorf("tls %s, %s: %w (the files must be readable by the user airlockd runs as)", f.cert, f.key, err)
	}
	f.mu.Lock()
	f.c = &c
	f.mu.Unlock()
	return nil
}

func (f *certFiles) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.c, nil
}

// tlsConfig is TLS 1.3 only, with the certificate from f.
func (f *certFiles) tlsConfig() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: f.get}
}

// checkCerts loads every configured TLS pair, as serve will, and
// describes each certificate: subject names and expiry.
func (c *Config) checkCerts() ([]string, error) {
	var out []string
	add := func(name string, t *TLS) error {
		f, err := loadCert(t)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		leaf := f.c.Leaf
		out = append(out, fmt.Sprintf("%s certificate: %s, expires %s", name,
			strings.Join(leaf.DNSNames, ", "), leaf.NotAfter.UTC().Format("2006-01-02 15:04 MST")))
		return nil
	}
	if c.API.TLS != nil {
		if err := add("api.tls", c.API.TLS); err != nil {
			return nil, err
		}
	}
	if c.Web != nil && c.Web.TLS != nil {
		if err := add("web.tls", c.Web.TLS); err != nil {
			return nil, err
		}
	}
	return out, nil
}
