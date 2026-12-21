package web

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/jlrickert/airlock/internal/transport"
	"github.com/jlrickert/airlock/internal/transport/fake"
	"github.com/jlrickert/airlock/internal/vault"
)

// hostKeys stands in for reading servers' host keys.
type hostKeys struct {
	mu   sync.Mutex
	keys map[string]ssh.PublicKey
	err  error
}

func (k *hostKeys) fetch(_ context.Context, host string, port int) (ssh.PublicKey, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.err != nil {
		return nil, k.err
	}
	pk, ok := k.keys[fmt.Sprintf("%s:%d", host, port)]
	if !ok {
		return nil, fmt.Errorf("dial %s: %w", host, transport.ErrUnreachable)
	}
	return pk, nil
}

type remote struct {
	*harness
	keys *hostKeys
	tr   *fake.Transport
	k    *vault.Keyring
}

// setupRemote is a harness with a fake transport, host keys, an initialized vault holding the keyring k.
func setupRemote(t *testing.T, unlocked bool) *remote {
	t.Helper()
	rm := &remote{keys: &hostKeys{keys: map[string]ssh.PublicKey{}}, tr: &fake.Transport{}}
	rm.harness = setup(t, func(c *Config) {
		c.Owner.Transport, c.Owner.FetchHostKey = rm.tr, rm.keys.fetch
	})
	hdr, k, err := vault.Init(vault.ParseSecret([]byte(vaultKey)))
	if err != nil {
		t.Fatal(err)
	}
	if err := rm.st.InitVault(hdr); err != nil {
		t.Fatal(err)
	}
	rm.k = k
	if unlocked {
		rm.srv.cfg.Owner.Vault.Set(k)
	}
	return rm
}

// vaultKey is a raw vault key: HKDF, so tests stay fast.
var vaultKey = vault.GenerateKey()
