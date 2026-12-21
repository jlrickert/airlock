package web

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/jlrickert/airlock/internal/spec"
	"github.com/jlrickert/airlock/internal/sshkey"
	"github.com/jlrickert/airlock/internal/store"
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

func newHostKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return pk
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

// setupRemote is a harness with a fake transport, host keys, an initialized vault holding the keyring k, and the
// script uptime.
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
	d, _, _ := spec.Starter("uptime", "shell")
	if _, err := rm.st.SaveScript(d, []byte("uptime\n"), store.ScriptEdit{}); err != nil {
		t.Fatal(err)
	}
	return rm
}

// vaultKey is a raw vault key: HKDF, so tests stay fast.
var vaultKey = vault.GenerateKey()

func (rm *remote) credential(name string) {
	rm.t.Helper()
	key, err := sshkey.Generate("test")
	if err != nil {
		rm.t.Fatal(err)
	}
	if _, err := rm.st.PutCredential(store.Credential{Name: name, Kind: store.CredentialSSHKey, PublicKey: key.Public, Fingerprint: key.Fingerprint},
		key.Private, rm.k, false); err != nil {
		rm.t.Fatal(err)
	}
}

func (rm *remote) connection(name string, pk ssh.PublicKey) store.Connection {
	rm.t.Helper()
	c, err := rm.st.CreateConnection(store.Connection{Name: name, Host: name + ".example.com", User: "deploy", Credential: "key",
		Roots: map[string]string{"logs": "/var/log"}, HostKey: string(ssh.MarshalAuthorizedKey(pk))})
	if err != nil {
		rm.t.Fatal(err)
	}
	return c
}
