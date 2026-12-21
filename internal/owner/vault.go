package owner

import (
	"context"
	"errors"

	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/passwd"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/vault"
	"github.com/jlrickert/airlock/internal/wire"
)

// Vault and owner records.
const (
	VaultUnlock  = "vault_unlock"
	VaultRekey   = "vault_rekey"
	PasswordSet  = "password_set"
	FactorsReset = "factors_reset"
)

// VaultStatus reports whether the vault exists and is unlocked.
func (s *Service) VaultStatus() (wire.VaultStatus, error) {
	h, err := s.Store.VaultHeader()
	if err != nil {
		return wire.VaultStatus{}, err
	}
	vs := wire.VaultStatus{Initialized: h != nil, Sealed: s.Vault.Sealed()}
	if h != nil {
		vs.KDF = h.KDF
	}
	return vs, nil
}

// SSHEndpointNow describes the SSH endpoint with what can change while
// airlockd runs: the certificate authority and the owner's switches. It
// is nil when the endpoint is off.
func (s *Service) SSHEndpointNow() *wire.SSHEndpointInfo {
	if s.SSHEndpoint == nil {
		return nil
	}
	e := *s.SSHEndpoint
	if ca, err := s.Store.GetSSHCA(); err == nil {
		e.CAFingerprint = ca.Fingerprint
	}
	// Switches that cannot be read come back all off.
	sw, _ := s.Store.Switches()
	e.Off, e.KeysOff, e.CertsOff = !sw.SSHEndpoint, !sw.SSHKeys, !sw.SSHCerts
	return &e
}

// Status summarizes the vault, the counts of each kind, the blocked
// connections and the SSH endpoint.
func (s *Service) Status() (wire.Status, error) {
	var st wire.Status
	var err error
	if st.Vault, err = s.VaultStatus(); err != nil {
		return st, err
	}
	scripts, err := s.Store.ListScripts()
	if err != nil {
		return st, err
	}
	conns, err := s.Store.ListConnections()
	if err != nil {
		return st, err
	}
	creds, err := s.Store.ListCredentials()
	if err != nil {
		return st, err
	}
	toks, err := s.Store.ListTokens()
	if err != nil {
		return st, err
	}
	if st.Breakers, err = s.Store.ListBreakers(); err != nil {
		return st, err
	}
	if st.Breakers == nil {
		st.Breakers = []store.Breaker{}
	}
	st.Scripts, st.Connections, st.Credentials, st.Tokens = len(scripts), len(conns), len(creds), len(toks)
	st.SSHEndpoint = s.SSHEndpointNow()
	return st, nil
}

// unlocking bounds key derivations at once: a passphrase costs 64 MiB of
// memory each, so a flood of guesses must queue, not run together.
var unlocking = make(chan struct{}, 2)

var (
	errWrongSecret    = refuse(wire.CodeUnauthorized, "wrong vault secret")
	errTooManySecrets = refuse(wire.CodeRateLimited, "too many wrong vault secrets; try again later")
	errNotInitialized = badRequest("the vault is not initialized; run airlockd init")
)

// Unlock opens the vault with secret. Wrong secrets count against the
// caller's address and, from the API, their token; too many are refused
// for a while. An open vault is left as it is, without checking the
// secret.
func (s *Service) Unlock(ctx context.Context, who audit.Actor, secret []byte) error {
	var keys []string
	if who.Via != audit.ViaAdmin {
		keys = append(keys, "vault:"+who.Addr)
		if who.Via == audit.ViaAPI {
			keys = append(keys, "vault-token:"+who.Name)
		}
	}
	for _, k := range keys {
		if !s.limiter().Allow(k) {
			s.record(VaultUnlock, who, "", "", errTooManySecrets)
			return errTooManySecrets
		}
	}
	err := s.unlock(ctx, secret)
	switch {
	case errors.Is(err, errWrongSecret):
		for _, k := range keys {
			s.limiter().Fail(k)
		}
	case err == nil:
		for _, k := range keys {
			s.limiter().Reset(k)
		}
	}
	if ctx.Err() == nil {
		s.record(VaultUnlock, who, "", "", err)
	}
	return err
}

func (s *Service) unlock(ctx context.Context, secret []byte) error {
	select {
	case unlocking <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-unlocking }()
	if !s.Vault.Sealed() {
		return nil
	}
	h, err := s.Store.VaultHeader()
	if err != nil {
		return err
	}
	if h == nil {
		return errNotInitialized
	}
	sec := vault.ParseSecret(secret)
	defer sec.Wipe()
	k, err := vault.Unlock(h, sec)
	if err != nil {
		return errWrongSecret
	}
	s.Vault.Set(k)
	return nil
}

// Rekey seals the vault's keys under a new secret and returns the KDF it
// now uses.
func (s *Service) Rekey(who audit.Actor, newSecret []byte) (string, error) {
	k, err := s.Vault.Keyring()
	if err != nil {
		return "", err
	}
	sec := vault.ParseSecret(newSecret)
	defer sec.Wipe()
	h, err := k.Rekey(sec)
	if err != nil {
		return "", err
	}
	if err := s.Store.RekeyVault(h); err != nil {
		return "", err
	}
	s.record(VaultRekey, who, "", "", nil, "kdf", h.KDF)
	return h.KDF, nil
}

// SetPassword sets the owner's web password from the admin socket. TOTP
// is sealed under the old password, which this break-glass path does not
// know, so it is turned off, and every web session ends.
func (s *Service) SetPassword(who audit.Actor, pw string) error {
	if err := passwd.Check(pw); err != nil {
		return badRequest("%v", err)
	}
	h, err := passwd.Hash(pw, passwd.Default)
	if err != nil {
		return err
	}
	if _, err := s.Store.UpdateOwner(func(o *store.Owner) error {
		o.PasswordHash, o.TOTP, o.TOTPLastStep = h, nil, 0
		return nil
	}); err != nil {
		return err
	}
	if err := s.Store.DeleteWebSessions(""); err != nil {
		return err
	}
	s.record(PasswordSet, who, "", "", nil, "totp", "off", "web_sessions", "ended")
	return nil
}

// ResetFactors removes the passkeys and TOTP, turns password login on and
// ends every web session.
func (s *Service) ResetFactors(who audit.Actor) error {
	if err := s.Store.ResetFactors(); err != nil {
		return err
	}
	s.record(FactorsReset, who, "", "", nil)
	return nil
}
