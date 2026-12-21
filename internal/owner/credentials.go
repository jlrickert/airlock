package owner

import (
	"encoding/json"
	"net/netip"
	"time"

	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/bundle"
	"github.com/jlrickert/airlock/internal/spec"
	"github.com/jlrickert/airlock/internal/sshkey"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/wire"
)

// Credential records: Subject is the credential.
//
//nolint:gosec // G101: event type names, not credentials
const (
	CredentialCreate = "credential_create"
	CredentialDelete = "credential_delete"
	CredentialImport = "credential_import"
	CredentialExport = "credential_export"
)

const bundleKind = "credentials"

// CreateCredential seals a new credential in the vault, or with Replace
// gives an existing one a new secret.
func (s *Service) CreateCredential(who audit.Actor, req wire.CredentialCreate) (store.Credential, error) {
	k, err := s.Vault.Keyring()
	if err != nil {
		return store.Credential{}, err
	}
	c, secret, err := CredentialFrom(req)
	if err != nil {
		return c, err
	}
	c, err = s.Store.PutCredential(c, secret, k, req.Replace)
	clear(secret)
	if err != nil {
		return c, err
	}
	how := "key"
	if req.Generate {
		how = "generate"
	}
	s.record(CredentialCreate, who, "", c.Name, nil, "kind", c.Kind, "how", how, "replace", req.Replace)
	return c, nil
}

// DeleteCredential deletes a credential no connection uses.
func (s *Service) DeleteCredential(who audit.Actor, name string) error {
	if err := s.Store.DeleteCredential(name); err != nil {
		return err
	}
	s.record(CredentialDelete, who, "", name, nil)
	return nil
}

// ImportCredentials adds the credentials of an import request, all or
// nothing: its plain items, or the contents of its encrypted bundle.
func (s *Service) ImportCredentials(who audit.Actor, req wire.CredentialImport) ([]store.ImportResult, error) {
	k, err := s.Vault.Keyring()
	if err != nil {
		return nil, err
	}
	items := req.Items
	if len(req.Bundle) > 0 {
		if len(items) > 0 {
			return nil, badRequest("give items or bundle, not both")
		}
		pt, err := bundle.Open(bundleKind, []byte(req.Passphrase), req.Bundle)
		if err != nil {
			return nil, badRequest("%v", err)
		}
		var bcs []wire.BundleCredential
		err = json.Unmarshal(pt, &bcs)
		clear(pt)
		if err != nil {
			return nil, badRequest("bundle contents: %v", err)
		}
		for _, b := range bcs {
			items = append(items, wire.CredentialCreate{Name: b.Name, Kind: b.Kind, User: b.User, PrivateKey: b.PrivateKey, Password: b.Password,
				CertTTL: b.CertTTL, SourceAddresses: b.SourceAddresses})
		}
	}
	if len(items) == 0 {
		return nil, badRequest("nothing to import")
	}
	batch := make([]store.CredentialInput, 0, len(items))
	defer func() {
		for _, b := range batch {
			clear(b.Secret)
		}
	}()
	for _, it := range items {
		if it.Generate || it.Replace {
			return nil, badRequest("credential %s: generate and replace are not used in imports", it.Name)
		}
		c, secret, err := CredentialFrom(it)
		if err != nil {
			return nil, err
		}
		batch = append(batch, store.CredentialInput{Credential: c, Secret: secret})
	}
	res, err := s.Store.PutCredentials(batch, k, req.Replace)
	if err != nil {
		return nil, err
	}
	for _, r := range res {
		s.record(CredentialImport, who, "", r.Name, nil, "action", r.Action, "bundle", len(req.Bundle) > 0)
	}
	return res, nil
}

// CredentialFrom turns a create request into a credential and its secret.
func CredentialFrom(req wire.CredentialCreate) (store.Credential, []byte, error) {
	c := store.Credential{Name: req.Name, Kind: req.Kind, User: req.User}
	switch req.Kind {
	case store.CredentialSSHKey:
		if req.Password != "" {
			return c, nil, badRequest("credential %s: password is only for kind password", req.Name)
		}
		if req.CertTTL != "" || len(req.SourceAddresses) > 0 {
			return c, nil, badRequest("credential %s: cert_ttl and source_addresses are only for kind ssh_ca", req.Name)
		}
		var key sshkey.Key
		var err error
		switch {
		case req.Generate && req.PrivateKey != "":
			return c, nil, badRequest("credential %s: give private_key or generate, not both", req.Name)
		case req.Generate:
			key, err = sshkey.Generate("airlock:" + req.Name)
		case req.PrivateKey != "":
			key, err = sshkey.Parse([]byte(req.PrivateKey), []byte(req.Passphrase))
		default:
			return c, nil, badRequest("credential %s: ssh_key needs private_key or generate", req.Name)
		}
		if err != nil {
			return c, nil, err
		}
		c.PublicKey, c.Fingerprint = key.Public, key.Fingerprint
		return c, key.Private, nil
	case store.CredentialPassword:
		if req.PrivateKey != "" || req.Passphrase != "" || req.Generate {
			return c, nil, badRequest("credential %s: private_key, passphrase and generate are only for kinds ssh_key and ssh_ca", req.Name)
		}
		return c, []byte(req.Password), nil
	case store.CredentialSSHCA:
		// An authority logs in as the connection's own user, with a
		// certificate for a key made per login.
		if req.Password != "" || req.User != "" {
			return c, nil, badRequest("credential %s: an ssh_ca has no user or password; the connection's user is the certificate's principal", req.Name)
		}
		var key sshkey.Key
		var err error
		switch {
		case req.Generate && req.PrivateKey != "":
			return c, nil, badRequest("credential %s: give private_key or generate, not both", req.Name)
		case req.Generate:
			key, err = sshkey.Generate("airlock-ca:" + req.Name)
		case req.PrivateKey != "":
			key, err = sshkey.Parse([]byte(req.PrivateKey), []byte(req.Passphrase))
		default:
			return c, nil, badRequest("credential %s: ssh_ca needs generate or private_key", req.Name)
		}
		if err != nil {
			return c, nil, err
		}
		if req.CertTTL != "" {
			d, err := time.ParseDuration(req.CertTTL)
			if err != nil {
				return c, nil, badRequest("credential %s: cert_ttl must be a duration such as 5m", req.Name)
			}
			c.CertTTL = spec.Duration(d)
		}
		for _, a := range req.SourceAddresses {
			p, err := netip.ParsePrefix(a)
			if err != nil {
				addr, aerr := netip.ParseAddr(a)
				if aerr != nil {
					return c, nil, badRequest("credential %s: source address %q is not an address or CIDR", req.Name, a)
				}
				p = netip.PrefixFrom(addr, addr.BitLen())
			}
			c.SourceAddresses = append(c.SourceAddresses, p.Masked().String())
		}
		c.PublicKey, c.Fingerprint = key.Public, key.Fingerprint
		return c, key.Private, nil
	default:
		return c, nil, badRequest("credential %s: kind must be ssh_key, password or ssh_ca", req.Name)
	}
}

// ExportCredentials seals the named credentials (all when none are named)
// into an encrypted bundle and says how many it holds. Their secrets
// leave the vault, so it is recorded like a change.
func (s *Service) ExportCredentials(who audit.Actor, req wire.CredentialExport) ([]byte, int, error) {
	if len(req.Passphrase) < bundle.MinPassphrase {
		return nil, 0, badRequest("the bundle passphrase needs at least %d characters", bundle.MinPassphrase)
	}
	k, err := s.Vault.Keyring()
	if err != nil {
		return nil, 0, err
	}
	creds, err := s.Store.ExportCredentials(req.Names, k)
	if err != nil {
		return nil, 0, err
	}
	out := make([]wire.BundleCredential, len(creds))
	for i, c := range creds {
		out[i] = wire.BundleCredential{Name: c.Credential.Name, Kind: c.Credential.Kind, User: c.Credential.User}
		switch c.Credential.Kind {
		case store.CredentialSSHKey:
			out[i].PrivateKey = string(c.Secret)
		case store.CredentialSSHCA:
			out[i].PrivateKey = string(c.Secret)
			out[i].SourceAddresses = c.Credential.SourceAddresses
			if c.Credential.CertTTL != 0 {
				out[i].CertTTL = time.Duration(c.Credential.CertTTL).String()
			}
		default:
			out[i].Password = string(c.Secret)
		}
		clear(c.Secret)
	}
	pt, err := json.Marshal(out) // #nosec G117 -- sealed into an encrypted bundle on the next line
	if err != nil {
		return nil, 0, err
	}
	b, err := bundle.Seal(bundleKind, []byte(req.Passphrase), pt)
	clear(pt)
	if err != nil {
		return nil, 0, err
	}
	names := make([]string, len(out))
	for i, c := range out {
		names[i] = c.Name
	}
	s.record(CredentialExport, who, "", "", nil, "count", len(out), "credentials", names)
	return b, len(out), nil
}
