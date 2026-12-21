package wire

import "encoding/json"

// CredentialCreate adds a credential. For kind ssh_key give PrivateKey
// (and Passphrase if it is encrypted) or set Generate; for kind password
// give User and Password.
type CredentialCreate struct {
	Name       string `json:"name"`
	Kind       string `json:"kind"`
	User       string `json:"user,omitempty"`
	PrivateKey string `json:"private_key,omitempty"`
	Passphrase string `json:"passphrase,omitempty"`
	Password   string `json:"password,omitempty"`
	Generate   bool   `json:"generate,omitempty"`
	Replace    bool   `json:"replace,omitempty"`
	// CertTTL (a Go duration such as 5m) and SourceAddresses (CIDRs) are
	// for kind ssh_ca: how long its certificates last, and where they may
	// be used from.
	CertTTL         string   `json:"cert_ttl,omitempty"`
	SourceAddresses []string `json:"source_addresses,omitempty"`
}

// BundleCredential is one credential inside an encrypted export bundle.
type BundleCredential struct {
	Name       string `json:"name"`
	Kind       string `json:"kind"`
	User       string `json:"user,omitempty"`
	PrivateKey string `json:"private_key,omitempty"`
	Password   string `json:"password,omitempty"`
	// CertTTL and SourceAddresses belong to kind ssh_ca.
	CertTTL         string   `json:"cert_ttl,omitempty"`
	SourceAddresses []string `json:"source_addresses,omitempty"`
}

// CredentialImport adds credentials in one step, all or nothing. Give
// either Items (plain) or Bundle with its Passphrase.
type CredentialImport struct {
	Items      []CredentialCreate `json:"items,omitempty"`
	Bundle     json.RawMessage    `json:"bundle,omitempty"`
	Passphrase string             `json:"passphrase,omitempty"`
	Replace    bool               `json:"replace,omitempty"`
}

// CredentialExport asks for an encrypted bundle of credentials (all when
// Names is empty).
type CredentialExport struct {
	Names      []string `json:"names,omitempty"`
	Passphrase string   `json:"passphrase"`
}
