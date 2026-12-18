package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/jlrickert/airlock/internal/bundle"
	"github.com/jlrickert/airlock/internal/sshkey"
	"github.com/jlrickert/airlock/internal/store"
)

// BundleCredential is one credential inside an encrypted export bundle.
type BundleCredential struct {
	Name       string `json:"name"`
	Kind       string `json:"kind"`
	User       string `json:"user,omitempty"`
	PrivateKey string `json:"private_key,omitempty"`
	Password   string `json:"password,omitempty"`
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

// ImportSummary lists what an import did.
type ImportSummary struct {
	Results []store.ImportResult `json:"results"`
}

const bundleKind = "credentials"

func (s *Server) importCredentials(w http.ResponseWriter, r *http.Request) error {
	var req CredentialImport
	if err := decode(r, &req); err != nil {
		return err
	}
	k, err := s.Vault.Keyring()
	if err != nil {
		return err
	}
	items := req.Items
	if len(req.Bundle) > 0 {
		if len(items) > 0 {
			return badRequest("give items or bundle, not both")
		}
		pt, err := bundle.Open(bundleKind, []byte(req.Passphrase), req.Bundle)
		if err != nil {
			return badRequest("%v", err)
		}
		var bcs []BundleCredential
		err = json.Unmarshal(pt, &bcs)
		clear(pt)
		if err != nil {
			return badRequest("bundle contents: %v", err)
		}
		for _, b := range bcs {
			items = append(items, CredentialCreate{Name: b.Name, Kind: b.Kind, User: b.User, PrivateKey: b.PrivateKey, Password: b.Password})
		}
	}
	if len(items) == 0 {
		return badRequest("nothing to import")
	}
	batch := make([]store.CredentialInput, 0, len(items))
	defer func() {
		for _, b := range batch {
			clear(b.Secret)
		}
	}()
	for _, it := range items {
		if it.Generate || it.Replace {
			return badRequest("credential %s: generate and replace are not used in imports", it.Name)
		}
		c, secret, err := credentialFrom(it)
		if err != nil {
			return err
		}
		batch = append(batch, store.CredentialInput{Credential: c, Secret: secret})
	}
	res, err := s.Store.PutCredentials(batch, k, req.Replace)
	if err != nil {
		return err
	}
	s.Log.Info("credentials imported", "count", len(res))
	return ok(w, ImportSummary{Results: res})
}

// credentialFrom turns a create request into a credential and its secret.
func credentialFrom(req CredentialCreate) (store.Credential, []byte, error) {
	c := store.Credential{Name: req.Name, Kind: req.Kind, User: req.User}
	switch req.Kind {
	case store.CredentialSSHKey:
		if req.Password != "" {
			return c, nil, badRequest("credential %s: password is only for kind password", req.Name)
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
			return c, nil, badRequest("credential %s: private_key, passphrase and generate are only for kind ssh_key", req.Name)
		}
		return c, []byte(req.Password), nil
	default:
		return c, nil, badRequest("credential %s: kind must be ssh_key or password", req.Name)
	}
}

func (s *Server) exportCredentials(w http.ResponseWriter, r *http.Request) error {
	var req CredentialExport
	if err := decode(r, &req); err != nil {
		return err
	}
	if len(req.Passphrase) < bundle.MinPassphrase {
		return badRequest("the bundle passphrase needs at least %d characters", bundle.MinPassphrase)
	}
	k, err := s.Vault.Keyring()
	if err != nil {
		return err
	}
	creds, err := s.Store.ExportCredentials(req.Names, k)
	if err != nil {
		return err
	}
	out := make([]BundleCredential, len(creds))
	for i, c := range creds {
		out[i] = BundleCredential{Name: c.Credential.Name, Kind: c.Credential.Kind, User: c.Credential.User}
		if c.Credential.Kind == store.CredentialSSHKey {
			out[i].PrivateKey = string(c.Secret)
		} else {
			out[i].Password = string(c.Secret)
		}
		clear(c.Secret)
	}
	pt, err := json.Marshal(out) // #nosec G117 -- sealed into an encrypted bundle on the next line
	if err != nil {
		return err
	}
	b, err := bundle.Seal(bundleKind, []byte(req.Passphrase), pt)
	clear(pt)
	if err != nil {
		return err
	}
	s.Log.Info("credentials exported", "count", len(out))
	return ok(w, json.RawMessage(b))
}

// ConnectionImport creates or replaces connections, all or nothing.
type ConnectionImport struct {
	Items   []store.Connection `json:"items"`
	Replace bool               `json:"replace,omitempty"`
}

func (s *Server) importConnections(w http.ResponseWriter, r *http.Request) error {
	var req ConnectionImport
	if err := decode(r, &req); err != nil {
		return err
	}
	if len(req.Items) == 0 {
		return badRequest("nothing to import")
	}
	res, err := s.Store.ImportConnections(req.Items, req.Replace)
	if err != nil {
		return err
	}
	return ok(w, ImportSummary{Results: res})
}

// ToolRun runs a tool on one connection as the owner.
type ToolRun struct {
	Connection string                     `json:"connection"`
	Params     map[string]json.RawMessage `json:"params,omitempty"`
	DryRun     bool                       `json:"dry_run,omitempty"`
}

// ToolRunResult is what the agent would have seen.
type ToolRunResult struct {
	IsError bool            `json:"is_error"`
	Result  json.RawMessage `json:"result"`
}

func (s *Server) runTool(w http.ResponseWriter, r *http.Request) error {
	if s.Tools == nil {
		return badRequest("no gateway configured")
	}
	var req ToolRun
	if err := decode(r, &req); err != nil {
		return err
	}
	if _, err := s.Store.GetConnection(req.Connection); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Minute)
	defer cancel()
	isErr, res, err := s.Tools.RunAsOwner(ctx, r.PathValue("name"), req.Connection, req.Params, req.DryRun)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		return badRequest("%v", err)
	}
	return ok(w, ToolRunResult{IsError: isErr, Result: res})
}
