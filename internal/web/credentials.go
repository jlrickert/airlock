package web

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/jlrickert/airlock/internal/bundle"
	"github.com/jlrickert/airlock/internal/sshca"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/wire"
)

// How a new credential is made, as the form's "how" field says.
const (
	makeGenerate = "generate"
	makeKey      = "key"
	makePassword = "password"
	makeCA       = "ca"
)

type credRow struct {
	store.Credential
	Users []string
}

type credentialsData struct {
	Credentials []credRow
	MinPass     int
	// ExportError is why the export dialog's form was refused.
	ExportError string
}

// credentialUsers maps each credential to the connections that use it.
func (s *Server) credentialUsers() (map[string][]string, error) {
	conns, err := s.cfg.Owner.Store.ListConnections()
	if err != nil {
		return nil, err
	}
	m := map[string][]string{}
	for _, c := range conns {
		m[c.Credential] = append(m[c.Credential], c.Name)
	}
	return m, nil
}

func (s *Server) renderCredentials(w http.ResponseWriter, r *http.Request, exportError string, code int) {
	cs, err := s.cfg.Owner.Store.ListCredentials()
	if err != nil {
		s.fail(w, r, err)
		return
	}
	users, err := s.credentialUsers()
	if err != nil {
		s.fail(w, r, err)
		return
	}
	d := credentialsData{MinPass: bundle.MinPassphrase, ExportError: exportError}
	for _, c := range cs {
		d.Credentials = append(d.Credentials, credRow{Credential: c, Users: users[c.Name]})
	}
	s.show(w, r, "credentials", "Credentials", "/credentials", d, code)
}

func (s *Server) credentialsPage(w http.ResponseWriter, r *http.Request) {
	s.renderCredentials(w, r, "", http.StatusOK)
}

// ---- a new credential ----

type credForm struct {
	Name, How, User string
	// CertTTL and Sources are for a certificate authority.
	CertTTL, Sources string
	Replace          bool
	Problems         []string
}

func (s *Server) renderNewCredential(w http.ResponseWriter, r *http.Request, f credForm, code int) {
	if f.How == "" {
		f.How = makeGenerate
	}
	s.show(w, r, "credential-new", "New credential", "/credentials", f, code)
}

func (s *Server) newCredentialPage(w http.ResponseWriter, r *http.Request) {
	s.renderNewCredential(w, r, credForm{How: r.URL.Query().Get("how")}, http.StatusOK)
}

// createCredential generates a key, or stores a pasted or uploaded key or
// a password, in the vault. A key's secret is never shown again; its
// public half is, on the credential's page.
func (s *Server) createCredential(w http.ResponseWriter, r *http.Request) {
	f := credForm{Name: strings.TrimSpace(r.PostFormValue("name")), How: r.PostFormValue("how"),
		User: strings.TrimSpace(r.PostFormValue("user")), Replace: r.PostFormValue("replace") != "",
		CertTTL: strings.TrimSpace(r.PostFormValue("cert_ttl")), Sources: r.PostFormValue("source_addresses")}
	refuse := func(code int, problems ...string) {
		f.Problems = problems
		s.renderNewCredential(w, r, f, code)
	}
	req := wire.CredentialCreate{Name: f.Name, Replace: f.Replace}
	switch f.How {
	case makeGenerate:
		req.Kind, req.Generate = store.CredentialSSHKey, true
	case makeKey:
		key, err := uploaded(r, "key_file", "private_key")
		if err != nil {
			s.fail(w, r, err)
			return
		}
		if strings.TrimSpace(key) == "" {
			refuse(http.StatusUnprocessableEntity, "Paste the private key or choose its file.")
			return
		}
		req.Kind, req.PrivateKey, req.Passphrase = store.CredentialSSHKey, key, r.PostFormValue("passphrase")
	case makePassword:
		req.Kind, req.User, req.Password = store.CredentialPassword, f.User, r.PostFormValue("password")
		if req.Password == "" {
			refuse(http.StatusUnprocessableEntity, "Give the password.")
			return
		}
	case makeCA:
		req.Kind, req.Generate = store.CredentialSSHCA, true
		req.CertTTL, req.SourceAddresses = f.CertTTL, strings.Fields(f.Sources)
	default:
		refuse(http.StatusUnprocessableEntity, "Choose how to make the credential.")
		return
	}
	if !store.NameRe.MatchString(f.Name) {
		refuse(http.StatusUnprocessableEntity, "A name is lowercase letters, digits, - and _, starting with a letter.")
		return
	}
	c, err := s.cfg.Owner.CreateCredential(who(r), req)
	if err != nil {
		problems, code, ok := refusal(err, "credential", f.Name)
		if !ok {
			s.fail(w, r, err)
			return
		}
		if errors.Is(err, store.ErrExists) {
			problems[0] += " Tick Replace to give it a new secret."
		}
		refuse(code, problems...)
		return
	}
	redirectNotice(w, r, "/credentials/"+url.PathEscape(c.Name), "credential-saved")
}

// ---- one credential ----

type credData struct {
	Cred  store.Credential
	Users []string
	// For a certificate authority: how long its certificates last, its
	// public key with a comment naming it, and the two ways a server can
	// trust it.
	CertTTL, PublicKey         string
	SSHDConfig, AuthorizedKeys string
}

// KindTitle is the kind of credential, as its page names it.
func (d credData) KindTitle() string {
	switch d.Cred.Kind {
	case store.CredentialSSHKey:
		return "SSH key"
	case store.CredentialSSHCA:
		return "Certificate authority"
	}
	return "Password"
}

func (s *Server) credentialPage(w http.ResponseWriter, r *http.Request) {
	c, err := s.cfg.Owner.Store.GetCredential(r.PathValue("name"))
	if err != nil {
		s.storeError(w, r, err)
		return
	}
	users, err := s.credentialUsers()
	if err != nil {
		s.fail(w, r, err)
		return
	}
	v := s.newView(r, c.Name, "/credentials")
	d := credData{Cred: c, Users: users[c.Name]}
	if c.Kind == store.CredentialSSHCA {
		d.CertTTL = limitText(c.TTL())
		d.PublicKey = c.PublicKey + " airlock-ca:" + c.Name
		d.SSHDConfig, d.AuthorizedKeys = sshca.TrustLines(d.PublicKey)
	}
	v.Data = d
	if r.URL.Query().Get("refused") == "in-use" {
		v.Error = "Connections still use it. Give them another credential before deleting it."
	}
	s.render(w, "credential", v, http.StatusOK)
}

func (s *Server) deleteCredential(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	err := s.cfg.Owner.DeleteCredential(who(r), name)
	if errors.Is(err, store.ErrInUse) {
		http.Redirect(w, r, "/credentials/"+url.PathEscape(name)+"?refused=in-use", http.StatusSeeOther)
		return
	}
	if err != nil {
		s.storeError(w, r, err)
		return
	}
	redirectNotice(w, r, "/credentials", "credential-deleted")
}

// ---- import and export ----

func (s *Server) importCredentialsPage(w http.ResponseWriter, r *http.Request) {
	s.renderImport(w, r, "credentials-import", importData{}, http.StatusOK)
}

// importCredentials reads an encrypted bundle from airlock credential
// export, or a plain JSON list of credentials with their secrets inline.
func (s *Server) importCredentials(w http.ResponseWriter, r *http.Request) {
	d := importData{Replace: r.PostFormValue("replace") != ""}
	text, err := uploaded(r, "file", "json")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	refuse := func(code int, problems ...string) {
		d.Problems = problems
		s.renderImport(w, r, "credentials-import", d, code)
	}
	req := wire.CredentialImport{Replace: d.Replace}
	trimmed := bytes.TrimSpace([]byte(text))
	switch {
	case len(trimmed) == 0:
		refuse(http.StatusUnprocessableEntity, "Choose a file or paste one.")
		return
	case trimmed[0] == '[':
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req.Items); err != nil {
			refuse(http.StatusUnprocessableEntity, "The list is not JSON credentials: "+err.Error()+".")
			return
		}
	default:
		req.Bundle, req.Passphrase = json.RawMessage(trimmed), r.PostFormValue("passphrase")
	}
	res, err := s.cfg.Owner.ImportCredentials(who(r), req)
	if err != nil {
		problems, code, ok := refusal(err, "credential", "")
		if !ok {
			s.fail(w, r, err)
			return
		}
		if errors.Is(err, store.ErrExists) {
			problems = []string{upperFirst(err.Error()) + ". Tick Replace to overwrite."}
		}
		refuse(code, problems...)
		return
	}
	d.Results = res
	s.renderImport(w, r, "credentials-import", d, http.StatusOK)
}

// exportCredentials answers with an encrypted bundle to download.
func (s *Server) exportCredentials(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	pass := r.PostFormValue("passphrase")
	if pass != r.PostFormValue("confirm") {
		s.renderCredentials(w, r, "The passphrases differ.", http.StatusUnprocessableEntity)
		return
	}
	b, _, err := s.cfg.Owner.ExportCredentials(who(r), wire.CredentialExport{Names: r.PostForm["name"], Passphrase: pass})
	if err != nil {
		msg, code, ok := userError(err)
		if !ok {
			s.fail(w, r, err)
			return
		}
		s.renderCredentials(w, r, upperFirst(msg)+".", code)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", "airlock-credentials.json"))
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(b) //nolint:gosec // G705: a JSON attachment, never rendered as HTML
}
