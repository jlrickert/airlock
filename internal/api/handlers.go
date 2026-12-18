package api

import (
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jlrickert/airlock/internal/builtin"
	"github.com/jlrickert/airlock/internal/spec"
	"github.com/jlrickert/airlock/internal/sshkey"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/vault"
)

// ---- status ----

// Status summarizes the gateway's state.
type Status struct {
	Vault       VaultStatus     `json:"vault"`
	Scripts     int             `json:"scripts"`
	Groups      int             `json:"groups"`
	Connections int             `json:"connections"`
	Credentials int             `json:"credentials"`
	Tokens      int             `json:"tokens"`
	Breakers    []store.Breaker `json:"breakers"`
}

// VaultStatus says whether the vault exists and is unlocked.
type VaultStatus struct {
	Initialized bool   `json:"initialized"`
	Sealed      bool   `json:"sealed"`
	KDF         string `json:"kdf,omitempty"`
}

func (s *Server) vaultStatus(w http.ResponseWriter, _ *http.Request) error {
	vs, err := s.vaultState()
	if err != nil {
		return err
	}
	return ok(w, vs)
}

func (s *Server) vaultState() (VaultStatus, error) {
	h, err := s.Store.VaultHeader()
	if err != nil {
		return VaultStatus{}, err
	}
	vs := VaultStatus{Initialized: h != nil, Sealed: s.Vault.Sealed()}
	if h != nil {
		vs.KDF = h.KDF
	}
	return vs, nil
}

func (s *Server) status(w http.ResponseWriter, _ *http.Request) error {
	var st Status
	var err error
	if st.Vault, err = s.vaultState(); err != nil {
		return err
	}
	scripts, err := s.Store.ListScripts()
	if err != nil {
		return err
	}
	groups, err := s.Store.ListGroups()
	if err != nil {
		return err
	}
	conns, err := s.Store.ListConnections()
	if err != nil {
		return err
	}
	creds, err := s.Store.ListCredentials()
	if err != nil {
		return err
	}
	toks, err := s.Store.ListTokens()
	if err != nil {
		return err
	}
	if st.Breakers, err = s.Store.ListBreakers(); err != nil {
		return err
	}
	if st.Breakers == nil {
		st.Breakers = []store.Breaker{}
	}
	st.Scripts, st.Groups, st.Connections, st.Credentials, st.Tokens = len(scripts), len(groups), len(conns), len(creds), len(toks)
	return ok(w, st)
}

// UnlockRequest carries the vault secret.
type UnlockRequest struct {
	Secret string `json:"secret"`
}

func (s *Server) unlockVault(w http.ResponseWriter, r *http.Request) error {
	var req UnlockRequest
	if err := decode(r, &req); err != nil {
		return err
	}
	h, err := s.Store.VaultHeader()
	if err != nil {
		return err
	}
	if h == nil {
		return badRequest("the vault is not initialized; run airlockd init")
	}
	secret := vault.ParseSecret([]byte(req.Secret))
	defer secret.Wipe()
	k, err := vault.Unlock(h, secret)
	if err != nil {
		return &httpError{status: http.StatusForbidden, body: Error{Code: CodeUnauthorized, Message: "wrong vault secret"}}
	}
	s.Vault.Set(k)
	s.Log.Info("vault unlocked")
	return s.vaultStatus(w, r)
}

// ---- scripts ----

// ScriptSave is the body to create or update a script.
type ScriptSave struct {
	Definition spec.Definition `json:"definition"`
	Body       string          `json:"body"`
	Note       string          `json:"note,omitempty"`
}

// ScriptSummary is one row of the script list.
type ScriptSummary struct {
	Name        string    `json:"name"`
	Type        string    `json:"type"`
	Description string    `json:"description"`
	Writes      bool      `json:"writes"`
	Fanout      bool      `json:"fanout"`
	Current     int       `json:"current"`
	Latest      int       `json:"latest"`
	Updated     time.Time `json:"updated"`
}

// ScriptVersion is one version of a script, with its body as text.
type ScriptVersion struct {
	Version    int             `json:"version"`
	Definition spec.Definition `json:"definition"`
	Body       string          `json:"body,omitempty"`
	SHA256     string          `json:"sha256"`
	Note       string          `json:"note,omitempty"`
	Created    time.Time       `json:"created"`
}

// ScriptView is a script with one of its versions.
type ScriptView struct {
	Name    string        `json:"name"`
	Current int           `json:"current"`
	Latest  int           `json:"latest"`
	Version ScriptVersion `json:"version"`
}

func versionView(v store.ScriptVersion, withBody bool) ScriptVersion {
	out := ScriptVersion{Version: v.Version, Definition: v.Definition, SHA256: v.SHA256, Note: v.Note, Created: v.Created}
	if withBody {
		out.Body = string(v.Body)
	}
	return out
}

func (s *Server) listScripts(w http.ResponseWriter, _ *http.Request) error {
	cur, err := s.Store.CurrentScripts()
	if err != nil {
		return err
	}
	list, err := s.Store.ListScripts()
	if err != nil {
		return err
	}
	out := make([]ScriptSummary, 0, len(list))
	for _, sc := range list {
		d := cur[sc.Name].Definition
		out = append(out, ScriptSummary{Name: sc.Name, Type: d.Type, Description: d.Description, Writes: d.Writes,
			Fanout: d.Fanout, Current: sc.Current, Latest: sc.Latest, Updated: sc.Updated})
	}
	return ok(w, out)
}

func (s *Server) saveScript(w http.ResponseWriter, r *http.Request, mode store.SaveMode) error {
	var req ScriptSave
	if err := decode(r, &req); err != nil {
		return err
	}
	if name := r.PathValue("name"); name != "" && req.Definition.Name != name {
		return badRequest("definition name %q does not match %q", req.Definition.Name, name)
	}
	v, err := s.Store.SaveScript(req.Definition, []byte(req.Body), req.Note, mode)
	if err != nil {
		return err
	}
	sc, _, err := s.Store.GetScript(v.Script)
	if err != nil {
		return err
	}
	view := ScriptView{Name: sc.Name, Current: sc.Current, Latest: sc.Latest, Version: versionView(v, true)}
	if mode == store.SaveCreate {
		return created(w, view)
	}
	return ok(w, view)
}

func (s *Server) createScript(w http.ResponseWriter, r *http.Request) error {
	return s.saveScript(w, r, store.SaveCreate)
}

func (s *Server) updateScript(w http.ResponseWriter, r *http.Request) error {
	return s.saveScript(w, r, store.SaveUpdate)
}

func (s *Server) validateScript(w http.ResponseWriter, r *http.Request) error {
	var req ScriptSave
	if err := decode(r, &req); err != nil {
		return err
	}
	if err := store.CheckScript(req.Definition, []byte(req.Body)); err != nil {
		return err
	}
	return ok(w, map[string]bool{"valid": true})
}

func (s *Server) getScript(w http.ResponseWriter, r *http.Request) error {
	name := r.PathValue("name")
	sc, v, err := s.Store.GetScript(name)
	if err != nil {
		return err
	}
	if q := r.URL.Query().Get("version"); q != "" {
		n, err := strconv.Atoi(q)
		if err != nil || n < 1 {
			return badRequest("version must be a positive integer")
		}
		if v, err = s.Store.ScriptVersionAt(name, n); err != nil {
			return err
		}
	}
	return ok(w, ScriptView{Name: sc.Name, Current: sc.Current, Latest: sc.Latest, Version: versionView(v, true)})
}

func (s *Server) scriptHistory(w http.ResponseWriter, r *http.Request) error {
	hist, err := s.Store.ScriptHistory(r.PathValue("name"))
	if err != nil {
		return err
	}
	out := make([]ScriptVersion, len(hist))
	for i, v := range hist {
		out[i] = versionView(v, false)
	}
	return ok(w, out)
}

// RollbackRequest names the version to make current.
type RollbackRequest struct {
	Version int `json:"version"`
}

func (s *Server) rollbackScript(w http.ResponseWriter, r *http.Request) error {
	var req RollbackRequest
	if err := decode(r, &req); err != nil {
		return err
	}
	if err := s.Store.RollbackScript(r.PathValue("name"), req.Version); err != nil {
		return err
	}
	return s.getScript(w, r)
}

func (s *Server) deleteScript(w http.ResponseWriter, r *http.Request) error {
	if err := s.Store.DeleteScript(r.PathValue("name")); err != nil {
		return err
	}
	return noContent(w)
}

// ScriptType is a script type and its default interpreter.
type ScriptType struct {
	Type        string   `json:"type"`
	Interpreter []string `json:"interpreter,omitempty"`
}

func (s *Server) scriptTypes(w http.ResponseWriter, _ *http.Request) error {
	var out []ScriptType
	for _, t := range spec.Types() {
		out = append(out, ScriptType{Type: t, Interpreter: spec.DefaultInterpreters[t]})
	}
	return ok(w, out)
}

// ---- built-ins ----

func (s *Server) listBuiltins(w http.ResponseWriter, _ *http.Request) error {
	var out []*builtin.Tool
	for _, n := range builtin.Names() {
		t, _ := builtin.Get(n)
		out = append(out, t)
	}
	return ok(w, out)
}

func (s *Server) getBuiltin(w http.ResponseWriter, r *http.Request) error {
	t, found := builtin.Get(r.PathValue("name"))
	if !found {
		return &httpError{status: http.StatusNotFound, body: Error{Code: CodeNotFound, Message: "no such built-in tool"}}
	}
	return ok(w, t)
}

// ---- groups ----

func (s *Server) listGroups(w http.ResponseWriter, _ *http.Request) error {
	gs, err := s.Store.ListGroups()
	if err != nil {
		return err
	}
	return ok(w, nonNil(gs))
}

func (s *Server) createGroup(w http.ResponseWriter, r *http.Request) error {
	var g store.Group
	if err := decode(r, &g); err != nil {
		return err
	}
	g, err := s.Store.CreateGroup(g)
	if err != nil {
		return err
	}
	return created(w, g)
}

func (s *Server) getGroup(w http.ResponseWriter, r *http.Request) error {
	g, err := s.Store.GetGroup(r.PathValue("name"))
	if err != nil {
		return err
	}
	return ok(w, g)
}

func (s *Server) updateGroup(w http.ResponseWriter, r *http.Request) error {
	var in store.Group
	if err := decode(r, &in); err != nil {
		return err
	}
	name := r.PathValue("name")
	if in.Name != "" && in.Name != name {
		return badRequest("groups cannot be renamed")
	}
	g, err := s.Store.UpdateGroup(name, func(g *store.Group) error {
		g.Description, g.Scripts, g.Builtins = in.Description, in.Scripts, in.Builtins
		return nil
	})
	if err != nil {
		return err
	}
	return ok(w, g)
}

func (s *Server) deleteGroup(w http.ResponseWriter, r *http.Request) error {
	if err := s.Store.DeleteGroup(r.PathValue("name")); err != nil {
		return err
	}
	return noContent(w)
}

// ---- connections ----

func (s *Server) listConnections(w http.ResponseWriter, r *http.Request) error {
	sel := map[string]string{}
	for _, l := range r.URL.Query()["label"] {
		k, v, found := strings.Cut(l, "=")
		if !found {
			return badRequest("label filter %q must be key=value", l)
		}
		sel[k] = v
	}
	cs, err := s.Store.ListConnections()
	if err != nil {
		return err
	}
	cs = slices.DeleteFunc(cs, func(c store.Connection) bool { return !c.MatchLabels(sel) })
	return ok(w, nonNil(cs))
}

func (s *Server) createConnection(w http.ResponseWriter, r *http.Request) error {
	var c store.Connection
	if err := decode(r, &c); err != nil {
		return err
	}
	c.Arch = ""
	c, err := s.Store.CreateConnection(c)
	if err != nil {
		return err
	}
	return created(w, c)
}

func (s *Server) getConnection(w http.ResponseWriter, r *http.Request) error {
	c, err := s.Store.GetConnection(r.PathValue("name"))
	if err != nil {
		return err
	}
	return ok(w, c)
}

func (s *Server) updateConnection(w http.ResponseWriter, r *http.Request) error {
	var in store.Connection
	if err := decode(r, &in); err != nil {
		return err
	}
	name := r.PathValue("name")
	if in.Name != "" && in.Name != name {
		return badRequest("connections cannot be renamed")
	}
	c, err := s.Store.UpdateConnection(name, func(c *store.Connection) error {
		arch := c.Arch
		if in.Host != c.Host || in.Port != c.Port {
			arch = ""
		}
		created := c.Created
		*c = in
		c.Name, c.Arch, c.Created = name, arch, created
		return nil
	})
	if err != nil {
		return err
	}
	return ok(w, c)
}

func (s *Server) deleteConnection(w http.ResponseWriter, r *http.Request) error {
	if err := s.Store.DeleteConnection(r.PathValue("name")); err != nil {
		return err
	}
	return noContent(w)
}

// ---- credentials ----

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
}

func (s *Server) listCredentials(w http.ResponseWriter, _ *http.Request) error {
	cs, err := s.Store.ListCredentials()
	if err != nil {
		return err
	}
	return ok(w, nonNil(cs))
}

func (s *Server) getCredential(w http.ResponseWriter, r *http.Request) error {
	c, err := s.Store.GetCredential(r.PathValue("name"))
	if err != nil {
		return err
	}
	return ok(w, c)
}

func (s *Server) createCredential(w http.ResponseWriter, r *http.Request) error {
	var req CredentialCreate
	if err := decode(r, &req); err != nil {
		return err
	}
	k, err := s.Vault.Keyring()
	if err != nil {
		return err
	}
	c := store.Credential{Name: req.Name, Kind: req.Kind, User: req.User}
	var secret []byte
	switch req.Kind {
	case store.CredentialSSHKey:
		if req.Password != "" {
			return badRequest("password is only for kind password")
		}
		var key sshkey.Key
		switch {
		case req.Generate && req.PrivateKey != "":
			return badRequest("give private_key or generate, not both")
		case req.Generate:
			key, err = sshkey.Generate("airlock:" + req.Name)
		case req.PrivateKey != "":
			key, err = sshkey.Parse([]byte(req.PrivateKey), []byte(req.Passphrase))
		default:
			return badRequest("ssh_key needs private_key or generate")
		}
		if err != nil {
			return err
		}
		c.PublicKey, c.Fingerprint, secret = key.Public, key.Fingerprint, key.Private
	case store.CredentialPassword:
		if req.PrivateKey != "" || req.Passphrase != "" || req.Generate {
			return badRequest("private_key, passphrase and generate are only for kind ssh_key")
		}
		secret = []byte(req.Password)
	default:
		return badRequest("kind must be ssh_key or password")
	}
	c, err = s.Store.PutCredential(c, secret, k, req.Replace)
	clear(secret)
	if err != nil {
		return err
	}
	return created(w, c)
}

func (s *Server) deleteCredential(w http.ResponseWriter, r *http.Request) error {
	if err := s.Store.DeleteCredential(r.PathValue("name")); err != nil {
		return err
	}
	return noContent(w)
}

// ---- tokens ----

// TokenCreated is returned once, with the secret.
type TokenCreated struct {
	Token  store.Token `json:"token"`
	Secret string      `json:"secret"`
}

func publicToken(t store.Token) store.Token {
	t.Hash = ""
	return t
}

func (s *Server) listTokens(w http.ResponseWriter, _ *http.Request) error {
	ts, err := s.Store.ListTokens()
	if err != nil {
		return err
	}
	for i := range ts {
		ts[i] = publicToken(ts[i])
	}
	return ok(w, nonNil(ts))
}

func (s *Server) getToken(w http.ResponseWriter, r *http.Request) error {
	t, err := s.Store.GetToken(r.PathValue("name"))
	if err != nil {
		return err
	}
	return ok(w, publicToken(t))
}

func (s *Server) createToken(w http.ResponseWriter, r *http.Request) error {
	var in store.Token
	if err := decode(r, &in); err != nil {
		return err
	}
	if in.Kind == "" {
		in.Kind = store.TokenAgent
	}
	in.Hash, in.Hint = "", ""
	t, secret, err := s.Store.CreateToken(in)
	if err != nil {
		return err
	}
	return created(w, TokenCreated{Token: publicToken(t), Secret: secret})
}

func (s *Server) updateToken(w http.ResponseWriter, r *http.Request) error {
	var in store.Token
	if err := decode(r, &in); err != nil {
		return err
	}
	name := r.PathValue("name")
	if in.Name != "" && in.Name != name {
		return badRequest("tokens cannot be renamed")
	}
	t, err := s.Store.UpdateToken(name, func(t *store.Token) error {
		t.Connections, t.Labels, t.Tools, t.AllTools = in.Connections, in.Labels, in.Tools, in.AllTools
		t.CIDRs, t.RatePerMinute, t.Expires = in.CIDRs, in.RatePerMinute, in.Expires
		return nil
	})
	if err != nil {
		return err
	}
	return ok(w, publicToken(t))
}

func (s *Server) revokeToken(w http.ResponseWriter, r *http.Request) error {
	if err := s.Store.RevokeToken(r.PathValue("name")); err != nil {
		return err
	}
	return noContent(w)
}

// ---- breakers ----

func (s *Server) listBreakers(w http.ResponseWriter, _ *http.Request) error {
	bs, err := s.Store.ListBreakers()
	if err != nil {
		return err
	}
	return ok(w, nonNil(bs))
}

func (s *Server) resetBreaker(w http.ResponseWriter, r *http.Request) error {
	if err := s.Store.ResetBreaker(r.PathValue("name")); err != nil {
		return err
	}
	s.Log.Info("breaker reset", "connection", r.PathValue("name"))
	return noContent(w)
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}
