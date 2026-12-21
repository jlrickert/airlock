package web

import (
	"errors"
	"maps"
	"net/http"
	"slices"
	"time"

	"github.com/jlrickert/airlock/internal/spec"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/vault"
)

// secretRow is one of a connection's secrets as the page lists it: its
// name and when it was set. Values are never on a page.
type secretRow struct {
	Name string
	Set  time.Time
}

// secretForm is the add or replace dialog. Open names the dialog shown
// again after a refusal: "add", or the name of the secret being replaced.
type secretForm struct {
	Open  string
	Name  string
	Error string
	// KV is the add dialog's list of new secrets.
	KV kvView
}

func secretRows(c store.Connection) []secretRow {
	var out []secretRow
	for _, n := range slices.Sorted(maps.Keys(c.Secrets)) {
		out = append(out, secretRow{Name: n, Set: c.Secrets[n]})
	}
	return out
}

// secretTab is the tab a secret form was sent from: the overview or
// settings.
func secretTab(r *http.Request) string {
	if r.PostFormValue("tab") == "settings" {
		return "settings"
	}
	return "overview"
}

// setSecret adds or replaces connection secrets: several from the add
// dialog's list, or one from a replace dialog.
func (s *Server) setSecret(w http.ResponseWriter, r *http.Request) {
	d, ok := s.loadConnection(w, r)
	if !ok {
		return
	}
	if r.PostFormValue("secrets_mode") != "" {
		s.addSecrets(w, r, d)
		return
	}
	name, value := r.PostFormValue("name"), []byte(r.PostFormValue("value"))
	defer clear(value)
	open := "add"
	if r.PostFormValue("replace") != "" {
		open = name
	}
	refuse := func(msg string) {
		d.SecretForm = secretForm{Open: open, Name: name, Error: msg, KV: d.SecretForm.KV}
		s.showConnection(w, r, d, http.StatusUnprocessableEntity)
	}
	if s.sealed() {
		refuse("The vault is sealed. Unlock it first.")
		return
	}
	switch {
	case !spec.VarNameRe.MatchString(name):
		refuse("A name is letters, digits and _, starting with a letter or _, at most 64 characters.")
		return
	case len(value) == 0:
		refuse("Type the value.")
		return
	}
	if _, err := s.cfg.Owner.SetSecret(who(r), d.Conn.Name, name, value); err != nil {
		if msg, _, ok := userError(err); ok {
			refuse(upperFirst(msg) + ".")
			return
		}
		s.fail(w, r, err)
		return
	}
	redirectNotice(w, r, connTabs.url(d.Conn.Name, secretTab(r)), "secret-set")
}

// addSecrets sets the secrets of the add dialog's list: each given name,
// leaving the others alone. All are checked before any is set.
func (s *Server) addSecrets(w http.ResponseWriter, r *http.Request, d connData) {
	_ = r.ParseForm()
	text, mode := readKV(r.PostForm, "secrets")
	refuse := func(msg string) {
		d.SecretForm = secretForm{Open: "add", Error: msg, KV: newKV("secrets", text, mode)}
		s.showConnection(w, r, d, http.StatusUnprocessableEntity)
	}
	if s.sealed() {
		refuse("The vault is sealed. Unlock it first.")
		return
	}
	pairs, err := parsePairs("Secrets", text)
	switch {
	case err != nil:
		refuse(err.Error() + ".")
		return
	case len(pairs) == 0:
		refuse("Give at least one name and its value.")
		return
	}
	names := slices.Sorted(maps.Keys(pairs))
	for _, n := range names {
		switch {
		case !spec.VarNameRe.MatchString(n):
			refuse("Secrets: " + n + " is not a name. A name is letters, digits and _, starting with a letter or _, at most 64 characters.")
			return
		case pairs[n] == "":
			refuse("Secrets: " + n + " has no value.")
			return
		}
	}
	for _, n := range names {
		value := []byte(pairs[n])
		_, err := s.cfg.Owner.SetSecret(who(r), d.Conn.Name, n, value)
		clear(value)
		if err != nil {
			if msg, _, ok := userError(err); ok {
				refuse(upperFirst(msg) + ".")
				return
			}
			s.fail(w, r, err)
			return
		}
	}
	redirectNotice(w, r, connTabs.url(d.Conn.Name, secretTab(r)), "secret-set")
}

// deleteSecret removes a connection secret.
func (s *Server) deleteSecret(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("secret")
	c, err := s.cfg.Owner.DeleteSecret(who(r), r.PathValue("name"), name)
	if err != nil {
		s.storeError(w, r, err)
		return
	}
	redirectNotice(w, r, connTabs.url(c.Name, secretTab(r)), "secret-removed")
}

// sealed reports whether the vault is sealed, for pages that say so.
func (s *Server) sealed() bool {
	_, err := s.cfg.Owner.Vault.Keyring()
	return errors.Is(err, vault.ErrSealed)
}
