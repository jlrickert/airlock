package cli

import (
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"
)

// role is who this machine runs the CLI as, decided from local files only.
type role int

const (
	roleNone  role = iota // neither: everything is shown
	roleOwner             // a CLI session or owner token is saved
	roleAgent             // no session, and a saved agent token applies here
)

// role reads session.json, the nearest .airlock.json and config.json. It
// never makes a request, so help and completion stay instant.
func (a *App) role() role {
	if a.loggedIn() {
		return roleOwner
	}
	if _, _, _, err := a.pickSaved(""); err == nil {
		return roleAgent
	}
	return roleNone
}

// ownerOnly lists the commands an agent token can never use. On an agent
// machine they are hidden from help and completion, and refused if run.
var ownerOnly = []string{
	"login", "logout", "status",
	"script", "builtin", "tag", "connection", "secret", "credential", "vault", "audit",
	"sshkey", "sshcert", "recording", "settings", "dbserver", "policy", "database", "backup", "job",
	"token create", "token list", "token show", "token update", "token revoke", "token grant", "token ungrant",
	"tunnel list", "tunnel end", "tunnel revoke",
}

const ownerOnlyKey = "airlock/owner-only"

// errNoPermission is what an agent machine gets for an owner command. It
// says nothing about logging in: an agent must never hold owner access.
var errNoPermission = &ExitErr{Code: ExitDenied, Err: errors.New("no permission: this needs the owner")}

// applyRole marks the owner-only commands and, on an agent machine, hides
// them and puts a short workflow at the top of the root help.
func (a *App) applyRole(root *cobra.Command) {
	for _, path := range ownerOnly {
		c, _, err := root.Find(strings.Fields(path))
		if err != nil || c == root {
			continue
		}
		if c.Annotations == nil {
			c.Annotations = map[string]string{}
		}
		c.Annotations[ownerOnlyKey] = "true"
	}
	if a.role() != roleAgent {
		return
	}
	for _, path := range ownerOnly {
		if c, _, err := root.Find(strings.Fields(path)); err == nil && c != root {
			c.Hidden = true
		}
	}
	root.Short = "Use the servers and tools this machine's agent token allows"
	root.Long = a.agentHelp()
	root.PersistentPreRunE = func(cmd *cobra.Command, _ []string) error {
		for c := cmd; c != nil; c = c.Parent() {
			if c.Annotations[ownerOnlyKey] != "" {
				return errNoPermission
			}
		}
		return nil
	}
}

func (a *App) agentHelp() string {
	name, _, source, _ := a.pickSaved("")
	return fmt.Sprintf(`This machine uses saved token %s (from %s).
  airlock target list                     servers you may use
  airlock tool list [--target T]          tools you may call
  airlock tool show NAME                  parameters and an example
  airlock tool run NAME --target T -- --PARAM VALUE`, name, source)
}
