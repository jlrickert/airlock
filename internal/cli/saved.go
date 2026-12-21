package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/jlrickert/airlock/internal/store"
)

// savedFolder holds the tokens saved on this machine, one file each.
const savedFolder = "tokens"

// SavedToken is ~/.config/airlock/tokens/NAME.json (mode 0600): a copy of
// an agent token's secret and the gateway it is for, kept under the
// token's name. Only agent tokens may be saved, because a headersHelper
// hands the secret to whatever runs as this user.
type SavedToken struct {
	Server string `json:"server"`
	Token  string `json:"token"`
}

// savedView is what saved and --json show: never the secret itself.
type savedView struct {
	Name   string `json:"name"`
	Server string `json:"server"`
	Hint   string `json:"hint"`
	Check  string `json:"check,omitempty"`
}

// savedDir is the folder of saved tokens.
func (a *App) savedDir() (string, error) {
	base, err := a.configDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, savedFolder), nil
}

func (a *App) readSaved(name string) (SavedToken, error) {
	var p SavedToken
	if !resourceNameRe.MatchString(name) {
		return p, usagef("token name %q must match %s", name, resourceNameRe)
	}
	if _, err := a.savedDir(); err != nil {
		return p, err
	}
	if err := a.readJSON(filepath.Join(savedFolder, name+".json"), &p); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return p, &ExitErr{Code: ExitNotFound, Err: fmt.Errorf("no token saved as %q on this machine; run airlock token save %s --server URL --token-stdin", name, name)}
		}
		return p, fmt.Errorf("saved token %q: %w", name, err)
	}
	if p.Server == "" || !strings.HasPrefix(p.Token, store.AgentPrefix) {
		return p, fmt.Errorf("saved token %q is incomplete; save it again", name)
	}
	return p, nil
}

// saveToken writes a saved token and says whether it replaced another.
func (a *App) saveToken(name string, p SavedToken) error {
	old, err := a.readSaved(name)
	replaced := err == nil && old.Token != p.Token
	if err := a.writeJSON(filepath.Join(savedFolder, name+".json"), p); err != nil {
		return err
	}
	if replaced {
		fmt.Fprintf(a.Err, "token %s saved for %s, replacing the one saved before (%s)\n", name, p.Server, tokenHint(old.Token))
		return nil
	}
	fmt.Fprintf(a.Err, "token %s saved for %s\n", name, p.Server)
	return nil
}

// tokenHint shortens a token the way the server shows it.
func tokenHint(tok string) string {
	n := len(store.AgentPrefix) + 4
	if len(tok) < n+8 {
		return store.AgentPrefix + "…"
	}
	return tok[:n] + "…" + tok[len(tok)-4:]
}

// checkSaved asks a saved token's gateway whether it still accepts the
// token from here: "ok", "refused" (revoked, expired, replaced, or not
// allowed from this address) or "unreachable".
func checkSaved(ctx context.Context, p SavedToken) string {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	// Closing a session that does not exist changes nothing; the gateway
	// checks the token before it looks at the session.
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, strings.TrimRight(p.Server, "/")+"/mcp", nil)
	if err != nil {
		return "unreachable"
	}
	req.Header.Set("Authorization", "Bearer "+p.Token)
	req.Header.Set("Mcp-Session-Id", "airlock-token-check")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return "unreachable"
	}
	_ = res.Body.Close()
	if res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden {
		return "refused"
	}
	return "ok"
}

// savedCmds are the token commands that work on this machine's saved
// tokens. They never talk to the gateway, apart from saved --check.
func savedCmds(a *App) []*cobra.Command {
	var tokenStdin bool
	save := &cobra.Command{
		Use:   "save NAME",
		Short: "On this machine: keep an agent token's secret under its name",
		Long: "Saves an agent token (alk_…) and its gateway in ~/.config/airlock/tokens/NAME.json (mode 0600), so " +
			"airlock use, airlock mcp headers and --token-name can find it and no project file holds the secret. " +
			"Use the name the token has on the gateway. Owner tokens and CLI sessions are refused: a saved token " +
			"is meant to sit next to an AI agent. To rotate, create a new token, save it under the same name, " +
			"then revoke the old one.",
		Args: nameArg(resourceNameRe, "token"),
		RunE: func(_ *cobra.Command, args []string) error {
			server, err := checkServer(a.serverURL(nil))
			if err != nil {
				return err
			}
			tok, err := a.readSecret("Agent token", "--token-stdin", tokenStdin, false)
			if err != nil {
				return err
			}
			tok = strings.TrimSpace(tok)
			if !strings.HasPrefix(tok, store.AgentPrefix) {
				return usagef("only agent tokens (%s…) can be saved; owner credentials must never be stored for an agent", store.AgentPrefix)
			}
			return a.saveToken(args[0], SavedToken{Server: server, Token: tok})
		},
	}
	save.Flags().BoolVar(&tokenStdin, "token-stdin", false, "read the agent token from stdin")

	var check bool
	saved := &cobra.Command{
		Use:   "saved",
		Short: "On this machine: list saved tokens (hints only)",
		Long: "Lists the tokens saved on this machine: name, gateway and a hint of the secret. --check asks each " +
			"gateway whether it still accepts the token from here.",
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			dir, err := a.savedDir()
			if err != nil {
				return err
			}
			entries, err := os.ReadDir(dir)
			if err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
			views := []savedView{}
			for _, e := range entries {
				name, ok := strings.CutSuffix(e.Name(), ".json")
				if !ok || e.IsDir() || !resourceNameRe.MatchString(name) {
					continue
				}
				p, err := a.readSaved(name)
				if err != nil {
					views = append(views, savedView{Name: name, Server: "-", Hint: "unreadable"})
					continue
				}
				v := savedView{Name: name, Server: p.Server, Hint: tokenHint(p.Token)}
				if check {
					v.Check = checkSaved(cmd.Context(), p)
				}
				views = append(views, v)
			}
			sort.Slice(views, func(i, j int) bool { return views[i].Name < views[j].Name })
			return a.show(views, func() {
				head := []string{"NAME", "GATEWAY", "TOKEN"}
				if check {
					head = append(head, "CHECK")
				}
				rows := make([][]string, 0, len(views))
				for _, v := range views {
					row := []string{v.Name, v.Server, v.Hint}
					if check {
						row = append(row, orDash(v.Check))
					}
					rows = append(rows, row)
				}
				a.table(head, rows)
			})
		},
	}
	saved.Flags().BoolVar(&check, "check", false, "ask each gateway whether the token still works from here")

	forget := &cobra.Command{
		Use:   "forget NAME",
		Short: "On this machine: delete a saved token (it stays valid until revoked)",
		Args:  nameArg(resourceNameRe, "token"),
		RunE: func(_ *cobra.Command, args []string) error {
			dir, err := a.savedDir()
			if err != nil {
				return err
			}
			if err := os.Remove(filepath.Join(dir, args[0]+".json")); err != nil {
				if errors.Is(err, fs.ErrNotExist) {
					return &ExitErr{Code: ExitNotFound, Err: fmt.Errorf("no token saved as %q on this machine", args[0])}
				}
				return err
			}
			fmt.Fprintf(a.Err, "token %s forgotten on this machine; the gateway still accepts it until: airlock token revoke %s\n", args[0], args[0])
			return nil
		},
	}
	return []*cobra.Command{save, saved, forget}
}

// marshalHeaders is the headersHelper output: one JSON object, one line.
func marshalHeaders(tok string) ([]byte, error) {
	return json.Marshal(map[string]string{"Authorization": "Bearer " + tok})
}

// ProjectFile is .airlock.json, committed in a project: which gateway the
// project's MCP config points at and the name of the saved token to use
// there. It holds no secret.
type ProjectFile struct {
	URL   string `json:"url"`
	Token string `json:"token"`
}

const projectFileName = ".airlock.json"

// errNoProjectFile means no .airlock.json exists here or above.
var errNoProjectFile = errors.New("no " + projectFileName + " in this folder or any parent; pass --token-name or add one")

// locateProjectFile walks up from dir to the nearest .airlock.json and
// returns its path without reading it.
func locateProjectFile(dir string) (string, error) {
	for {
		p := filepath.Join(dir, projectFileName)
		switch _, err := os.Stat(p); {
		case err == nil:
			return p, nil
		case !errors.Is(err, fs.ErrNotExist):
			return p, err
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", errNoProjectFile
		}
		dir = parent
	}
}

// findProjectFile reads the nearest .airlock.json, walking up from dir.
func findProjectFile(dir string) (string, ProjectFile, error) {
	var pf ProjectFile
	p, err := locateProjectFile(dir)
	if err != nil {
		return p, pf, err
	}
	b, err := os.ReadFile(p) // #nosec G304 -- fixed file name in the working directory or a parent
	if err != nil {
		return p, pf, err
	}
	if err := json.Unmarshal(b, &pf); err != nil {
		return p, pf, fmt.Errorf("%s: %w", p, err)
	}
	if pf.Token == "" || pf.URL == "" {
		return p, pf, fmt.Errorf("%s: needs both \"url\" and \"token\" (the name of a saved token)", p)
	}
	return p, pf, nil
}

// errNoSaved means nothing names a saved token here: no flag, no project
// file and no default.
var errNoSaved = errors.New("no " + projectFileName + " in this folder or any parent, and no default token; " +
	"run airlock use NAME or pass --token-name")

// pickSaved decides which saved token applies: the --token-name flag, then
// the nearest .airlock.json, then the default set by airlock use --global.
// pinned is the URL a project file ties the token to, and source says
// where the choice came from. A broken project file is an error, never a
// fall-through to the default.
func (a *App) pickSaved(flag string) (name, pinned, source string, err error) {
	if flag != "" {
		return flag, "", "--token-name", nil
	}
	wd, err := a.RT.Getwd()
	if err != nil {
		return "", "", "", err
	}
	path, pf, err := findProjectFile(wd)
	switch {
	case err == nil:
		if !resourceNameRe.MatchString(pf.Token) {
			return "", "", "", fmt.Errorf("%s: token name %q must match %s", path, pf.Token, resourceNameRe)
		}
		return pf.Token, pf.URL, path, nil
	case !errors.Is(err, errNoProjectFile):
		return "", "", "", err
	}
	var st Settings
	_ = a.readJSON("config.json", &st)
	if st.DefaultToken == "" {
		return "", "", "", errNoSaved
	}
	if !resourceNameRe.MatchString(st.DefaultToken) {
		return "", "", "", fmt.Errorf("the default token %q must match %s; set it again with airlock use NAME --global", st.DefaultToken, resourceNameRe)
	}
	return st.DefaultToken, "", "the default token", nil
}

// fallbackSaved is chosenSaved that also says on stderr which saved token
// it picked.
func (a *App) fallbackSaved(flag string) (p SavedToken, ok bool, err error) {
	p, name, source, ok, err := a.chosenSaved(flag)
	if ok && flag == "" {
		fmt.Fprintf(a.Err, "using saved token %s (from %s)\n", name, source)
	}
	return p, ok, err
}

// chosenSaved is for commands that normally use the owner session:
// with no --token-name and nobody logged in, it reads the saved token chosen
// for this folder or the default one. ok is false when the session should be
// used. It prints nothing, for commands an agent runs over and over (tool,
// target).
func (a *App) chosenSaved(flag string) (p SavedToken, name, source string, ok bool, err error) {
	if flag == "" && a.loggedIn() {
		return p, "", "", false, nil
	}
	name, _, source, err = a.pickSaved(flag)
	if err != nil {
		if errors.Is(err, errNoSaved) {
			return p, "", "", false, nil
		}
		return p, "", "", false, err
	}
	if p, err = a.readSaved(name); err != nil {
		return p, "", "", false, err
	}
	return p, name, source, true, nil
}
