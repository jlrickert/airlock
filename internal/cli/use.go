package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"
)

const mcpFileName = ".mcp.json"

// helperCommand is what an MCP client runs to get the token.
const helperCommand = "airlock mcp headers"

// loggedIn reports whether a session is saved, expired or not.
func (a *App) loggedIn() bool {
	var sess Session
	return a.readJSON("session.json", &sess) == nil && sess.Token != ""
}

// writeFileAtomic replaces path through a temp file beside it.
func writeFileAtomic(path string, b []byte) error {
	tmp := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".tmp")
	if err := os.WriteFile(tmp, b, 0o644); err != nil { // #nosec G306 -- project files hold no secret and are committed
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// indentJSON is MarshalIndent without HTML escaping, so URLs in files
// people commit stay readable.
func indentJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// projectFileBytes renders .airlock.json for a saved token, keeping any other
// keys an existing file has. A file that does not parse is replaced.
func projectFileBytes(path, url, name string) ([]byte, error) {
	doc := map[string]json.RawMessage{}
	if b, err := os.ReadFile(path); err == nil { // #nosec G304 -- the project file found by walking up
		if json.Unmarshal(b, &doc) != nil {
			doc = map[string]json.RawMessage{}
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	doc["url"], _ = json.Marshal(url)
	doc["token"], _ = json.Marshal(name)
	return indentJSON(doc)
}

// mcpFileBytes renders .mcp.json with the airlock server entry set, and
// reports whether that differs from what the file holds. Other servers,
// other top-level keys and other keys of the entry are kept. A file that
// does not parse is an error: it is someone's config, not ours to replace.
func mcpFileBytes(path, entry, url string) (out []byte, changed bool, err error) {
	doc := map[string]json.RawMessage{}
	b, err := os.ReadFile(path) // #nosec G304 -- .mcp.json beside the project file
	switch {
	case err == nil:
		if err := json.Unmarshal(b, &doc); err != nil {
			return nil, false, fmt.Errorf("%s: %w; fix it or pass --no-mcp", path, err)
		}
	case !errors.Is(err, fs.ErrNotExist):
		return nil, false, err
	}
	servers := map[string]json.RawMessage{}
	if raw, ok := doc["mcpServers"]; ok {
		if err := json.Unmarshal(raw, &servers); err != nil {
			return nil, false, fmt.Errorf("%s: mcpServers: %w; fix it or pass --no-mcp", path, err)
		}
	}
	server := map[string]json.RawMessage{}
	if raw, ok := servers[entry]; ok {
		if err := json.Unmarshal(raw, &server); err != nil {
			return nil, false, fmt.Errorf("%s: mcpServers.%s: %w; fix it or pass --no-mcp", path, entry, err)
		}
	}
	for k, v := range map[string]string{"type": "http", "url": url, "headersHelper": helperCommand} {
		var have string
		if json.Unmarshal(server[k], &have) != nil || have != v {
			changed = true
		}
		server[k], _ = json.Marshal(v)
	}
	if !changed {
		return b, false, nil
	}
	if servers[entry], err = json.Marshal(server); err != nil {
		return nil, false, err
	}
	if doc["mcpServers"], err = json.Marshal(servers); err != nil {
		return nil, false, err
	}
	out, err = indentJSON(doc)
	return out, true, err
}

// useView is what airlock use shows with no name.
type useView struct {
	Project *useProject `json:"project"`
	Default string      `json:"default"`
	Active  *useActive  `json:"active"`
}

type useProject struct {
	Path  string `json:"path"`
	Token string `json:"token,omitempty"`
	URL   string `json:"url,omitempty"`
	Error string `json:"error,omitempty"`
}

type useActive struct {
	Token  string `json:"token"`
	Source string `json:"source"`
}

func (a *App) showUse() error {
	var v useView
	wd, err := a.RT.Getwd()
	if err != nil {
		return err
	}
	path, pf, err := findProjectFile(wd)
	switch {
	case err == nil:
		v.Project = &useProject{Path: path, Token: pf.Token, URL: pf.URL}
	case !errors.Is(err, errNoProjectFile):
		v.Project = &useProject{Path: path, Error: err.Error()}
	}
	var st Settings
	_ = a.readJSON("config.json", &st)
	v.Default = st.DefaultToken
	if name, _, source, err := a.pickSaved(""); err == nil {
		v.Active = &useActive{Token: name, Source: source}
	}
	return a.show(v, func() {
		switch {
		case v.Project == nil:
			fmt.Fprintln(a.Out, "project:  none (no "+projectFileName+" in this folder or any parent)")
		case v.Project.Error != "":
			fmt.Fprintln(a.Out, "project:  "+v.Project.Error)
		default:
			fmt.Fprintf(a.Out, "project:  %s (%s, %s)\n", v.Project.Token, v.Project.Path, v.Project.URL)
		}
		fmt.Fprintln(a.Out, "default:  "+orNone(v.Default))
		if v.Active == nil {
			fmt.Fprintln(a.Out, "in use:   none; run airlock use NAME")
			return
		}
		fmt.Fprintf(a.Out, "in use:   %s (from %s)\n", v.Active.Token, v.Active.Source)
	})
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

func useCmd(a *App) *cobra.Command {
	var global, unset, noMCP bool
	var mcpName string
	c := &cobra.Command{
		Use:   "use [NAME]",
		Short: "Pick the saved token for this project, or the default one",
		Long: "Points this project at a token saved on this machine with airlock token save. It writes the token's name and its gateway " +
			"into the nearest " + projectFileName + " (or a new one in this folder), and makes sure " + mcpFileName + " beside it " +
			"has an \"airlock\" server that gets its token from \"" + helperCommand + "\"; other servers in that file are " +
			"kept. --no-mcp leaves " + mcpFileName + " alone.\n\n" +
			"With --global it sets the default token instead, used wherever no " + projectFileName + " is found; " +
			"--global --unset forgets it. With no NAME it shows what is in effect here.\n\n" +
			"The order everywhere is: --token-name, then the nearest " + projectFileName + ", then the default. " +
			"airlock mcp headers follows it; airlock tunnel open follows it when you are not logged in, and so does airlock shell. " +
			"This is a shortcut, not a permission: anything running as you can use any token you have saved.",
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) > 1 {
				return usagef("expected one token name")
			}
			if len(args) == 1 && !resourceNameRe.MatchString(args[0]) {
				return usagef("token name %q must match %s", args[0], resourceNameRe)
			}
			return nil
		},
		RunE: func(_ *cobra.Command, args []string) error {
			switch {
			case unset && !global:
				return usagef("--unset needs --global; to stop using a saved token in a project, delete its %s", projectFileName)
			case unset && len(args) > 0:
				return usagef("--unset takes no token name")
			case global && !unset && len(args) == 0:
				return usagef("--global needs a token name, or --unset")
			case unset:
				var st Settings
				_ = a.readJSON("config.json", &st)
				st.DefaultToken = ""
				if err := a.writeJSON("config.json", st); err != nil {
					return err
				}
				fmt.Fprintln(a.Err, "no default token now")
				return nil
			case len(args) == 0:
				return a.showUse()
			}
			name := args[0]
			p, err := a.readSaved(name)
			if err != nil {
				return err
			}
			if global {
				var st Settings
				_ = a.readJSON("config.json", &st)
				st.DefaultToken = name
				if err := a.writeJSON("config.json", st); err != nil {
					return err
				}
				fmt.Fprintf(a.Err, "default token is now %s (%s), used where no %s is found\n", name, p.Server, projectFileName)
				return nil
			}
			if !resourceNameRe.MatchString(mcpName) {
				return usagef("--mcp-name %q must match %s", mcpName, resourceNameRe)
			}
			wd, err := a.RT.Getwd()
			if err != nil {
				return err
			}
			path, err := locateProjectFile(wd)
			if errors.Is(err, errNoProjectFile) {
				path, err = filepath.Join(wd, projectFileName), nil
			}
			if err != nil {
				return err
			}
			url := p.Server + "/mcp"
			// Render both files before writing either, so a .mcp.json that
			// does not parse leaves the project as it was.
			project, err := projectFileBytes(path, url, name)
			if err != nil {
				return err
			}
			mcpPath := filepath.Join(filepath.Dir(path), mcpFileName)
			var mcp []byte
			var mcpChanged bool
			if !noMCP {
				if mcp, mcpChanged, err = mcpFileBytes(mcpPath, mcpName, url); err != nil {
					return err
				}
			}
			if err := writeFileAtomic(path, project); err != nil {
				return err
			}
			fmt.Fprintf(a.Err, "%s now uses saved token %s (%s)\n", path, name, url)
			switch {
			case noMCP:
			case !mcpChanged:
				fmt.Fprintf(a.Err, "%s already has the %s server\n", mcpPath, mcpName)
			default:
				if err := writeFileAtomic(mcpPath, mcp); err != nil {
					return err
				}
				fmt.Fprintf(a.Err, "%s has the %s server; an MCP client picks it up when it next connects\n", mcpPath, mcpName)
			}
			return nil
		},
	}
	f := c.Flags()
	f.BoolVar(&global, "global", false, "set the default token instead of this project's")
	f.BoolVar(&unset, "unset", false, "with --global: forget the default token")
	f.BoolVar(&noMCP, "no-mcp", false, "do not add the server to "+mcpFileName)
	f.StringVar(&mcpName, "mcp-name", "airlock", "name of the server entry in "+mcpFileName)
	return c
}
