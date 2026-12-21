// Package cli is the airlock command: airlock <noun> <verb> [NAME] [--flags].
//
// Grammar rules: a noun alone prints help; at most one positional, always
// the noun's own resource name; files, values and other resources go in
// named flags; secrets come only from a prompt or a --*-stdin flag; the
// editor opens only on an interactive terminal.
package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/jlrickert/cli-toolkit/toolkit"
	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/jlrickert/airlock/internal/client"
	"github.com/jlrickert/airlock/internal/spec"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/wire"
)

// Exit codes.
const (
	ExitOK       = 0
	ExitError    = 1
	ExitUsage    = 2
	ExitDenied   = 3
	ExitNotFound = 4
)

// ExitError carries a process exit code.
type ExitErr struct {
	Code int
	Err  error
}

func (e *ExitErr) Error() string { return e.Err.Error() }
func (e *ExitErr) Unwrap() error { return e.Err }

func usagef(format string, args ...any) error {
	return &ExitErr{Code: ExitUsage, Err: fmt.Errorf(format, args...)}
}

// ExitCode maps an error to the process exit code.
func ExitCode(err error) int {
	if err == nil {
		return ExitOK
	}
	var ee *ExitErr
	if errors.As(err, &ee) {
		return ee.Code
	}
	var ce *client.Error
	if errors.As(err, &ce) && ce.NotFound() {
		return ExitNotFound
	}
	if ce != nil && (ce.Code == wire.CodeApprovalDenied || ce.Code == wire.CodeApprovalExpired) {
		return ExitDenied
	}
	return ExitError
}

// App holds what commands share.
type App struct {
	Version string
	RT      *toolkit.Runtime
	In      io.Reader
	Out     io.Writer
	Err     io.Writer
	// InFile and OutFile are the real stdin/stdout, for terminal checks.
	InFile, OutFile *os.File

	server  string
	jsonOut bool
}

// Settings is ~/.config/airlock/config.json.
type Settings struct {
	Server string `json:"server,omitempty"`
	// DefaultToken is the saved token used where no project names one,
	// set by airlock use --global.
	DefaultToken string `json:"default_token,omitempty"`
}

// Session is ~/.config/airlock/session.json (mode 0600): an owner token,
// or a CLI session token from a device login with its expiry.
type Session struct {
	Server  string    `json:"server"`
	Token   string    `json:"token"`
	Kind    string    `json:"kind,omitempty"`
	Expires time.Time `json:"expires,omitzero"`
}

func (a *App) configDir() (string, error) {
	base, err := toolkit.UserConfigPath(a.RT.Env())
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "airlock"), nil
}

func (a *App) readJSON(name string, v any) error {
	dir, err := a.configDir()
	if err != nil {
		return err
	}
	b, err := os.ReadFile(filepath.Join(dir, name)) // #nosec G304 -- fixed name in the user's config folder
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func (a *App) writeJSON(name string, v any) error {
	dir, err := a.configDir()
	if err != nil {
		return err
	}
	full := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(filepath.Dir(full), "."+filepath.Base(full)+".tmp")
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, full)
}

// serverURL picks the server: --server, then AIRLOCK_SERVER, then the
// session's, then the config file's.
func (a *App) serverURL(sess *Session) string {
	if a.server != "" {
		return a.server
	}
	if s := a.RT.Get("AIRLOCK_SERVER"); s != "" {
		return s
	}
	if sess != nil && sess.Server != "" {
		return sess.Server
	}
	var st Settings
	_ = a.readJSON("config.json", &st)
	return st.Server
}

// client returns an API client for the logged-in session.
func (a *App) client() (*client.Client, error) {
	var sess Session
	if err := a.readJSON("session.json", &sess); err != nil || sess.Token == "" {
		if a.role() == roleAgent {
			return nil, errNoPermission
		}
		return nil, &ExitErr{Code: ExitError, Err: errors.New("not logged in; run airlock login --server URL")}
	}
	server := a.serverURL(&sess)
	if !sess.Expires.IsZero() && !time.Now().Before(sess.Expires) {
		return nil, &ExitErr{Code: ExitError, Err: fmt.Errorf("the session expired; run airlock login --server %s", sess.Server)}
	}
	if server != sess.Server {
		return nil, &ExitErr{Code: ExitError, Err: fmt.Errorf("logged in to %s, not %s; run airlock login --server %s", sess.Server, server, server)}
	}
	c := client.New(server, sess.Token)
	c.Notify = a.Err
	return c, nil
}

func (a *App) call(ctx context.Context, method, path string, in, out any) error {
	c, err := a.client()
	if err != nil {
		return err
	}
	return c.Do(ctx, method, path, in, out)
}

// interactive reports whether both stdin and stdout are terminals.
func (a *App) interactive() bool {
	return a.InFile != nil && a.OutFile != nil &&
		toolkit.IsInteractiveTerminal(a.InFile) && toolkit.IsInteractiveTerminal(a.OutFile)
}

// readSecret prompts on a terminal or reads one line from stdin when
// fromStdin is set. It never reads secrets from flags or the environment.
func (a *App) readSecret(prompt, stdinFlag string, fromStdin, confirm bool) (string, error) {
	if fromStdin {
		line, err := bufio.NewReader(a.In).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return "", err
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			return "", usagef("nothing on stdin for %s", stdinFlag)
		}
		return line, nil
	}
	if a.InFile == nil || !toolkit.IsInteractiveTerminal(a.InFile) {
		return "", usagef("no terminal to prompt on; pipe the value and pass %s", stdinFlag)
	}
	ask := func(p string) (string, error) {
		fmt.Fprint(a.Err, p)
		b, err := term.ReadPassword(int(a.InFile.Fd()))
		fmt.Fprintln(a.Err)
		return string(b), err
	}
	v, err := ask(prompt + ": ")
	if err != nil {
		return "", err
	}
	if v == "" {
		return "", usagef("empty %s", strings.ToLower(prompt))
	}
	if confirm {
		again, err := ask("Repeat " + strings.ToLower(prompt) + ": ")
		if err != nil {
			return "", err
		}
		if again != v {
			return "", errors.New("the two entries differ")
		}
	}
	return v, nil
}

// confirm asks a yes/no question on a terminal; without one it fails with
// a usage error naming the flag that answers it.
func (a *App) confirm(question, flagHint string) (bool, error) {
	if !a.interactive() {
		return false, usagef("cannot confirm without a terminal; %s", flagHint)
	}
	fmt.Fprintf(a.Err, "%s [y/N] ", question)
	line, err := bufio.NewReader(a.In).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	ans := strings.ToLower(strings.TrimSpace(line))
	return ans == "y" || ans == "yes", nil
}

// printJSON writes v as indented JSON.
func (a *App) printJSON(v any) error {
	enc := json.NewEncoder(a.Out)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// table writes rows with aligned columns.
func (a *App) table(header []string, rows [][]string) {
	tw := tabwriter.NewWriter(a.Out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, strings.Join(header, "\t"))
	for _, r := range rows {
		fmt.Fprintln(tw, strings.Join(r, "\t"))
	}
	_ = tw.Flush()
}

// show prints v as JSON with --json, otherwise calls human.
func (a *App) show(v any, human func()) error {
	if a.jsonOut {
		return a.printJSON(v)
	}
	human()
	return nil
}

var (
	resourceNameRe = store.NameRe
	scriptNameRe   = spec.NameRe
)

// nameArg checks the single NAME positional.
func nameArg(re *regexp.Regexp, what string) cobra.PositionalArgs {
	return func(_ *cobra.Command, args []string) error {
		if len(args) != 1 {
			return usagef("expected one %s name", what)
		}
		if !re.MatchString(args[0]) {
			return usagef("%s name %q must match %s", what, args[0], re)
		}
		return nil
	}
}

func noArgs(_ *cobra.Command, args []string) error {
	if len(args) > 0 {
		return usagef("unexpected argument %q (files and values go in flags)", args[0])
	}
	return nil
}

// kv parses repeated K=V flags.
func kv(list []string, what string) (map[string]string, error) {
	if len(list) == 0 {
		return nil, nil
	}
	out := map[string]string{}
	for _, s := range list {
		k, v, ok := strings.Cut(s, "=")
		if !ok || k == "" {
			return nil, usagef("%s %q must be KEY=VALUE", what, s)
		}
		out[k] = v
	}
	return out, nil
}

func readFile(path string) ([]byte, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- user-named file
	if err != nil {
		return nil, &ExitErr{Code: ExitError, Err: err}
	}
	return b, nil
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
