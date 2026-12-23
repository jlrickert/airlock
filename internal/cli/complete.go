package cli

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/jlrickert/airlock/internal/recording"
	"github.com/jlrickert/airlock/internal/spec"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/wire"
)

// completeTimeout bounds each lookup, so a slow or unreachable server
// never hangs the shell.
const completeTimeout = 2 * time.Second

// A namer lists candidate names. It returns nothing on any error: a
// shell completion must stay quiet when not logged in or offline.
type namer func(ctx context.Context, a *App) []string

// listNames reads a list endpoint whose items carry a name.
func listNames(path string) namer {
	return func(ctx context.Context, a *App) []string {
		var items []struct {
			Name string `json:"name"`
		}
		if !a.completeGet(ctx, path, &items) {
			return nil
		}
		names := make([]string, 0, len(items))
		for _, it := range items {
			names = append(names, it.Name)
		}
		return names
	}
}

func both(x, y namer) namer {
	return func(ctx context.Context, a *App) []string {
		return append(x(ctx, a), y(ctx, a)...)
	}
}

func fixed(vals ...string) namer {
	return func(context.Context, *App) []string { return vals }
}

var (
	connectionNames = listNames("/connections")
	credentialNames = listNames("/credentials")
	scriptNames     = listNames("/scripts")
	builtinNames    = listNames("/builtins")
	tokenNames      = listNames("/tokens")
	sshkeyNames     = listNames("/sshkeys")
	dbserverNames   = listNames("/dbservers")
	policyNames     = listNames("/dbpolicies")
	toolNames       = both(scriptNames, builtinNames)
)

// runnableNames lists what `tool run` takes: an agent token's own tools
// when the folder's or the default saved token is in use, else every script
// and built-in from the owner API.
func runnableNames(ctx context.Context, a *App) []string {
	p, _, _, agent, err := a.chosenSaved("")
	if err != nil {
		return nil
	}
	if !agent {
		return toolNames(ctx, a)
	}
	ctx, cancel := context.WithTimeout(ctx, completeTimeout)
	defer cancel()
	cs, err := a.agentSession(ctx, p)
	if err != nil {
		return nil
	}
	defer func() { _ = cs.Close() }()
	tools, err := agentTools(ctx, cs)
	if err != nil {
		return nil
	}
	var names []string
	for _, t := range tools {
		if !cliOwnCommand(t.Name) {
			names = append(names, t.Name)
		}
	}
	return names
}

// targetNames lists what --target takes, by the same rule.
func targetNames(ctx context.Context, a *App) []string {
	p, _, _, agent, err := a.chosenSaved("")
	if err != nil {
		return nil
	}
	if !agent {
		return connectionNames(ctx, a)
	}
	ctx, cancel := context.WithTimeout(ctx, completeTimeout)
	defer cancel()
	cs, err := a.agentSession(ctx, p)
	if err != nil {
		return nil
	}
	defer func() { _ = cs.Close() }()
	raw, err := agentTargets(ctx, cs, nil)
	if err != nil {
		return nil
	}
	var out struct {
		Targets []struct {
			Name string `json:"name"`
		} `json:"targets"`
	}
	if json.Unmarshal(raw, &out) != nil {
		return nil
	}
	var names []string
	for _, t := range out.Targets {
		names = append(names, t.Name)
	}
	return names
}

// tunnelConnectionNames lists connections with services or tunnel ports.
func tunnelConnectionNames(ctx context.Context, a *App) []string {
	var cs []store.Connection
	if !a.completeGet(ctx, "/connections", &cs) {
		return nil
	}
	var names []string
	for _, c := range cs {
		if c.HasTunnels() {
			names = append(names, c.Name)
		}
	}
	return names
}

// serviceNames lists the service names in use on any connection.
func serviceNames(ctx context.Context, a *App) []string {
	var cs []store.Connection
	if !a.completeGet(ctx, "/connections", &cs) {
		return nil
	}
	seen := map[string]bool{}
	var names []string
	for _, c := range cs {
		for n := range c.Services {
			if !seen[n] {
				seen[n] = true
				names = append(names, n)
			}
		}
	}
	return names
}

// tagNames lists the tags in use; with tools, only tags tools have.
func tagNames(tools bool) namer {
	return func(ctx context.Context, a *App) []string {
		var tags []store.TagUse
		if !a.completeGet(ctx, "/tags", &tags) {
			return nil
		}
		var names []string
		for _, t := range tags {
			if !tools || len(t.Tools) > 0 {
				names = append(names, t.Tag)
			}
		}
		return names
	}
}

// shellConnectionNames lists connections that allow shells.
func shellConnectionNames(ctx context.Context, a *App) []string {
	var cs []store.Connection
	if !a.completeGet(ctx, "/connections", &cs) {
		return nil
	}
	var names []string
	for _, c := range cs {
		if c.AllowShell {
			names = append(names, c.Name)
		}
	}
	return names
}

func recordingIDs(ctx context.Context, a *App) []string {
	var l []recording.Info
	if !a.completeGet(ctx, "/recordings?limit=50", &l) {
		return nil
	}
	ids := make([]string, 0, len(l))
	for _, r := range l {
		ids = append(ids, r.ID)
	}
	return ids
}

// databaseServers completes the server of a SERVER/DATABASE. What is on the
// server is left to airlock database list: completion opens no connections.
func databaseServers(ctx context.Context, a *App) []string {
	names := dbserverNames(ctx, a)
	for i := range names {
		names[i] += "/"
	}
	return names
}

func dbActions(context.Context, *App) []string { return store.DBActions() }

func jobIDs(ctx context.Context, a *App) []string {
	var l []wire.DatabaseJob
	if !a.completeGet(ctx, "/jobs", &l) {
		return nil
	}
	ids := make([]string, 0, len(l))
	for _, j := range l {
		ids = append(ids, j.ID)
	}
	return ids
}

func backupIDs(ctx context.Context, a *App) []string {
	var l wire.BackupList
	if !a.completeGet(ctx, "/backups", &l) {
		return nil
	}
	ids := make([]string, 0, len(l.Backups))
	for _, b := range l.Backups {
		ids = append(ids, b.ID)
	}
	return ids
}

func openTunnelIDs(ctx context.Context, a *App) []string {
	var st wire.TunnelStatus
	if !a.completeGet(ctx, "/tunnels", &st) {
		return nil
	}
	var ids []string
	for _, t := range st.Tunnels {
		ids = append(ids, t.ID)
	}
	return ids
}

func grantIDs(ctx context.Context, a *App) []string {
	var st wire.TunnelStatus
	if !a.completeGet(ctx, "/tunnels", &st) {
		return nil
	}
	var ids []string
	for _, g := range st.Grants {
		ids = append(ids, g.ID)
	}
	return ids
}

// savedNames lists the tokens saved on this machine; no server needed.
func savedNames(_ context.Context, a *App) []string {
	dir, err := a.savedDir()
	if err != nil {
		return nil
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var names []string
	for _, e := range ents {
		if n, ok := strings.CutSuffix(e.Name(), ".json"); ok && e.Type().IsRegular() && resourceNameRe.MatchString(n) {
			names = append(names, n)
		}
	}
	return names
}

// completeGet runs one GET with the saved session. It never prints and
// never waits for an approval (reads need none).
func (a *App) completeGet(ctx context.Context, path string, out any) bool {
	c, err := a.client()
	if err != nil {
		return false
	}
	c.Notify = nil
	ctx, cancel := context.WithTimeout(ctx, completeTimeout)
	defer cancel()
	return c.Do(ctx, "GET", path, nil, out) == nil
}

// nounNames maps a noun to the names its commands take as NAME.
var nounNames = map[string]namer{
	"script":     scriptNames,
	"builtin":    builtinNames,
	"connection": connectionNames,
	"credential": credentialNames,
	"token":      tokenNames,
	"sshkey":     sshkeyNames,
	"sshcert":    liveCertSerials,
	"dbserver":   dbserverNames,
	"policy":     policyNames,
	"database":   databaseServers,
	"backup":     backupIDs,
	"job":        jobIDs,
}

// verbNames covers commands whose NAME is not the noun's own resource.
var verbNames = map[string]namer{
	"tool run":       runnableNames,
	"tool show":      runnableNames,
	"tunnel open":    tunnelConnectionNames,
	"tunnel end":     openTunnelIDs,
	"tunnel revoke":  grantIDs,
	"airlock shell":  shellConnectionNames,
	"airlock use":    savedNames,
	"token forget":   savedNames,
	"recording show": recordingIDs,
	"database list":  dbserverNames,
}

// newNameVerbs take a name that does not exist yet.
var newNameVerbs = map[string]bool{
	"create": true, "save": true,
}

// flagNames maps flags that take a resource name (or a fixed value) to
// their candidates. Flags not listed keep the shell's file completion.
var flagNames = map[string]namer{
	"connection": connectionNames, "add-connection": connectionNames, "remove-connection": connectionNames,
	"credential": credentialNames,
	"token":      tokenNames,
	"script":     scriptNames, "add-script": scriptNames, "remove-script": scriptNames,
	"builtin": builtinNames, "add-builtin": builtinNames, "remove-builtin": builtinNames,
	"tool": toolNames, "add-tool": toolNames, "remove-tool": toolNames,
	"deny-connection": connectionNames, "add-deny-connection": connectionNames, "remove-deny-connection": connectionNames,
	"deny-tool": toolNames, "add-deny-tool": toolNames, "remove-deny-tool": toolNames,
	"tag": tagNames(false), "add-tag": tagNames(false), "remove-tag": tagNames(false),
	"deny-tag": tagNames(false), "add-deny-tag": tagNames(false), "remove-deny-tag": tagNames(false),
	"tool-tag": tagNames(true), "add-tool-tag": tagNames(true), "remove-tool-tag": tagNames(true),
	"deny-tool-tag": tagNames(true), "add-deny-tool-tag": tagNames(true), "remove-deny-tool-tag": tagNames(true),
	"service": serviceNames, "add-service": serviceNames, "remove-service": serviceNames, "unset-service": serviceNames,
	"to":       databaseServers,
	"dbserver": dbserverNames, "add-dbserver": dbserverNames, "remove-dbserver": dbserverNames,
	"deny-dbserver": dbserverNames, "add-deny-dbserver": dbserverNames, "remove-deny-dbserver": dbserverNames,
	"dbserver-tag": tagNames(false), "add-dbserver-tag": tagNames(false), "remove-dbserver-tag": tagNames(false),
	"deny-dbserver-tag": tagNames(false), "add-deny-dbserver-tag": tagNames(false), "remove-deny-dbserver-tag": tagNames(false),
	"deny-action": dbActions, "add-deny-action": dbActions, "remove-deny-action": dbActions,
	"tls":         func(context.Context, *App) []string { return store.TLSModes() },
	"engine":      func(context.Context, *App) []string { return store.Engines() },
	"content":     func(context.Context, *App) []string { return wire.DatabaseContentKinds() },
	"action":      dbActions,
	"token-name":  savedNames,
	"target":      targetNames,
	"runner-mode": fixed(store.RunnerKept, store.RunnerEphemeral, store.RunnerNone),
	"theme":       func(context.Context, *App) []string { return store.Themes() },
	"scheme":      func(context.Context, *App) []string { return store.Schemes() },
	"type":        func(context.Context, *App) []string { return spec.Types() },
}

// registerCompletions gives every command name completion for its NAME
// argument and its name-valued flags.
func registerCompletions(a *App, c *cobra.Command) {
	for _, s := range c.Commands() {
		registerCompletions(a, s)
	}
	if c.HasSubCommands() || c.Name() == "help" || c.Name() == "completion" || c.Parent() == nil {
		return
	}
	var pos namer
	takes := 1
	if strings.Contains(c.Use, " ") {
		key := c.Parent().Name() + " " + c.Name()
		if key == "database transfer" {
			takes = 2
		}
		switch {
		case verbNames[key] != nil:
			pos = verbNames[key]
		case !newNameVerbs[c.Name()]:
			pos = nounNames[c.Parent().Name()]
		}
	}
	c.ValidArgsFunction = func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		if pos == nil || len(args) >= takes {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		return completed(candidates(ctxOf(cmd), a, pos, toComplete, nil))
	}
	for name, fn := range flagNames {
		f := c.Flags().Lookup(name)
		if f == nil || f.Value.Type() == "bool" {
			continue
		}
		fn := fn
		_ = c.RegisterFlagCompletionFunc(name, func(cmd *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
			var given []string
			if sv, ok := cmd.Flags().Lookup(name).Value.(interface{ GetSlice() []string }); ok {
				given = sv.GetSlice()
			}
			return completed(candidates(ctxOf(cmd), a, fn, toComplete, given))
		})
	}
	if f := c.Flags().Lookup("dir"); f != nil {
		_ = c.MarkFlagDirname("dir")
	}
}

// completed is what a completion offers. After the server of a database
// its name is still to come, so the shell adds no space.
func completed(l []string) ([]string, cobra.ShellCompDirective) {
	d := cobra.ShellCompDirectiveNoFileComp
	if len(l) > 0 && strings.HasSuffix(l[0], "/") {
		d |= cobra.ShellCompDirectiveNoSpace
	}
	return l, d
}

// candidates filters names by the typed prefix, dropping values a
// repeatable flag already has, and sorts them.
func candidates(ctx context.Context, a *App, fn namer, prefix string, given []string) []string {
	var out []string
	for _, n := range fn(ctx, a) {
		if strings.HasPrefix(n, prefix) && !slices.Contains(given, n) && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out
}

func ctxOf(cmd *cobra.Command) context.Context {
	if ctx := cmd.Context(); ctx != nil {
		return ctx
	}
	return context.Background()
}
