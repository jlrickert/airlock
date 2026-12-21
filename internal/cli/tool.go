package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/jlrickert/airlock/internal/client"
	"github.com/jlrickert/airlock/internal/wire"
)

// toolResult mirrors the gateway's result envelope, which the CLI reads
// without importing the gateway.
type toolResult struct {
	Target    string          `json:"target"`
	OK        bool            `json:"ok"`
	ExitCode  int             `json:"exit_code"`
	Stdout    string          `json:"stdout"`
	Stderr    string          `json:"stderr"`
	Data      json.RawMessage `json:"data"`
	TimedOut  bool            `json:"timed_out"`
	Truncated bool            `json:"truncated"`
	// NextOffset is where a built-in's next page starts.
	NextOffset int  `json:"next_offset"`
	DryRun     bool `json:"dry_run"`
	// FullOutput is set when output too big to return was kept.
	FullOutput *struct {
		ID          string    `json:"id"`
		StdoutBytes int       `json:"stdout_bytes"`
		StderrBytes int       `json:"stderr_bytes"`
		Expires     time.Time `json:"expires"`
	} `json:"full_output"`
	Error *struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// paramValue reads a --param value: JSON if it parses, else a string.
func paramValue(v string) json.RawMessage {
	if json.Valid([]byte(v)) {
		return json.RawMessage(v)
	}
	b, _ := json.Marshal(v)
	return b
}

// toolArgs checks "NAME [-- --PARAM VALUE ...]": one name before the --.
func toolArgs(cmd *cobra.Command, args []string) error {
	n := len(args)
	if d := cmd.ArgsLenAtDash(); d >= 0 {
		n = d
	}
	return nameArg(scriptNameRe, "tool")(cmd, args[:n])
}

func toolCmd(a *App) *cobra.Command {
	c := noun("tool", "List and run tools, the way an agent calls them")
	var listTags []string
	list := &cobra.Command{
		Use:   "list",
		Short: "List the tools you can run",
		Long: `List the tools you can run.

--tag T keeps the tools with any of the tags given. Besides the tags a
script's owner sets, every tool has automatic ones: script or builtin, the
script's type (shell, python, ...), and writes for a tool that writes;
built-ins also have files. So --tag writes lists the tools that write, the
ones a token made with --deny-tool-tag writes never gets.`,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.ownerToolList(cmd.Context(), listTags)
		},
	}
	list.Flags().StringArrayVar(&listTags, "tag", nil, "only tools with this tag (repeatable; any of them)")
	c.AddCommand(list)

	var conn, paramsFile string
	var targets, params []string
	var dryRun bool
	run := &cobra.Command{
		Use:   "run NAME [-- --PARAM VALUE ...]",
		Short: "Run a tool on one target, through the same path as MCP",
		Long: `Run a tool and print what it returns: the tool's stdout on stdout, so it
can be piped or redirected, and everything else on stderr.

  airlock tool run uptime --target web-1
  airlock tool run tail_log --target web-1 -- --log errors --lines 50

After --, options are the tool's own parameters. --param K=V does the same by hand: V is
decoded as JSON when it parses (lines=50 is a number, force=true a boolean)
and is a string otherwise; quote it to force a string, e.g.
--param 'name="50"'. --params-file reads a JSON object; options and --param
override it.

Logged in as the owner it runs on one connection (--connection or
--target).

Exits 1 when the tool or a target reports an error.`,
		Args: toolArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			name := args[0]
			var rest []string
			if d := cmd.ArgsLenAtDash(); d >= 0 {
				rest = args[d:]
			}
			if conn != "" {
				targets = append([]string{conn}, targets...)
			}
			if len(targets) == 0 {
				return usagef("--target NAME is required (--connection is the same as --target)")
			}
			merged := map[string]any{}
			if paramsFile != "" {
				b, err := readFile(paramsFile)
				if err != nil {
					return err
				}
				if err := json.NewDecoder(bytes.NewReader(b)).Decode(&merged); err != nil {
					return usagef("%s must hold a JSON object: %v", paramsFile, err)
				}
			}
			for _, kvp := range params {
				k, v, ok := strings.Cut(kvp, "=")
				if !ok || k == "" {
					return usagef("--param %q must be KEY=VALUE", kvp)
				}
				merged[k] = paramValue(v)
			}
			for k := range merged {
				if slices.Contains(routingParams, k) {
					return usagef("parameter %q is not the tool's: use --target or --dry-run", k)
				}
			}

			var isError bool
			var result json.RawMessage
			if len(targets) != 1 {
				return usagef("a tool runs on one connection: give one --target")
			}
			opts, err := toolOptions(rest)
			if err != nil {
				return err
			}
			maps.Copy(merged, opts)
			req := wire.ToolRun{Connection: targets[0], DryRun: dryRun, Params: map[string]json.RawMessage{}}
			for k, v := range merged {
				b, err := json.Marshal(v)
				if err != nil {
					return err
				}
				req.Params[k] = b
			}
			var res wire.ToolRunResult
			if err := a.call(cmd.Context(), "POST", client.Path("tools", name, "run"), req, &res); err != nil {
				return err
			}
			isError, result = res.IsError, res.Result

			if a.jsonOut {
				if err := a.printJSON(wire.ToolRunResult{IsError: isError, Result: result}); err != nil {
					return err
				}
			} else {
				a.showToolResults(result)
			}
			if code := toolErrorCode(result); code == "unknown_target" {
				return &ExitErr{Code: ExitNotFound, Err: errQuiet}
			}
			if isError {
				return &ExitErr{Code: ExitError, Err: errQuiet}
			}
			return nil
		},
	}
	run.Flags().StringArrayVar(&targets, "target", nil, "target to run on")
	run.Flags().StringVar(&conn, "connection", "", "same as --target")
	run.Flags().StringArrayVar(&params, "param", nil, "parameter K=V (repeatable)")
	run.Flags().StringVar(&paramsFile, "params-file", "", "JSON object of parameters")
	run.Flags().BoolVar(&dryRun, "dry-run", false, "ask the tool for a dry run")
	c.AddCommand(run)
	c.AddCommand(toolOutputCmd(a))
	return c
}

// outputPage is one page of kept output, as read_output and the API give it.
type outputPage struct {
	Text       string `json:"text"`
	NextOffset int    `json:"next_offset"`
	TotalBytes int    `json:"total_bytes"`
}

func toolOutputCmd(a *App) *cobra.Command {
	var stream string
	var offset, length int
	var all bool
	c := &cobra.Command{
		Use:   "output ID",
		Short: "Read the full output a tool run kept because it was too big to return",
		Long: `Read the full output of a tool run that printed more than it may return.
tool run says when this happens and gives the ID; the output is kept for
about an hour, for the token (or owner) that ran the tool, and nobody else.

  airlock tool output out_1a2b... --all > dump.txt
  airlock tool output out_1a2b... --offset 1048576 --length 65536
  airlock tool output out_1a2b... --stream stderr

Without --all one page is printed, and a note on stderr says where the
next one starts.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			id := args[0]
			if stream != "stdout" && stream != "stderr" {
				return usagef("--stream must be stdout or stderr")
			}
			if offset < 0 || length < 0 {
				return usagef("--offset and --length must not be negative")
			}
			read := func(offset int) (json.RawMessage, error) {
				q := url.Values{"stream": {stream}, "offset": {strconv.Itoa(offset)}}
				if length > 0 {
					q.Set("length", strconv.Itoa(length))
				}
				var res json.RawMessage
				err := a.call(cmd.Context(), "GET", client.Path("outputs", id)+"?"+q.Encode(), nil, &res)
				return res, err
			}
			for {
				raw, err := read(offset)
				if err != nil {
					return err
				}
				var page outputPage
				if err := json.Unmarshal(raw, &page); err != nil {
					return fmt.Errorf("unexpected answer: %w", err)
				}
				if a.jsonOut {
					fmt.Fprintln(a.Out, strings.TrimRight(string(raw), "\n"))
				} else {
					fmt.Fprint(a.Out, page.Text)
				}
				if page.NextOffset == 0 {
					return nil
				}
				if !all {
					fmt.Fprintf(a.Err, "(%d of %d bytes; next: --offset %d, or --all)\n", page.NextOffset, page.TotalBytes, page.NextOffset)
					return nil
				}
				offset = page.NextOffset
			}
		},
	}
	c.Flags().StringVar(&stream, "stream", "stdout", "stdout or stderr")
	c.Flags().IntVar(&offset, "offset", 0, "byte offset to start at")
	c.Flags().IntVar(&length, "length", 0, "most bytes per page (default 64KiB, at most 1MiB)")
	c.Flags().BoolVar(&all, "all", false, "read every page to the end")
	return c
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "-"
}

// ownerToolList lists scripts and built-ins from the owner API.
func (a *App) ownerToolList(ctx context.Context, tags []string) error {
	var scripts []wire.ScriptSummary
	if err := a.call(ctx, "GET", "/scripts", nil, &scripts); err != nil {
		return err
	}
	var builtins []struct {
		Name        string   `json:"name"`
		Description string   `json:"description"`
		Tags        []string `json:"tags"`
	}
	if err := a.call(ctx, "GET", "/builtins", nil, &builtins); err != nil {
		return err
	}
	type item struct {
		Name        string   `json:"name"`
		Kind        string   `json:"kind"`
		Writes      bool     `json:"writes"`
		Fanout      bool     `json:"fanout"`
		Tags        []string `json:"tags"`
		Description string   `json:"description"`
	}
	var items []item
	for _, s := range scripts {
		if hasAnyTag(s.Tags, tags) {
			items = append(items, item{s.Name, "script", s.Writes, s.Fanout, s.Tags, s.Description})
		}
	}
	for _, b := range builtins {
		if hasAnyTag(b.Tags, tags) {
			items = append(items, item{b.Name, "built-in", false, false, b.Tags, b.Description})
		}
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Name < items[j].Name })
	if a.jsonOut {
		if items == nil {
			items = []item{}
		}
		return a.printJSON(items)
	}
	var rows [][]string
	for _, it := range items {
		rows = append(rows, []string{it.Name, it.Kind, yesNo(it.Writes), yesNo(it.Fanout), orDash(strings.Join(ownTags(it.Tags), " ")), briefly(it.Description, 70)})
	}
	a.table([]string{"NAME", "KIND", "WRITES", "FAN-OUT", "TAGS", "DESCRIPTION"}, rows)
	return nil
}

// toolErrorCode is the code of a result that is only an error.
func toolErrorCode(raw json.RawMessage) string {
	var r struct {
		Error *struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if json.Unmarshal(raw, &r) != nil || r.Error == nil {
		return ""
	}
	return r.Error.Code
}

// showToolResults prints a result: one target's, or each target's of a
// fan-out after a "== TARGET" line on stderr.
func (a *App) showToolResults(raw json.RawMessage) {
	var env struct {
		Results []json.RawMessage `json:"results"`
	}
	if json.Unmarshal(raw, &env) != nil || env.Results == nil {
		a.showToolResult(raw)
		return
	}
	for _, r := range env.Results {
		var t struct {
			Target string `json:"target"`
		}
		_ = json.Unmarshal(r, &t)
		fmt.Fprintf(a.Err, "== %s\n", t.Target)
		a.showToolResult(r)
	}
}

// errQuiet marks a failure that was already reported.
var errQuiet = errors.New("")

func (a *App) showToolResult(raw json.RawMessage) {
	var r toolResult
	if err := json.Unmarshal(raw, &r); err != nil {
		fmt.Fprintln(a.Out, string(raw))
		return
	}
	if r.Error != nil {
		fmt.Fprintf(a.Err, "error: %s: %s\n", r.Error.Code, r.Error.Message)
	}
	switch {
	case len(r.Data) > 0 && string(r.Data) != "null":
		var buf bytes.Buffer
		if json.Indent(&buf, r.Data, "", "  ") == nil {
			fmt.Fprintln(a.Out, buf.String())
		} else {
			fmt.Fprintln(a.Out, string(r.Data))
		}
	case r.Stdout != "":
		fmt.Fprint(a.Out, r.Stdout)
		if !strings.HasSuffix(r.Stdout, "\n") {
			fmt.Fprintln(a.Out)
		}
	}
	if r.Stderr != "" {
		fmt.Fprint(a.Err, r.Stderr)
		if !strings.HasSuffix(r.Stderr, "\n") {
			fmt.Fprintln(a.Err)
		}
	}
	var notes []string
	if r.Target != "" {
		notes = append(notes, "target "+r.Target)
	}
	if r.Error == nil {
		notes = append(notes, fmt.Sprintf("exit %d", r.ExitCode))
	}
	if r.DryRun {
		notes = append(notes, "dry run")
	}
	if r.TimedOut {
		notes = append(notes, "timed out")
	}
	if r.Truncated {
		notes = append(notes, "output truncated")
	}
	if r.NextOffset > 0 {
		notes = append(notes, fmt.Sprintf("more results: add -- --offset %d", r.NextOffset))
	}
	if len(notes) > 0 {
		fmt.Fprintf(a.Err, "(%s)\n", strings.Join(notes, ", "))
	}
	if f := r.FullOutput; f != nil {
		fmt.Fprintf(a.Err, "(full output kept until %s: %d bytes of stdout, %d of stderr; airlock tool output %s --all)\n",
			f.Expires.Local().Format("15:04"), f.StdoutBytes, f.StderrBytes, f.ID)
	}
}
