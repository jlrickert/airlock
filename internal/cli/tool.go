package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/jlrickert/airlock/internal/api"
	"github.com/jlrickert/airlock/internal/client"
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
	DryRun    bool            `json:"dry_run"`
	Error     *struct {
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

func toolCmd(a *App) *cobra.Command {
	c := noun("tool", "Try tools the way an agent would call them")

	var conn, paramsFile string
	var params []string
	var dryRun bool
	run := &cobra.Command{
		Use:   "run NAME",
		Short: "Run a script or built-in on one connection, through the same path as MCP",
		Long: `Run a script or built-in on one connection and print what an agent would get.

--param K=V is decoded as JSON when it parses (so lines=50 is a number and
force=true a boolean) and is a string otherwise; quote it to force a string,
e.g. --param 'name="50"'. --params-file reads a JSON object; --param values
override it. Exits 1 when the tool reports an error.`,
		Args: nameArg(scriptNameRe, "tool"),
		RunE: func(cmd *cobra.Command, args []string) error {
			if conn == "" {
				return usagef("--connection NAME is required")
			}
			req := api.ToolRun{Connection: conn, DryRun: dryRun, Params: map[string]json.RawMessage{}}
			if paramsFile != "" {
				b, err := readFile(paramsFile)
				if err != nil {
					return err
				}
				dec := json.NewDecoder(bytes.NewReader(b))
				if err := dec.Decode(&req.Params); err != nil {
					return usagef("%s must hold a JSON object: %v", paramsFile, err)
				}
			}
			for _, p := range params {
				k, v, ok := strings.Cut(p, "=")
				if !ok || k == "" {
					return usagef("--param %q must be KEY=VALUE", p)
				}
				req.Params[k] = paramValue(v)
			}
			var res api.ToolRunResult
			if err := a.call(cmd.Context(), "POST", client.Path("tools", args[0], "run"), req, &res); err != nil {
				return err
			}
			if a.jsonOut {
				if err := a.printJSON(res); err != nil {
					return err
				}
			} else {
				a.showToolResult(res.Result)
			}
			if res.IsError {
				return &ExitErr{Code: ExitError, Err: errQuiet}
			}
			return nil
		},
	}
	run.Flags().StringVar(&conn, "connection", "", "connection to run on")
	run.Flags().StringArrayVar(&params, "param", nil, "parameter K=V (repeatable)")
	run.Flags().StringVar(&paramsFile, "params-file", "", "JSON object of parameters")
	run.Flags().BoolVar(&dryRun, "dry-run", false, "ask the tool for a dry run")
	c.AddCommand(run)
	return c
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
	if len(notes) > 0 {
		fmt.Fprintf(a.Err, "(%s)\n", strings.Join(notes, ", "))
	}
}
