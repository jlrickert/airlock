// Package spec holds a tool's definition, the strict parameter schema it is
// described with, and the rules that turn validated parameters into an
// argument list and environment. The runner and the gateway share it, so it
// uses only the standard library.
package spec

import (
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"
	"time"
)

// Definition is one tool: a script and how to run it.
type Definition struct {
	Name        string            `json:"name"`
	Type        string            `json:"type"`
	Description string            `json:"description"`
	Interpreter []string          `json:"interpreter,omitempty"`
	Args        []string          `json:"args,omitempty"`
	Params      Schema            `json:"params"`
	Env         map[string]string `json:"env,omitempty"`
	Output      *Output           `json:"output,omitempty"`
	Examples    []Example         `json:"examples,omitempty"`
	Writes      bool              `json:"writes"`
	Fanout      bool              `json:"fanout"`
	Timeout     Duration          `json:"timeout,omitempty"`
	MaxOutput   Size              `json:"max_output,omitempty"`
	Stderr      string            `json:"stderr,omitempty"`
	DryRun      *DryRun           `json:"dry_run,omitempty"`
}

// Output describes what a tool prints, to help an agent read it.
type Output struct {
	Format      string          `json:"format,omitempty"`
	Description string          `json:"description,omitempty"`
	Schema      json.RawMessage `json:"schema,omitempty"`
}

// Example is a sample call shown to agents.
type Example struct {
	Description string                     `json:"description,omitempty"`
	Params      map[string]json.RawMessage `json:"params,omitempty"`
	Output      string                     `json:"output,omitempty"`
}

// DryRun is what changes when a caller asks for a dry run.
type DryRun struct {
	Args []string          `json:"args,omitempty"`
	Env  map[string]string `json:"env,omitempty"`
}

// Output formats.
const (
	FormatText  = "text"
	FormatLines = "lines"
	FormatJSON  = "json"
	FormatTable = "table"
)

// Stderr handling.
const (
	StderrReturn  = "return"
	StderrDrop    = "drop"
	StderrOnError = "on_error"
)

// Defaults and limits.
const (
	DefaultTimeout   = Duration(30 * time.Second)
	MaxTimeout       = Duration(10 * time.Minute)
	DefaultMaxOutput = Size(1 << 20)
	MaxMaxOutput     = Size(8 << 20)
	MaxScriptSize    = 1 << 20
	ScriptPath       = "/dev/fd/3"
)

// TypeCustom is the script type that requires an explicit interpreter.
const TypeCustom = "custom"

// DefaultInterpreters maps each script type to the interpreter used when
// neither the definition nor the connection names one.
var DefaultInterpreters = map[string][]string{
	"shell":  {"/bin/sh", "{script}"},
	"bash":   {"/bin/bash", "--noprofile", "--norc", "{script}"},
	"python": {"/usr/bin/python3", "-I", "{script}"},
	"node":   {"/usr/bin/node", "{script}"},
	"perl":   {"/usr/bin/perl", "{script}"},
	"ruby":   {"/usr/bin/ruby", "{script}"},
	"php":    {"/usr/bin/php", "{script}"},
}

// Types lists the script types, custom last.
func Types() []string {
	t := sortedKeys(DefaultInterpreters)
	return append(t, TypeCustom)
}

// NameRe is the rule for tool names (MCP tool names).
var NameRe = regexp.MustCompile(`^[a-z][a-z0-9_]{1,63}$`)

// VarNameRe is the rule for environment variable name suffixes.
var VarNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)

// WithDefaults returns a copy with the default timeout, output limit and
// stderr mode filled in.
func (d Definition) WithDefaults() Definition {
	if d.Timeout == 0 {
		d.Timeout = DefaultTimeout
	}
	if d.MaxOutput == 0 {
		d.MaxOutput = DefaultMaxOutput
	}
	if d.Stderr == "" {
		d.Stderr = StderrReturn
	}
	if d.Output != nil && d.Output.Format == "" {
		d.Output.Format = FormatText
	}
	return d
}

// Validate checks the mechanics of a definition: names, the parameter
// schema, placeholders, the interpreter, limits and the output shape. It
// does not judge free text such as descriptions and examples. It prepares
// the schema for Params.Validate.
func (d *Definition) Validate() error {
	var p Problems
	if !NameRe.MatchString(d.Name) {
		p.add("name %q must match %s", d.Name, NameRe)
	}
	if d.Type == "" {
		p.add("type is required (one of %s)", strings.Join(Types(), ", "))
	} else if _, ok := DefaultInterpreters[d.Type]; !ok && d.Type != TypeCustom {
		p.add("unknown type %q (one of %s)", d.Type, strings.Join(Types(), ", "))
	}
	if d.Type == TypeCustom && len(d.Interpreter) == 0 {
		p.add("type custom needs an interpreter")
	}
	if len(d.Interpreter) > 0 {
		if err := CheckInterpreter(d.Interpreter); err != nil {
			p.add("interpreter: %v", err)
		}
	}
	if err := d.Params.Check(); err != nil {
		var pe *ProblemError
		if errors.As(err, &pe) {
			p = append(p, pe.Problems...)
		} else {
			p.add("params: %v", err)
		}
	}
	checkTemplate("args", d.Args, &d.Params, &p)
	if d.DryRun != nil {
		checkTemplate("dry_run.args", d.DryRun.Args, &d.Params, &p)
		checkEnv("dry_run.env", d.DryRun.Env, &p)
	}
	checkEnv("env", d.Env, &p)
	if d.Timeout < 0 || d.Timeout > MaxTimeout {
		p.add("timeout must be between 0 and %s", time.Duration(MaxTimeout))
	}
	if d.MaxOutput < 0 || d.MaxOutput > MaxMaxOutput {
		p.add("max_output must be at most %s", MaxMaxOutput)
	}
	switch d.Stderr {
	case "", StderrReturn, StderrDrop, StderrOnError:
	default:
		p.add("stderr must be return, drop or on_error")
	}
	if d.Output != nil {
		switch d.Output.Format {
		case "", FormatText, FormatLines, FormatJSON, FormatTable:
		default:
			p.add("output.format must be text, lines, json or table")
		}
		if len(d.Output.Schema) > 0 {
			var obj map[string]any
			if err := json.Unmarshal(d.Output.Schema, &obj); err != nil {
				p.add("output.schema must be a JSON object")
			} else if obj["type"] != "object" {
				p.add(`output.schema must have "type": "object"`)
			}
			if d.Output.Format != "" && d.Output.Format != FormatJSON {
				p.add("output.schema needs output.format json")
			}
		}
	}
	return p.Err()
}

// CheckInterpreter validates an interpreter argument list: an absolute,
// clean program path and exactly one {script} placeholder.
func CheckInterpreter(in []string) error {
	if len(in) == 0 {
		return fmt.Errorf("empty")
	}
	if !path.IsAbs(in[0]) || path.Clean(in[0]) != in[0] {
		return fmt.Errorf("%q must be an absolute, clean path", in[0])
	}
	n := 0
	for _, a := range in {
		if strings.ContainsRune(a, 0) {
			return fmt.Errorf("arguments must not contain NUL")
		}
		if a == "{script}" {
			n++
		} else if strings.Contains(a, "{script}") {
			return fmt.Errorf("{script} must be an argument of its own")
		}
	}
	if n != 1 {
		return fmt.Errorf("needs exactly one {script} argument")
	}
	return nil
}

// ResolveInterpreter picks the interpreter: the definition's own, then the
// connection's override for the type, then the type's default. The result
// still holds the {script} placeholder; SubstituteScript replaces it.
func ResolveInterpreter(d Definition, overrides map[string]string) ([]string, error) {
	var in []string
	switch {
	case len(d.Interpreter) > 0:
		in = append(in, d.Interpreter...)
	default:
		def, ok := DefaultInterpreters[d.Type]
		if !ok {
			return nil, fmt.Errorf("no interpreter for type %q", d.Type)
		}
		in = append(in, def...)
		if p := overrides[d.Type]; p != "" {
			in[0] = p
		}
	}
	if err := CheckInterpreter(in); err != nil {
		return nil, err
	}
	return in, nil
}

// SubstituteScript replaces the {script} placeholder with the path of the
// script's file descriptor.
func SubstituteScript(in []string) []string {
	out := make([]string, len(in))
	for i, a := range in {
		if a == "{script}" {
			a = ScriptPath
		}
		out[i] = a
	}
	return out
}

func checkEnv(where string, env map[string]string, p *Problems) {
	for _, k := range sortedKeys(env) {
		if !VarNameRe.MatchString(k) {
			p.add("%s: invalid variable name %q", where, k)
		}
		if strings.HasPrefix(strings.ToUpper(k), "AIRLOCK_") {
			p.add("%s: %q uses the reserved AIRLOCK_ prefix", where, k)
		}
		if strings.ContainsRune(env[k], 0) {
			p.add("%s: %q must not contain NUL", where, k)
		}
	}
}
