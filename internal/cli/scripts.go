package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/jlrickert/cli-toolkit/toolkit"
	"github.com/spf13/cobra"

	"github.com/jlrickert/airlock/internal/client"
	"github.com/jlrickert/airlock/internal/spec"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/textdiff"
	"github.com/jlrickert/airlock/internal/wire"
)

// bodyMarker separates the definition from the body in the edit document.
const bodyMarker = "#--- script body below this line ---"

// editDoc renders a definition and body as one editable document.
func editDoc(def spec.Definition, body, errText string) ([]byte, error) {
	dj, err := json.MarshalIndent(def, "", "  ")
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	if errText != "" {
		for _, l := range strings.Split(strings.TrimSpace(errText), "\n") {
			b.WriteString("# ERROR: " + l + "\n")
		}
		b.WriteString("#\n")
	}
	b.WriteString("# Edit the tool definition (JSON) above the marker line and the script body below it.\n")
	b.WriteString("# Lines starting with # above the marker are ignored. Save and quit to apply; empty the file to cancel.\n")
	b.Write(dj)
	b.WriteString("\n" + bodyMarker + "\n")
	b.WriteString(body)
	return b.Bytes(), nil
}

var errCancelled = errors.New("cancelled")

// parseEditDoc splits an edited document back into definition and body.
func parseEditDoc(doc []byte) (spec.Definition, string, error) {
	var def spec.Definition
	if len(bytes.TrimSpace(doc)) == 0 {
		return def, "", errCancelled
	}
	head, body, found := strings.Cut(string(doc), "\n"+bodyMarker+"\n")
	if !found {
		return def, "", fmt.Errorf("the marker line %q is missing", bodyMarker)
	}
	var js strings.Builder
	for _, l := range strings.Split(head, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(l), "#") {
			js.WriteString(l + "\n")
		}
	}
	dec := json.NewDecoder(strings.NewReader(js.String()))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&def); err != nil {
		return def, "", fmt.Errorf("definition: %w", err)
	}
	return def, body, nil
}

// editLoop opens the editor until the content validates or the user gives
// up. check returns a problem to show, or nil.
func (a *App) editLoop(cmd *cobra.Command, def spec.Definition, body string, check func(spec.Definition, string) error) (spec.Definition, string, error) {
	if !a.interactive() {
		return def, "", usagef("editing needs a terminal; pass --def FILE and --body FILE instead")
	}
	dir, err := os.MkdirTemp("", "airlock-edit-")
	if err != nil {
		return def, "", err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	path := filepath.Join(dir, "script.airlock")
	errText := ""
	for {
		doc, err := editDoc(def, body, errText)
		if err != nil {
			return def, "", err
		}
		if err := os.WriteFile(path, doc, 0o600); err != nil { // #nosec G703 -- fixed name in a private temp dir
			return def, "", err
		}
		if err := toolkit.Edit(cmd.Context(), a.RT, path); err != nil {
			return def, "", err
		}
		edited, err := os.ReadFile(path) // #nosec G304 -- our temp file
		if err != nil {
			return def, "", err
		}
		nd, nb, perr := parseEditDoc(edited)
		if errors.Is(perr, errCancelled) {
			return def, "", &ExitErr{Code: ExitError, Err: errCancelled}
		}
		if perr == nil {
			perr = check(nd, nb)
			def, body = nd, nb
		}
		if perr == nil {
			return def, body, nil
		}
		fmt.Fprintln(a.Err, perr)
		again, cerr := a.confirm("Edit again?", "")
		if cerr != nil || !again {
			return def, "", &ExitErr{Code: ExitError, Err: perr}
		}
		errText = perr.Error()
	}
}

func loadDef(path string) (spec.Definition, error) {
	var d spec.Definition
	b, err := readFile(path)
	if err != nil {
		return d, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		return d, &ExitErr{Code: ExitError, Err: fmt.Errorf("%s: %w", path, err)}
	}
	return d, nil
}

func scriptCmd(a *App) *cobra.Command {
	c := noun("script", "Scripts that become MCP tools (saving makes them live)")

	var listTags []string
	var listType string
	list := &cobra.Command{
		Use:   "list",
		Short: "List scripts, optionally only those with given tags or of one type",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var all []wire.ScriptSummary
			if err := a.call(cmd.Context(), "GET", "/scripts", nil, &all); err != nil {
				return err
			}
			ss := []wire.ScriptSummary{}
			for _, s := range all {
				if (listType == "" || s.Type == listType) && hasAnyTag(s.Tags, listTags) {
					ss = append(ss, s)
				}
			}
			return a.show(ss, func() {
				var rows [][]string
				for _, s := range ss {
					flags := ""
					if s.Writes {
						flags += "writes "
					}
					if s.Fanout {
						flags += "fanout "
					}
					if s.Stream {
						flags += "stream"
					}
					rows = append(rows, []string{s.Name, s.Type, fmt.Sprintf("v%d/%d", s.Current, s.Latest), orDash(strings.TrimSpace(flags)), orDash(strings.Join(ownTags(s.Tags), " ")), firstLine(s.Description)})
				}
				a.table([]string{"NAME", "TYPE", "VERSION", "FLAGS", "TAGS", "DESCRIPTION"}, rows)
			})
		},
	}
	list.Flags().StringArrayVar(&listTags, "tag", nil, "only scripts with this tag (repeatable; any of them; automatic tags work too: writes, python...)")
	list.Flags().StringVar(&listType, "type", "", "only scripts of this type")
	c.AddCommand(list)

	var showVersion int
	show := &cobra.Command{
		Use:   "show NAME",
		Short: "Show a script's definition and body",
		Args:  nameArg(scriptNameRe, "script"),
		RunE: func(cmd *cobra.Command, args []string) error {
			path := client.Path("scripts", args[0])
			if showVersion > 0 {
				path += "?version=" + strconv.Itoa(showVersion)
			}
			var v wire.ScriptView
			if err := a.call(cmd.Context(), "GET", path, nil, &v); err != nil {
				return err
			}
			return a.show(v, func() {
				fmt.Fprintf(a.Out, "# %s version %d (current %d, latest %d)\n", v.Name, v.Version.Version, v.Current, v.Latest)
				dj, _ := json.MarshalIndent(v.Version.Definition, "", "  ")
				fmt.Fprintf(a.Out, "%s\n%s\n%s", dj, bodyMarker, v.Version.Body)
			})
		},
	}
	show.Flags().IntVar(&showVersion, "version", 0, "show this version instead of the current one")
	c.AddCommand(show)

	c.AddCommand(&cobra.Command{
		Use:   "history NAME",
		Short: "List a script's versions",
		Args:  nameArg(scriptNameRe, "script"),
		RunE: func(cmd *cobra.Command, args []string) error {
			var hs []wire.ScriptVersion
			if err := a.call(cmd.Context(), "GET", client.Path("scripts", args[0], "history"), nil, &hs); err != nil {
				return err
			}
			return a.show(hs, func() {
				var rows [][]string
				for _, h := range hs {
					rows = append(rows, []string{strconv.Itoa(h.Version), h.Created.Format("2006-01-02 15:04"), h.SHA256[:12], orDash(h.Note)})
				}
				a.table([]string{"VERSION", "SAVED", "SHA256", "NOTE"}, rows)
			})
		},
	})

	var from, to int
	diff := &cobra.Command{
		Use:   "diff NAME",
		Short: "Show what changed between two versions",
		Args:  nameArg(scriptNameRe, "script"),
		RunE: func(cmd *cobra.Command, args []string) error {
			if from < 1 || to < 1 {
				return usagef("--from and --to are required")
			}
			get := func(n int) (string, error) {
				var v wire.ScriptView
				if err := a.call(cmd.Context(), "GET", client.Path("scripts", args[0])+"?version="+strconv.Itoa(n), nil, &v); err != nil {
					return "", err
				}
				dj, _ := json.MarshalIndent(v.Version.Definition, "", "  ")
				return string(dj) + "\n" + bodyMarker + "\n" + v.Version.Body, nil
			}
			x, err := get(from)
			if err != nil {
				return err
			}
			y, err := get(to)
			if err != nil {
				return err
			}
			fmt.Fprint(a.Out, textdiff.Unified(fmt.Sprintf("%s@%d", args[0], from), fmt.Sprintf("%s@%d", args[0], to), x, y))
			return nil
		},
	}
	diff.Flags().IntVar(&from, "from", 0, "older version")
	diff.Flags().IntVar(&to, "to", 0, "newer version")
	c.AddCommand(diff)

	var typ, defFile, bodyFile, note string
	var cTags []string
	create := &cobra.Command{
		Use:   "create NAME",
		Short: "Create a script (opens $EDITOR on a template when no files are given)",
		Args:  nameArg(scriptNameRe, "script"),
		RunE: func(cmd *cobra.Command, args []string) error {
			def, body, err := a.scriptInput(cmd, args[0], typ, defFile, bodyFile, cTags)
			if err != nil {
				return err
			}
			var v wire.ScriptView
			if err := a.call(cmd.Context(), "POST", "/scripts", wire.ScriptSave{Definition: def, Body: body, Note: note}, &v); err != nil {
				return err
			}
			return a.show(v, func() { fmt.Fprintf(a.Err, "created %s version %d (live)\n", v.Name, v.Version.Version) })
		},
	}
	create.Flags().StringVar(&typ, "type", "", "script type: "+strings.Join(spec.Types(), ", "))
	create.Flags().StringVar(&defFile, "def", "", "tool definition JSON file")
	create.Flags().StringVar(&bodyFile, "body", "", "script body file")
	create.Flags().StringVar(&note, "note", "", "note for this version")
	create.Flags().StringArrayVar(&cTags, "tag", nil, "tag for the script, added to the definition's own (repeatable)")
	c.AddCommand(create)

	var uDef, uBody, uNote string
	var uAddTag, uRmTag []string
	update := &cobra.Command{
		Use:   "update NAME",
		Short: "Save a new version from files, or with changed tags",
		Args:  nameArg(scriptNameRe, "script"),
		RunE: func(cmd *cobra.Command, args []string) error {
			if uDef == "" && uBody == "" && len(uAddTag)+len(uRmTag) == 0 {
				return usagef("give --def FILE, --body FILE, --add-tag or --remove-tag (or use airlock script edit)")
			}
			var cur wire.ScriptView
			if err := a.call(cmd.Context(), "GET", client.Path("scripts", args[0]), nil, &cur); err != nil {
				return err
			}
			def, body := cur.Version.Definition, cur.Version.Body
			if uDef != "" {
				d, err := loadDef(uDef)
				if err != nil {
					return err
				}
				def = d
			}
			if uBody != "" {
				b, err := readFile(uBody)
				if err != nil {
					return err
				}
				body = string(b)
			}
			if def.Name != args[0] {
				return usagef("definition name %q does not match %q", def.Name, args[0])
			}
			var err error
			if def.Tags, err = editList(def.Tags, uAddTag, uRmTag, "tag"); err != nil {
				return err
			}
			var v wire.ScriptView
			if err := a.call(cmd.Context(), "PUT", client.Path("scripts", args[0]), wire.ScriptSave{Definition: def, Body: body, Note: uNote, Base: cur.Latest}, &v); err != nil {
				return err
			}
			return a.show(v, func() { a.reportSave(cur, v) })
		},
	}
	update.Flags().StringVar(&uDef, "def", "", "tool definition JSON file")
	update.Flags().StringVar(&uBody, "body", "", "script body file")
	update.Flags().StringVar(&uNote, "note", "", "note for this version")
	update.Flags().StringArrayVar(&uAddTag, "add-tag", nil, "tag to add; a tag change is a new version (repeatable)")
	update.Flags().StringArrayVar(&uRmTag, "remove-tag", nil, "tag to remove (repeatable)")
	c.AddCommand(update)

	var eNote string
	edit := &cobra.Command{
		Use:   "edit NAME",
		Short: "Edit a script in $EDITOR and save a new version (terminal only)",
		Args:  nameArg(scriptNameRe, "script"),
		RunE: func(cmd *cobra.Command, args []string) error {
			var cur wire.ScriptView
			if err := a.call(cmd.Context(), "GET", client.Path("scripts", args[0]), nil, &cur); err != nil {
				return err
			}
			def, body, err := a.editLoop(cmd, cur.Version.Definition, cur.Version.Body, func(d spec.Definition, b string) error {
				if d.Name != args[0] {
					return fmt.Errorf("the name must stay %q", args[0])
				}
				return a.call(cmd.Context(), "POST", "/scripts/validate", wire.ScriptSave{Definition: d, Body: b}, nil)
			})
			if err != nil {
				return err
			}
			var v wire.ScriptView
			if err := a.call(cmd.Context(), "PUT", client.Path("scripts", args[0]), wire.ScriptSave{Definition: def, Body: body, Note: eNote, Base: cur.Latest}, &v); err != nil {
				return err
			}
			return a.show(v, func() { a.reportSave(cur, v) })
		},
	}
	edit.Flags().StringVar(&eNote, "note", "", "note for this version")
	c.AddCommand(edit)

	var rbTo int
	rollback := &cobra.Command{
		Use:   "rollback NAME",
		Short: "Make an earlier version current",
		Args:  nameArg(scriptNameRe, "script"),
		RunE: func(cmd *cobra.Command, args []string) error {
			if rbTo < 1 {
				return usagef("--to VERSION is required")
			}
			var v wire.ScriptView
			if err := a.call(cmd.Context(), "POST", client.Path("scripts", args[0], "rollback"), wire.RollbackRequest{Version: rbTo}, &v); err != nil {
				return err
			}
			return a.show(v, func() { fmt.Fprintf(a.Err, "%s now runs version %d\n", v.Name, v.Current) })
		},
	}
	rollback.Flags().IntVar(&rbTo, "to", 0, "version to make current")
	c.AddCommand(rollback)

	c.AddCommand(&cobra.Command{
		Use:   "delete NAME",
		Short: "Delete a script and all its versions",
		Args:  nameArg(scriptNameRe, "script"),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := a.call(cmd.Context(), "DELETE", client.Path("scripts", args[0]), nil, nil); err != nil {
				return err
			}
			fmt.Fprintf(a.Err, "deleted %s\n", args[0])
			return nil
		},
	})

	var vDef, vBody string
	validate := &cobra.Command{
		Use:   "validate",
		Short: "Check a definition and body locally (no server needed)",
		Args:  noArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if vDef == "" || vBody == "" {
				return usagef("--def FILE and --body FILE are required")
			}
			def, err := loadDef(vDef)
			if err != nil {
				return err
			}
			body, err := readFile(vBody)
			if err != nil {
				return err
			}
			if err := store.CheckScript(def, body); err != nil {
				return &ExitErr{Code: ExitError, Err: err}
			}
			fmt.Fprintf(a.Err, "%s is valid\n", def.Name)
			return nil
		},
	}
	validate.Flags().StringVar(&vDef, "def", "", "tool definition JSON file")
	validate.Flags().StringVar(&vBody, "body", "", "script body file")
	c.AddCommand(validate)

	c.AddCommand(&cobra.Command{
		Use:   "types",
		Short: "List script types and their default interpreters",
		Args:  noArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			var out []wire.ScriptType
			for _, t := range spec.Types() {
				out = append(out, wire.ScriptType{Type: t, Interpreter: spec.DefaultInterpreters[t]})
			}
			return a.show(out, func() {
				var rows [][]string
				for _, t := range out {
					in := strings.Join(t.Interpreter, " ")
					if t.Type == spec.TypeCustom {
						in = "(set interpreter in the definition)"
					}
					rows = append(rows, []string{t.Type, in})
				}
				a.table([]string{"TYPE", "DEFAULT INTERPRETER"}, rows)
			})
		},
	})

	var impDir string
	imp := &cobra.Command{
		Use:   "import",
		Short: "Create or update scripts from a folder (tools/<name>/tool.json and tools/<name>/script)",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if impDir == "" {
				return usagef("--dir DIR is required")
			}
			ents, err := os.ReadDir(filepath.Join(impDir, "tools"))
			if err != nil {
				return err
			}
			type item struct {
				def  spec.Definition
				body []byte
			}
			var items []item
			for _, e := range ents {
				if !e.IsDir() {
					continue
				}
				d, err := loadDef(filepath.Join(impDir, "tools", e.Name(), "tool.json"))
				if err != nil {
					return err
				}
				if d.Name != e.Name() {
					return fmt.Errorf("tools/%s/tool.json names %q; folder and name must match", e.Name(), d.Name)
				}
				body, err := readFile(filepath.Join(impDir, "tools", e.Name(), "script"))
				if err != nil {
					return err
				}
				if err := store.CheckScript(d, body); err != nil {
					return fmt.Errorf("%s: %w", d.Name, err)
				}
				items = append(items, item{d, body})
			}
			for _, it := range items {
				save := wire.ScriptSave{Definition: it.def, Body: string(it.body), Note: "import"}
				err := a.call(cmd.Context(), "PUT", client.Path("scripts", it.def.Name), save, nil)
				var ce *client.Error
				if errors.As(err, &ce) && ce.NotFound() {
					err = a.call(cmd.Context(), "POST", "/scripts", save, nil)
				}
				if err != nil {
					return fmt.Errorf("%s: %w", it.def.Name, err)
				}
				fmt.Fprintf(a.Err, "saved %s\n", it.def.Name)
			}
			return nil
		},
	}
	imp.Flags().StringVar(&impDir, "dir", "", "folder containing tools/")
	c.AddCommand(imp)

	var expDir string
	exp := &cobra.Command{
		Use:   "export",
		Short: "Write current scripts to a folder (tools/<name>/tool.json and tools/<name>/script)",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if expDir == "" {
				return usagef("--dir DIR is required")
			}
			var ss []wire.ScriptSummary
			if err := a.call(cmd.Context(), "GET", "/scripts", nil, &ss); err != nil {
				return err
			}
			for _, s := range ss {
				var v wire.ScriptView
				if err := a.call(cmd.Context(), "GET", client.Path("scripts", s.Name), nil, &v); err != nil {
					return err
				}
				dir := filepath.Join(expDir, "tools", s.Name)
				if err := os.MkdirAll(dir, 0o750); err != nil {
					return err
				}
				dj, _ := json.MarshalIndent(v.Version.Definition, "", "  ")
				if err := os.WriteFile(filepath.Join(dir, "tool.json"), append(dj, '\n'), 0o600); err != nil {
					return err
				}
				if err := os.WriteFile(filepath.Join(dir, "script"), []byte(v.Version.Body), 0o600); err != nil {
					return err
				}
			}
			fmt.Fprintf(a.Err, "exported %d scripts to %s\n", len(ss), expDir)
			return nil
		},
	}
	exp.Flags().StringVar(&expDir, "dir", "", "folder to write tools/ into")
	c.AddCommand(exp)
	return c
}

func (a *App) reportSave(before, after wire.ScriptView) {
	if after.Version.Version == before.Current {
		fmt.Fprintf(a.Err, "%s unchanged (version %d)\n", after.Name, after.Version.Version)
		return
	}
	fmt.Fprintf(a.Err, "saved %s version %d (live)\n", after.Name, after.Version.Version)
}

// scriptInput gathers a definition and body for create: from files, or
// from the editor on a template.
func (a *App) scriptInput(cmd *cobra.Command, name, typ, defFile, bodyFile string, tags []string) (spec.Definition, string, error) {
	addTags := func(d *spec.Definition) { d.Tags = spec.NormalizeTags(append(d.Tags, tags...)) }
	if defFile == "" && bodyFile == "" {
		if typ == "" {
			return spec.Definition{}, "", usagef("--type is required (one of %s)", strings.Join(spec.Types(), ", "))
		}
		def, body, ok := spec.Starter(name, typ)
		if !ok {
			return spec.Definition{}, "", usagef("unknown type %q (one of %s)", typ, strings.Join(spec.Types(), ", "))
		}
		addTags(&def)
		return a.editLoop(cmd, def, body, func(d spec.Definition, b string) error {
			if d.Name != name {
				return fmt.Errorf("the name must stay %q", name)
			}
			return a.call(cmd.Context(), "POST", "/scripts/validate", wire.ScriptSave{Definition: d, Body: b}, nil)
		})
	}
	if defFile == "" || bodyFile == "" {
		return spec.Definition{}, "", usagef("give both --def FILE and --body FILE, or neither to use the editor")
	}
	def, err := loadDef(defFile)
	if err != nil {
		return def, "", err
	}
	if def.Name != name {
		return def, "", usagef("definition name %q does not match %q", def.Name, name)
	}
	if typ != "" && def.Type != typ {
		return def, "", usagef("--type %s does not match the definition's type %s", typ, def.Type)
	}
	body, err := readFile(bodyFile)
	if err != nil {
		return def, "", err
	}
	addTags(&def)
	return def, string(body), nil
}

// hasAnyTag reports whether tags has any of want; no want matches all.
func hasAnyTag(tags, want []string) bool {
	return len(want) == 0 || spec.FirstTag(tags, want) != ""
}

// ownTags drops the automatic tags (script, builtin, writes, the type),
// which lists show in columns of their own.
func ownTags(tags []string) []string {
	var out []string
	for _, t := range tags {
		if !spec.AutoTag(t) {
			out = append(out, t)
		}
	}
	return out
}
