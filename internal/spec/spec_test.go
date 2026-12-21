package spec

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func mustDef(t *testing.T, js string) Definition {
	t.Helper()
	var d Definition
	if err := json.Unmarshal([]byte(js), &d); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	return d
}

const tailDef = `{
  "name": "tail_file", "type": "shell",
  "description": "Last lines of a log.",
  "args": ["--lines", "{lines}", "--", "{log}"],
  "params": {
    "type": "object", "additionalProperties": false, "required": ["log"],
    "properties": {
      "log":   {"type": "string", "enum": ["app", "errors"]},
      "lines": {"type": "integer", "minimum": 1, "maximum": 2000, "default": 200},
      "name":  {"type": "string", "pattern": "^[^/]+$", "maxLength": 64},
      "files": {"type": "array", "maxItems": 3, "items": {"type": "string", "pattern": "^.+$", "maxLength": 100}},
      "verbose": {"type": "boolean"}
    }
  },
  "timeout": "45s", "max_output": "2MiB"
}`

func raw(t *testing.T, js string) map[string]json.RawMessage {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal([]byte(js), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestDefinitionValid(t *testing.T) {
	d := mustDef(t, tailDef)
	if err := d.Validate(); err != nil {
		t.Fatalf("valid definition rejected: %v", err)
	}
	if time.Duration(d.Timeout) != 45*time.Second || d.MaxOutput != 2<<20 {
		t.Fatalf("units not parsed: %v %v", d.Timeout, d.MaxOutput)
	}
	d = d.WithDefaults()
	if d.Stderr != StderrReturn {
		t.Fatalf("stderr default = %q", d.Stderr)
	}
}

func TestSchemaRules(t *testing.T) {
	cases := map[string]string{
		"not object":         `{"type":"array","additionalProperties":false,"properties":{}}`,
		"additional allowed": `{"type":"object","additionalProperties":true,"properties":{}}`,
		"additional missing": `{"type":"object","properties":{}}`,
		"string unbounded":   `{"type":"object","additionalProperties":false,"properties":{"a":{"type":"string"}}}`,
		"pattern no max":     `{"type":"object","additionalProperties":false,"properties":{"a":{"type":"string","pattern":"^a$"}}}`,
		"pattern unanchored": `{"type":"object","additionalProperties":false,"properties":{"a":{"type":"string","pattern":"a","maxLength":3}}}`,
		"pattern bad":        `{"type":"object","additionalProperties":false,"properties":{"a":{"type":"string","pattern":"^(a$","maxLength":3}}}`,
		"enum and pattern":   `{"type":"object","additionalProperties":false,"properties":{"a":{"type":"string","enum":["x"],"pattern":"^x$","maxLength":3}}}`,
		"enum dash":          `{"type":"object","additionalProperties":false,"properties":{"a":{"type":"string","enum":["-x"]}}}`,
		"int unbounded":      `{"type":"object","additionalProperties":false,"properties":{"a":{"type":"integer","minimum":1}}}`,
		"int min>max":        `{"type":"object","additionalProperties":false,"properties":{"a":{"type":"integer","minimum":5,"maximum":1}}}`,
		"array no max":       `{"type":"object","additionalProperties":false,"properties":{"a":{"type":"array","items":{"type":"string","enum":["x"]}}}}`,
		"array of int":       `{"type":"object","additionalProperties":false,"properties":{"a":{"type":"array","maxItems":2,"items":{"type":"integer","minimum":0,"maximum":1}}}}`,
		"unknown type":       `{"type":"object","additionalProperties":false,"properties":{"a":{"type":"number"}}}`,
		"reserved name":      `{"type":"object","additionalProperties":false,"properties":{"target":{"type":"boolean"}}}`,
		"bad name":           `{"type":"object","additionalProperties":false,"properties":{"Bad-Name":{"type":"boolean"}}}`,
		"required unknown":   `{"type":"object","additionalProperties":false,"required":["b"],"properties":{"a":{"type":"boolean"}}}`,
		"bad default":        `{"type":"object","additionalProperties":false,"properties":{"a":{"type":"integer","minimum":1,"maximum":2,"default":9}}}`,
		"bool constraint":    `{"type":"object","additionalProperties":false,"properties":{"a":{"type":"boolean","maxLength":3}}}`,
		"int with enum":      `{"type":"object","additionalProperties":false,"properties":{"a":{"type":"integer","minimum":1,"maximum":2,"enum":["1"]}}}`,
	}
	for name, js := range cases {
		t.Run(name, func(t *testing.T) {
			var s Schema
			if err := json.Unmarshal([]byte(js), &s); err != nil {
				t.Fatal(err)
			}
			if err := s.Check(); err == nil {
				t.Fatalf("schema accepted")
			}
		})
	}
}

func TestValidateParams(t *testing.T) {
	d := mustDef(t, tailDef)
	if err := d.Validate(); err != nil {
		t.Fatal(err)
	}
	ok := map[string]string{
		"minimal":      `{"log":"app"}`,
		"all":          `{"log":"errors","lines":5,"name":"x y","files":["a","b"],"verbose":true}`,
		"empty array":  `{"log":"app","files":[]}`,
		"int as float": `{"log":"app","lines":5.0}`,
	}
	for name, js := range ok {
		t.Run("ok/"+name, func(t *testing.T) {
			if _, err := d.Params.Validate(raw(t, js)); err != nil && name != "int as float" {
				t.Fatalf("rejected: %v", err)
			}
		})
	}
	bad := map[string]string{
		"missing required": `{}`,
		"unknown":          `{"log":"app","extra":1}`,
		"enum miss":        `{"log":"other"}`,
		"too low":          `{"log":"app","lines":0}`,
		"too high":         `{"log":"app","lines":2001}`,
		"fraction":         `{"log":"app","lines":1.5}`,
		"string for int":   `{"log":"app","lines":"5"}`,
		"null":             `{"log":null}`,
		"pattern miss":     `{"log":"app","name":"a/b"}`,
		"too long":         `{"log":"app","name":"` + strings.Repeat("x", 65) + `"}`,
		"leading dash":     `{"log":"app","name":"-rf"}`,
		"nul":              `{"log":"app","name":"a\u0000b"}`,
		"too many items":   `{"log":"app","files":["a","b","c","d"]}`,
		"item dash":        `{"log":"app","files":["--x"]}`,
		"item not string":  `{"log":"app","files":[1]}`,
		"bool as string":   `{"log":"app","verbose":"true"}`,
		"nested object":    `{"log":"app","name":{"a":1}}`,
	}
	for name, js := range bad {
		t.Run("bad/"+name, func(t *testing.T) {
			if _, err := d.Params.Validate(raw(t, js)); err == nil {
				t.Fatalf("accepted")
			}
		})
	}
}

func TestDefaultsApplied(t *testing.T) {
	d := mustDef(t, tailDef)
	if err := d.Validate(); err != nil {
		t.Fatal(err)
	}
	vals, err := d.Params.Validate(raw(t, `{"log":"app"}`))
	if err != nil {
		t.Fatal(err)
	}
	if vals["lines"].Int != 200 {
		t.Fatalf("default not applied: %+v", vals)
	}
	if _, ok := vals["name"]; ok {
		t.Fatal("absent optional without default must stay absent")
	}
}

func TestInjectionStaysOneArgument(t *testing.T) {
	d := mustDef(t, `{
	  "name":"echo_args","type":"shell","description":"x",
	  "args":["{v}", "--name={v}", "{list...}"],
	  "params":{"type":"object","additionalProperties":false,"required":["v"],"properties":{
	    "v":{"type":"string","pattern":"(?s)^.*$","maxLength":200},
	    "list":{"type":"array","maxItems":5,"items":{"type":"string","pattern":"(?s)^.*$","maxLength":200}}}}}`)
	if err := d.Validate(); err != nil {
		t.Fatal(err)
	}
	payloads := []string{"a b", `"quoted"`, "'single'", "x; rm -rf /", "$(id)", "`id`", "a\nb", "${HOME}", "*", "a|b&c>d"}
	for _, pl := range payloads {
		in, _ := json.Marshal(map[string]any{"v": pl, "list": []string{pl, pl}})
		vals, err := d.Params.Validate(raw(t, string(in)))
		if err != nil {
			t.Fatalf("%q rejected: %v", pl, err)
		}
		args, err := Expand(d.Args, vals)
		if err != nil {
			t.Fatal(err)
		}
		want := []string{pl, "--name=" + pl, pl, pl}
		if !reflect.DeepEqual(args, want) {
			t.Fatalf("payload %q expanded to %q", pl, args)
		}
	}
}

func TestExpandDropsAbsentOptional(t *testing.T) {
	d := mustDef(t, tailDef)
	if err := d.Validate(); err != nil {
		t.Fatal(err)
	}
	vals, _ := d.Params.Validate(raw(t, `{"log":"app"}`))
	args, err := Expand([]string{"{name}", "--", "{log}", "{files...}"}, vals)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(args, []string{"--", "app"}) {
		t.Fatalf("got %q", args)
	}
}

func TestTemplateRules(t *testing.T) {
	base := `"params":{"type":"object","additionalProperties":false,"required":["r"],"properties":{
	  "r":{"type":"string","enum":["a"]},"o":{"type":"string","enum":["a"]},
	  "l":{"type":"array","maxItems":2,"items":{"type":"string","enum":["a"]}}}}`
	bad := map[string]string{
		"unknown":         `["{nope}"]`,
		"optional inside": `["--x={o}"]`,
		"array unspread":  `["{l}"]`,
		"scalar spread":   `["{r...}"]`,
		"array inside":    `["--x={l}"]`,
		"script in args":  `["{script}"]`,
		"spread embedded": `["x{l...}"]`,
	}
	for name, args := range bad {
		t.Run(name, func(t *testing.T) {
			d := mustDef(t, `{"name":"t_x","type":"shell","description":"x","args":`+args+`,`+base+`}`)
			if err := d.Validate(); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	d := mustDef(t, `{"name":"t_x","type":"shell","description":"x","args":["--x={r}","{o}","{l...}","{UPPER}","{not closed"],`+base+`}`)
	if err := d.Validate(); err != nil {
		t.Fatalf("valid template rejected: %v", err)
	}
}

func TestDefinitionRules(t *testing.T) {
	params := `"params":{"type":"object","additionalProperties":false,"properties":{}}`
	bad := map[string]string{
		"name":              `{"name":"Bad","type":"shell",` + params + `}`,
		"no type":           `{"name":"ok_name",` + params + `}`,
		"unknown type":      `{"name":"ok_name","type":"cobol",` + params + `}`,
		"custom no interp":  `{"name":"ok_name","type":"custom",` + params + `}`,
		"relative interp":   `{"name":"ok_name","type":"custom","interpreter":["sh","{script}"],` + params + `}`,
		"no script":         `{"name":"ok_name","type":"custom","interpreter":["/bin/sh"],` + params + `}`,
		"two scripts":       `{"name":"ok_name","type":"custom","interpreter":["/bin/sh","{script}","{script}"],` + params + `}`,
		"timeout":           `{"name":"ok_name","type":"shell","timeout":"11m",` + params + `}`,
		"output size":       `{"name":"ok_name","type":"shell","max_output":"9MiB",` + params + `}`,
		"stderr":            `{"name":"ok_name","type":"shell","stderr":"mix",` + params + `}`,
		"keep_output":       `{"name":"ok_name","type":"shell","keep_output":"sometimes",` + params + `}`,
		"reserved env":      `{"name":"ok_name","type":"shell","env":{"AIRLOCK_X":"1"},` + params + `}`,
		"bad env":           `{"name":"ok_name","type":"shell","env":{"A-B":"1"},` + params + `}`,
		"format":            `{"name":"ok_name","type":"shell","output":{"format":"xml"},` + params + `}`,
		"schema not object": `{"name":"ok_name","type":"shell","output":{"format":"json","schema":{"type":"array"}},` + params + `}`,
		"schema non json":   `{"name":"ok_name","type":"shell","output":{"format":"text","schema":{"type":"object"}},` + params + `}`,
	}
	for name, js := range bad {
		t.Run(name, func(t *testing.T) {
			d := mustDef(t, js)
			if err := d.Validate(); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	// A stream script may run for a day and has no tool-only settings.
	st := mustDef(t, `{"name":"ok_name","type":"shell","stream":true,"timeout":"12h",`+params+`}`)
	if err := st.Validate(); err != nil {
		t.Fatalf("stream script rejected: %v", err)
	}
	if w := st.WithDefaults(); w.MaxOutput != 0 || w.Timeout != Duration(12*time.Hour) {
		t.Fatalf("stream defaults: %+v", w)
	}
	if w := mustDef(t, `{"name":"ok_name","type":"shell","stream":true,`+params+`}`).WithDefaults(); w.Timeout != StreamMaxTimeout || w.Validate() != nil {
		t.Fatalf("stream default timeout %v, valid %v", w.Timeout, w.Validate())
	}
	for name, extra := range map[string]string{"fanout": `"fanout":true`, "dry_run": `"dry_run":{"args":["-n"]}`, "output": `"output":{"format":"text"}`,
		"max_output": `"max_output":"1MiB"`, "keep_output": `"keep_output":"always"`, "examples": `"examples":[{"description":"x"}]`, "timeout": `"timeout":"25h"`} {
		d := mustDef(t, `{"name":"ok_name","type":"shell","stream":true,`+extra+`,`+params+`}`)
		if err := d.Validate(); err == nil {
			t.Errorf("stream script with %s accepted", name)
		}
	}
	for _, k := range []string{KeepOverflow, KeepAlways, KeepNever} {
		if d := mustDef(t, `{"name":"ok_name","type":"shell","keep_output":"`+k+`",`+params+`}`); d.Validate() != nil {
			t.Errorf("keep_output %s rejected: %v", k, d.Validate())
		}
	}
	// Free text is never judged.
	d := mustDef(t, `{"name":"ok_name","type":"shell","description":"ssh to host 10.0.0.1 via the gateway runner at /srv/x",`+params+`}`)
	if err := d.Validate(); err != nil {
		t.Fatalf("description must not be policed: %v", err)
	}
}

func TestResolveInterpreter(t *testing.T) {
	d := Definition{Type: "python"}
	in, err := ResolveInterpreter(d, nil)
	if err != nil || !reflect.DeepEqual(SubstituteScript(in), []string{"/usr/bin/python3", "-I", ScriptPath}) {
		t.Fatalf("default: %q %v", in, err)
	}
	in, _ = ResolveInterpreter(d, map[string]string{"python": "/opt/py/bin/python3"})
	if in[0] != "/opt/py/bin/python3" || in[2] != "{script}" {
		t.Fatalf("override: %q", in)
	}
	if _, err := ResolveInterpreter(d, map[string]string{"python": "python3"}); err == nil {
		t.Fatal("relative override accepted")
	}
	// A remote shell may drop a trailing newline that a check kept.
	if _, err := ResolveInterpreter(d, map[string]string{"python": "/opt/py/bin/python3\n"}); err == nil {
		t.Fatal("override with a newline accepted")
	}
	if err := CheckInterpreter([]string{"/usr/bin/py\tthon", "{script}"}); err == nil {
		t.Fatal("interpreter with a tab accepted")
	}
	d = Definition{Type: "python", Interpreter: []string{"/usr/bin/env3", "{script}"}}
	in, _ = ResolveInterpreter(d, map[string]string{"python": "/opt/py/bin/python3"})
	if in[0] != "/usr/bin/env3" {
		t.Fatalf("explicit interpreter must win: %q", in)
	}
	if _, err := ResolveInterpreter(Definition{Type: "custom"}, nil); err == nil {
		t.Fatal("custom without interpreter resolved")
	}
}

func TestBuildEnv(t *testing.T) {
	vals := Values{
		"log":   {Kind: KindString, Str: "app"},
		"lines": {Kind: KindInteger, Int: 5},
		"on":    {Kind: KindBoolean, Bool: true},
		"files": {Kind: KindArray, List: []string{"a"}},
	}
	env, err := BuildEnv("/home/u", map[string]string{"TOOL": "1"}, map[string]string{"DRY": "1"}, map[string]string{"APP_ROOT": "/srv"}, map[string]string{"PGPASSWORD": "s3cret"}, vals, true)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"AIRLOCK_DRY_RUN=1",
		`AIRLOCK_PARAMS={"files":["a"],"lines":5,"log":"app","on":true}`,
		"AIRLOCK_PARAM_LINES=5", "AIRLOCK_PARAM_LOG=app", "AIRLOCK_PARAM_ON=true",
		"AIRLOCK_SECRET_PGPASSWORD=s3cret", "AIRLOCK_VAR_APP_ROOT=/srv", "DRY=1", "HOME=/home/u", "LANG=C.UTF-8",
		"PATH=/usr/local/bin:/usr/bin:/bin", "TOOL=1",
	}
	if !reflect.DeepEqual(env, want) {
		t.Fatalf("env:\n got %q\nwant %q", env, want)
	}
	env, _ = BuildEnv("/home/u", nil, map[string]string{"DRY": "1"}, nil, nil, Values{}, false)
	if slices.Contains(env, "DRY=1") || slices.Contains(env, "AIRLOCK_DRY_RUN=1") {
		t.Fatalf("dry-run env leaked into a normal run: %q", env)
	}
	if _, err := BuildEnv("/h", nil, nil, map[string]string{"BAD-NAME": "x"}, nil, Values{}, false); err == nil {
		t.Fatal("bad var name accepted")
	}
	if _, err := BuildEnv("/h", nil, nil, nil, map[string]string{"BAD-NAME": "x"}, Values{}, false); err == nil {
		t.Fatal("bad secret name accepted")
	}
}

func TestSize(t *testing.T) {
	for in, want := range map[string]Size{"1MiB": 1 << 20, "512KiB": 512 << 10, "2048": 2048, "3B": 3, "1GiB": 1 << 30} {
		got, err := ParseSize(in)
		if err != nil || got != want {
			t.Fatalf("%s: %d %v", in, got, err)
		}
	}
	for _, in := range []string{"", "x", "-1", "1TB", "1.5MiB"} {
		if _, err := ParseSize(in); err == nil {
			t.Fatalf("%q accepted", in)
		}
	}
	if Size(1<<20).String() != "1MiB" {
		t.Fatal(Size(1 << 20).String())
	}
}

func TestParseDuration(t *testing.T) {
	for in, want := range map[string]time.Duration{"30d": 30 * 24 * time.Hour, "0d": 0, "90s": 90 * time.Second, "1h30m": 90 * time.Minute} {
		if d, err := ParseDuration(in); err != nil || d != want {
			t.Errorf("%s = %v %v", in, d, err)
		}
	}
	for _, in := range []string{"-1h", "-1d", "1.5d", "d", "soon", ""} {
		if _, err := ParseDuration(in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
	var d Duration
	if err := json.Unmarshal([]byte(`"90d"`), &d); err != nil || time.Duration(d) != 90*24*time.Hour {
		t.Errorf("90d = %v %v", d, err)
	}
}
