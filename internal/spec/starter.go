package spec

// starterBodies are the first lines of a new script, by type.
var starterBodies = map[string]string{
	"shell":    "#!/bin/sh\nset -eu\n# Parameters arrive as arguments (see args) and in AIRLOCK_PARAM_* variables.\n",
	"bash":     "#!/bin/bash\nset -euo pipefail\n# Parameters arrive as arguments (see args) and in AIRLOCK_PARAM_* variables.\n",
	"python":   "import json, os, sys\n\nparams = json.loads(os.environ.get(\"AIRLOCK_PARAMS\", \"{}\"))\n",
	"node":     "const params = JSON.parse(process.env.AIRLOCK_PARAMS || \"{}\");\n",
	"perl":     "use strict;\nuse warnings;\n",
	"ruby":     "require \"json\"\nparams = JSON.parse(ENV.fetch(\"AIRLOCK_PARAMS\", \"{}\"))\n",
	"php":      "<?php\n$params = json_decode(getenv(\"AIRLOCK_PARAMS\") ?: \"{}\", true);\n",
	TypeCustom: "",
}

// Starter is a new script's definition and body for a type, ready to be
// filled in. ok is false for an unknown type.
func Starter(name, typ string) (def Definition, body string, ok bool) {
	body, ok = starterBodies[typ]
	if !ok {
		return Definition{}, "", false
	}
	f := false
	def = Definition{Name: name, Type: typ, Description: "Describe what this tool does and when to use it.",
		Params: Schema{Type: "object", AdditionalProperties: &f, Properties: map[string]*Property{}},
		Output: &Output{Format: FormatText, Description: "Describe the output."}}
	if typ == TypeCustom {
		def.Interpreter = []string{"/usr/local/bin/CHANGE-ME", "{script}"}
	}
	return def, body, true
}
