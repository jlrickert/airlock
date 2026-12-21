package store

// ToolInfo is one tool a token may call and where, for the owner's views
// (the CLI's token show, the GUI's token and script pages). The gateway
// builds it with the same code that builds an agent's tool list.
type ToolInfo struct {
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Builtin     bool     `json:"builtin,omitempty"`
	Writes      bool     `json:"writes,omitempty"`
	Tags        []string `json:"tags,omitempty"`
	// Reason is why the token may call it (all, name or tag:T; shell for
	// run_command), or denied:name or denied:tag:T for a tool deny removed.
	Reason  string   `json:"reason"`
	Targets []string `json:"targets"`
}
