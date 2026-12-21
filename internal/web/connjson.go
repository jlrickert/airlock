package web

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/jlrickert/airlock/internal/store"
)

// connJSON is what the JSON tab edits: a connection in the import format,
// less what is not edited as text. Every field is written, empty or not,
// so the text shows what can be set.
type connJSON struct {
	Description  string                   `json:"description"`
	Host         string                   `json:"host"`
	Port         int                      `json:"port"`
	User         string                   `json:"user"`
	Credential   string                   `json:"credential"`
	RunnerMode   string                   `json:"runner_mode"`
	Tags         []string                 `json:"tags"`
	Roots        map[string]string        `json:"roots"`
	Vars         map[string]string        `json:"vars"`
	Interpreters map[string]string        `json:"interpreters"`
	Rewrite      []store.Rewrite          `json:"rewrite"`
	TunnelPorts  []int                    `json:"tunnel_ports"`
	Services     map[string]store.Service `json:"services"`
	AllowShell   bool                     `json:"allow_shell"`
}

// notInJSON are connection fields the JSON tab leaves out, and why.
var notInJSON = map[string]string{
	"name":     "the name cannot be changed",
	"host_key": "the host key changes only by reading it again, on the Overview",
	"secrets":  "secrets are set in the Secrets section, never as text",
	"arch":     "the architecture is learned by a test",
	"created":  "airlock keeps the times",
	"updated":  "airlock keeps the times",
}

func jsonOf(c store.Connection) string {
	j := connJSON{Description: c.Description, Host: c.Host, Port: c.Port, User: c.User, Credential: c.Credential,
		RunnerMode: c.RunnerMode, Tags: c.Tags, Roots: c.Roots, Vars: c.Vars, Interpreters: c.Interpreters,
		Rewrite: c.Rewrite, TunnelPorts: c.TunnelPorts, Services: c.Services, AllowShell: c.AllowShell}
	if j.Tags == nil {
		j.Tags = []string{}
	}
	for _, m := range []*map[string]string{&j.Roots, &j.Vars, &j.Interpreters} {
		if *m == nil {
			*m = map[string]string{}
		}
	}
	if j.Rewrite == nil {
		j.Rewrite = []store.Rewrite{}
	}
	if j.TunnelPorts == nil {
		j.TunnelPorts = []int{}
	}
	if j.Services == nil {
		j.Services = map[string]store.Service{}
	}
	b, _ := json.MarshalIndent(j, "", "  ")
	return string(b) + "\n"
}

// readConnJSON reads the JSON tab's text onto the stored connection.
// Problems are what the text gets wrong; the store checks the rest.
func readConnJSON(stored store.Connection, text string) (store.Connection, []string) {
	var keys map[string]json.RawMessage
	if err := json.Unmarshal([]byte(text), &keys); err != nil {
		return stored, []string{jsonProblem(text, err)}
	}
	var problems []string
	for _, k := range slices.Sorted(maps.Keys(keys)) {
		if why, ok := notInJSON[k]; ok {
			problems = append(problems, fmt.Sprintf("Leave out %q: %s.", k, why))
		}
	}
	if problems != nil {
		return stored, problems
	}
	var j connJSON
	dec := json.NewDecoder(strings.NewReader(text))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&j); err != nil {
		return stored, []string{jsonProblem(text, err)}
	}
	if dec.More() {
		return stored, []string{"The text holds more than one JSON object."}
	}
	c := stored
	c.Description, c.Host, c.Port, c.User, c.Credential = j.Description, j.Host, j.Port, j.User, j.Credential
	c.RunnerMode, c.Tags, c.Roots, c.Vars, c.Interpreters = j.RunnerMode, j.Tags, j.Roots, j.Vars, j.Interpreters
	c.Rewrite, c.TunnelPorts, c.Services, c.AllowShell = j.Rewrite, j.TunnelPorts, j.Services, j.AllowShell
	return c, nil
}

// jsonProblem words a decoding error, with the line it is on.
func jsonProblem(text string, err error) string {
	var syn *json.SyntaxError
	var typ *json.UnmarshalTypeError
	switch {
	case errors.As(err, &syn):
		return fmt.Sprintf("Line %d: %s.", lineAt(text, syn.Offset), strings.TrimPrefix(syn.Error(), "invalid character "))
	case errors.As(err, &typ):
		return fmt.Sprintf("Line %d: %s must be %s, not %s.", lineAt(text, typ.Offset), typ.Field, kindName(typ.Type.Kind().String()), typ.Value)
	case strings.HasPrefix(err.Error(), "json: unknown field "):
		return "There is no field " + strings.TrimPrefix(err.Error(), "json: unknown field ") + "."
	}
	return upperFirst(strings.TrimPrefix(err.Error(), "json: ")) + "."
}

func kindName(k string) string {
	switch k {
	case "int", "int64":
		return "a number"
	case "string":
		return "text in quotes"
	case "bool":
		return "true or false"
	case "slice":
		return "a list [...]"
	case "map", "struct":
		return "an object {...}"
	}
	return k
}

func lineAt(text string, offset int64) int {
	if offset > int64(len(text)) {
		offset = int64(len(text))
	}
	return bytes.Count([]byte(text[:offset]), []byte("\n")) + 1
}

// checkConnJSON is the JSON tab's live check: the text's problems, then
// the store's, with nothing saved.
func (s *Server) checkConnJSON(w http.ResponseWriter, r *http.Request) {
	c, err := s.cfg.Owner.Store.GetConnection(r.PathValue("name"))
	if err != nil {
		s.storeError(w, r, err)
		return
	}
	in, problems := readConnJSON(c, r.PostFormValue("json"))
	if problems == nil {
		if err := s.cfg.Owner.Store.CheckConnection(in); err != nil {
			msg, _, ok := userError(err)
			if !ok {
				s.fail(w, r, err)
				return
			}
			problems = []string{upperFirst(msg) + "."}
		}
	}
	s.renderFragment(w, "connection", "check", problems, http.StatusOK)
}

// saveConnJSON saves the JSON tab through the same rules as the form.
func (s *Server) saveConnJSON(w http.ResponseWriter, r *http.Request) {
	d, ok := s.loadConnection(w, r)
	if !ok {
		return
	}
	text := r.PostFormValue("json")
	refuse := func(problems []string) {
		d.JSON, d.JSONProblems = text, problems
		s.showConnection(w, r, d, http.StatusUnprocessableEntity)
	}
	in, problems := readConnJSON(d.Conn, text)
	if problems != nil {
		refuse(problems)
		return
	}
	if in.AllowShell && !d.Conn.AllowShell && !s.freshFor(w, r) {
		return
	}
	_, err := s.cfg.Owner.UpdateConnection(who(r), d.Conn.Name, func(c *store.Connection) error {
		host := c.HostKey
		*c = in
		c.Name, c.HostKey = d.Conn.Name, host
		return nil
	})
	if err != nil {
		msg, _, ok := userError(err)
		if !ok {
			s.fail(w, r, err)
			return
		}
		refuse([]string{upperFirst(msg) + "."})
		return
	}
	redirectNotice(w, r, connSettingsTabs.url(d.Conn.Name, "json"), "connection-saved")
}
