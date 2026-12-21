package web

import (
	"context"
	"fmt"
	"maps"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/jlrickert/airlock/internal/owner"
	"github.com/jlrickert/airlock/internal/spec"
	"github.com/jlrickert/airlock/internal/store"
)

type credChoice struct {
	Name, Kind string
}

// connForm is the connection form as the owner filled it in, so a refused
// form comes back as it was sent.
type connForm struct {
	New                                             bool
	Name, Description, Host, Port, User, Credential string
	RunnerMode                                      string
	Vars, Roots, Interpreters                       string
	TunnelPorts, Services                           string
	// Tags are the ticked tags; NewTags is the new-tags field as sent.
	Tags    []string
	NewTags string
	// TagPick is the tag field, filled by fillChoices.
	TagPick     tagPick
	AllowShell  bool
	Credentials []credChoice
	Types       []string
	// HostKey is a fetched key waiting for the owner's confirmation, read
	// from HostKeyFor (host:port). Expected is the fingerprint the owner
	// gave to check it against instead.
	HostKey, HostKeyFor, Fingerprint, Expected string
	Problems                                   []string
	// Modes are the kvfields' modes as sent: "rows" or "text".
	Modes map[string]string
}

// CredentialOptions are the credentials to choose from, each named with
// its kind.
func (f connForm) CredentialOptions() []option {
	out := make([]option, len(f.Credentials))
	for i, c := range f.Credentials {
		kind := "password"
		switch c.Kind {
		case store.CredentialSSHKey:
			kind = "key"
		case store.CredentialSSHCA:
			kind = "certificates"
		}
		out[i] = option{Value: c.Name, Label: c.Name + " (" + kind + ")"}
	}
	return out
}

// RunnerChoices are the runner modes to choose from; withDefault adds
// airlock's own default first, for the defaults of new connections.
func (f connForm) RunnerChoices(withDefault bool) []option {
	var out []option
	if withDefault {
		out = append(out, option{Value: "", Label: "airlock's default", Small: "kept"})
	}
	return append(out,
		option{Value: "kept", Label: "Kept", Help: Help{Label: "About kept", Text: "airlock-runner stays at `~/.airlock/airlock-runner`, is checked by hash on every call, and is replaced when it differs."}},
		option{Value: "ephemeral", Label: "Ephemeral", Help: Help{Label: "About ephemeral", Text: "The runner is uploaded for each call and deletes itself before it runs anything."}},
		option{Value: "none", Label: "None", Hint: "Built-ins are not offered.", Help: Help{Label: "About none", Text: "Nothing is installed. Scripts run through the server's shell, which needs `env`, `base64`, `timeout`, `readlink` and `find`."}})
}

// KV is the kvfield for one of the form's lists.
func (f connForm) KV(name string) kvView {
	text := map[string]string{"vars": f.Vars, "roots": f.Roots, "interpreters": f.Interpreters}[name]
	v := newKV(name, text, f.Modes[name])
	if name == "interpreters" {
		v.Extra = "Types: " + strings.Join(f.Types, ", ") + "."
	}
	return v
}

func formOf(c store.Connection) connForm {
	return connForm{Name: c.Name, Description: c.Description, Host: c.Host, Port: strconv.Itoa(c.Port), User: c.User,
		Credential: c.Credential, RunnerMode: c.RunnerMode, Tags: c.Tags, Vars: formatPairs(c.Vars),
		Roots: formatPairs(c.Roots), Interpreters: formatPairs(c.Interpreters), TunnelPorts: formatPorts(c.TunnelPorts),
		Services: formatServices(c.Services), AllowShell: c.AllowShell}
}

// parsePairs reads one name=value pair per line. Blank lines are skipped;
// a line without = or a name given twice is a mistake.
func parsePairs(label, text string) (map[string]string, error) {
	var m map[string]string
	for i, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if !ok || k == "" {
			return nil, fmt.Errorf("%s, line %d: write it as name=value", label, i+1)
		}
		if m == nil {
			m = map[string]string{}
		}
		if _, dup := m[k]; dup {
			return nil, fmt.Errorf("%s: %s is given twice", label, k)
		}
		m[k] = v
	}
	return m, nil
}

// formatPairs writes m the way parsePairs reads it, sorted by name.
func formatPairs(m map[string]string) string {
	var b strings.Builder
	for _, k := range slices.Sorted(maps.Keys(m)) {
		b.WriteString(k + "=" + m[k] + "\n")
	}
	return b.String()
}

func formatPorts(ports []int) string {
	out := make([]string, len(ports))
	for i, p := range ports {
		out[i] = strconv.Itoa(p)
	}
	return strings.Join(out, " ")
}

// parsePorts reads ports separated by spaces or commas.
func parsePorts(text string) ([]int, error) {
	var out []int
	for _, f := range strings.FieldsFunc(text, func(r rune) bool { return r == ',' || unicode.IsSpace(r) }) {
		n, err := strconv.Atoi(f)
		if err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("tunnel port %q is not a number from 1 to 65535", f)
		}
		out = append(out, n)
	}
	return out, nil
}

// fillChoices lists the credentials and script types.
func (s *Server) fillChoices(f *connForm) error {
	cs, err := s.cfg.Owner.Store.ListCredentials()
	if err != nil {
		return err
	}
	f.Credentials = nil
	for _, c := range cs {
		f.Credentials = append(f.Credentials, credChoice{Name: c.Name, Kind: c.Kind})
	}
	f.Types = slices.DeleteFunc(spec.Types(), func(t string) bool { return t == "custom" })
	inUse, err := s.connectionTags()
	if err != nil {
		return err
	}
	f.TagPick = makeTagPick("conn", inUse, f.Tags, f.NewTags, "")
	return nil
}

// connFromForm reads the form into a connection. Problems are what cannot
// even be read; the store checks the rest.
func connFromForm(r *http.Request) (store.Connection, connForm, []string) {
	_ = r.ParseForm()
	get := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	f := connForm{Name: get("name"), Description: get("description"), Host: get("host"), Port: get("port"),
		User: get("user"), Credential: get("credential"), RunnerMode: get("runner_mode"),
		TunnelPorts: r.PostFormValue("tunnel_ports"), Services: r.PostFormValue("services"), Modes: map[string]string{},
		HostKey: get("host_key"), HostKeyFor: get("host_key_for"), Expected: get("expected"),
		AllowShell: r.PostFormValue("allow_shell") != ""}
	f.Vars, f.Modes["vars"] = readKV(r.PostForm, "vars")
	f.Roots, f.Modes["roots"] = readKV(r.PostForm, "roots")
	f.Interpreters, f.Modes["interpreters"] = readKV(r.PostForm, "interpreters")
	f.Tags, f.NewTags = readTags(r.PostForm)
	c := store.Connection{Name: f.Name, Description: f.Description, Host: f.Host, User: f.User, Credential: f.Credential,
		RunnerMode: f.RunnerMode, AllowShell: f.AllowShell, Tags: f.Tags}
	var problems []string
	c.Port = 22
	if f.Port != "" {
		n, err := strconv.Atoi(f.Port)
		if err != nil {
			problems = append(problems, "The port is a number from 1 to 65535.")
		}
		c.Port = n
	}
	for _, p := range []struct {
		label, text string
		to          *map[string]string
	}{
		{"Variables", f.Vars, &c.Vars},
		{"Roots", f.Roots, &c.Roots}, {"Interpreters", f.Interpreters, &c.Interpreters},
	} {
		m, err := parsePairs(p.label, p.text)
		if err != nil {
			problems = append(problems, err.Error()+".")
		}
		*p.to = m
	}
	ports, err := parsePorts(f.TunnelPorts)
	if err != nil {
		problems = append(problems, "The "+err.Error()+".")
	}
	c.TunnelPorts = ports
	if c.Services, err = parseServices(f.Services); err != nil {
		problems = append(problems, err.Error()+".")
	}
	return c, f, problems
}

// readHostKey fetches a server's host key, in authorized_keys form, with
// its fingerprint.
func (s *Server) readHostKey(ctx context.Context, host string, port int) (key, fingerprint string, err error) {
	hk, err := s.cfg.Owner.HostKey(ctx, host, port)
	return hk.HostKey, hk.Fingerprint, err
}

func (s *Server) renderNewConnection(w http.ResponseWriter, r *http.Request, f connForm, code int) {
	f.New = true
	if f.RunnerMode == "" {
		f.RunnerMode = store.RunnerKept
	}
	if err := s.fillChoices(&f); err != nil {
		s.fail(w, r, err)
		return
	}
	if f.HostKey != "" && f.Fingerprint == "" {
		f.Fingerprint = owner.Fingerprint(f.HostKey)
	}
	s.show(w, r, "connection", "New connection", "/connections", connData{Form: f}, code)
}

// newConnectionPage starts the form from the owner's defaults (Settings).
func (s *Server) newConnectionPage(w http.ResponseWriter, r *http.Request) {
	f := defaultsForm(s.cfg.Owner.Store.Settings().NewConnection)
	if f.Port == "" {
		f.Port = "22"
	}
	if f.Credential != "" {
		if _, err := s.cfg.Owner.Store.GetCredential(f.Credential); err != nil {
			f.Credential = ""
		}
	}
	s.renderNewConnection(w, r, f, http.StatusOK)
}

// createConnection runs in two steps. The first reads the server's host key
// and shows its fingerprint; the second, with that key in the form, saves
// the connection pinned to it. A fingerprint given up front, checked out of
// band, saves in one step when it matches.
func (s *Server) createConnection(w http.ResponseWriter, r *http.Request) {
	c, f, problems := connFromForm(r)
	if c.AllowShell && !s.freshFor(w, r) {
		return
	}
	if !store.NameRe.MatchString(c.Name) {
		problems = append(problems, "A name is lowercase letters, digits, - and _, starting with a letter.")
	}
	if problems != nil {
		f.Problems = problems
		s.renderNewConnection(w, r, f, http.StatusUnprocessableEntity)
		return
	}
	if _, err := s.cfg.Owner.Store.GetConnection(c.Name); err == nil {
		f.Problems = []string{fmt.Sprintf("There is already a connection named %s.", c.Name)}
		s.renderNewConnection(w, r, f, http.StatusConflict)
		return
	}
	hostFor := net.JoinHostPort(c.Host, strconv.Itoa(c.Port))
	if f.HostKey == "" || f.HostKeyFor != hostFor {
		key, fp, err := s.readHostKey(r.Context(), c.Host, c.Port)
		if err != nil {
			f.HostKey, f.HostKeyFor = "", ""
			f.Problems = []string{upperFirst(err.Error()) + "."}
			s.renderNewConnection(w, r, f, http.StatusBadGateway)
			return
		}
		f.HostKey, f.HostKeyFor, f.Fingerprint = key, hostFor, fp
		if f.Expected == "" {
			// Ask the owner to compare the fingerprint before pinning it.
			s.renderNewConnection(w, r, f, http.StatusOK)
			return
		}
		if !owner.SameFingerprint(f.Expected, fp) {
			f.HostKey, f.HostKeyFor = "", ""
			f.Problems = []string{fmt.Sprintf("%s presents host key %s, not the %s you gave. Nothing was saved.", hostFor, fp, strings.TrimSpace(f.Expected))}
			s.renderNewConnection(w, r, f, http.StatusUnprocessableEntity)
			return
		}
	}
	c.HostKey = f.HostKey
	if _, err := s.cfg.Owner.CreateConnection(who(r), c); err != nil {
		problems, code, ok := refusal(err, "connection", c.Name)
		if !ok {
			s.fail(w, r, err)
			return
		}
		f.Problems = problems
		s.renderNewConnection(w, r, f, code)
		return
	}
	redirectNotice(w, r, connTabs.url(c.Name, "overview"), "connection-saved")
}
