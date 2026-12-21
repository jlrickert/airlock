package web

import (
	"net/url"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/jlrickert/airlock/internal/sshkey"
)

func TestReadKV(t *testing.T) {
	text, mode := readKV(url.Values{"vars": {"A=1\nB=2\n"}}, "vars")
	if mode != "text" || text != "A=1\nB=2\n" {
		t.Fatalf("text mode: %q %q", text, mode)
	}
	rows := url.Values{"vars_mode": {"rows"}, "vars_key": {" A ", "", "B", "x=y"}, "vars_val": {"1", "", " 2 ", "z"}, "vars": {"IGNORED=1"}}
	text, mode = readKV(rows, "vars")
	if mode != "rows" || text != "A=1\nB=2\n=z\n" {
		t.Fatalf("rows mode: %q %q", text, mode)
	}
	if _, err := parsePairs("Variables", text); err == nil {
		t.Fatal("a name with = was taken")
	}

	v := newKV("vars", "A=1\n\nB=x=y\n", "rows")
	if v.Mode != "rows" || len(v.Rows) != 2 || v.Rows[1] != (kvRow{"B", "x=y"}) {
		t.Fatalf("view %+v", v)
	}
	s := newKV("secrets", "PW=hunter2\n", "text")
	if s.Rows[0].Val != "" || s.Text != "PW=\n" || !s.Secret {
		t.Fatalf("a secret field kept a value: %+v", s)
	}
}

func TestKVFieldBothModes(t *testing.T) {
	rm := setupRemote(t, true)
	rm.login(testPassword)
	rm.credential("key")
	hk, _ := sshkey.Generate("")
	pk, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(hk.Public))
	rm.connection("web-1", pk)

	w := rm.do(req{method: "GET", path: "/connections/web-1/settings"})
	expect(t, w, 200, `data-kv="vars"`, `name="vars_mode" value="text"`, `role="tablist"`, `aria-selected="true"`, `data-kv-panel="rows" hidden`,
		`name="roots_key" value="logs"`, `name="roots_val" value="/var/log"`)
	checkNoInline(t, "/connections/web-1/settings", w.Body.String())

	base := url.Values{"host": {"web-1.example.com"}, "port": {"22"}, "user": {"deploy"}, "credential": {"key"}, "runner_mode": {"kept"}}
	with := func(extra url.Values) url.Values {
		v := url.Values{}
		for k, x := range base {
			v[k] = x
		}
		for k, x := range extra {
			v[k] = x
		}
		return v
	}
	seeOther(t, rm.post("/connections/web-1", with(url.Values{"vars": {"APP=/srv\nMODE=prod"}, "roots": {"logs=/var/log"}})),
		"/connections/web-1/settings?notice=connection-saved")
	textVars := must(rm.st.GetConnection("web-1")).Vars
	seeOther(t, rm.post("/connections/web-1", with(url.Values{"vars_mode": {"rows"}, "vars_key": {"MODE", "APP", ""}, "vars_val": {"prod", "/srv", ""},
		"roots_mode": {"rows"}, "roots_key": {"logs"}, "roots_val": {"/var/log"}})), "/connections/web-1/settings?notice=connection-saved")
	c := must(rm.st.GetConnection("web-1"))
	if len(c.Vars) != 2 || c.Vars["APP"] != textVars["APP"] || c.Vars["MODE"] != textVars["MODE"] || c.Roots["logs"] != "/var/log" {
		t.Fatalf("rows saved %v %v, text saved %v", c.Vars, c.Roots, textVars)
	}
	// A refusal in rows mode comes back in rows mode, with the rows.
	w = rm.post("/connections/web-1", with(url.Values{"vars_mode": {"rows"}, "vars_key": {"", "B"}, "vars_val": {"orphan", "2"}}))
	expect(t, w, 422, "Variables, line 1", `name="vars_mode" value="rows"`, `name="vars_val" value="orphan"`, `data-kv-panel="text" hidden`)
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
