package sshtransport

import (
	"errors"
	"strings"
	"testing"

	"github.com/jlrickert/airlock/internal/protocol"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/transport"
	"github.com/jlrickert/airlock/internal/vault"
)

const secretCanary = "pg-canary-7Qx2"

func (f *fixture) setSecret(name, value string) {
	f.t.Helper()
	k, err := f.tr.cfg.Vault.Keyring()
	if err != nil {
		f.t.Fatal(err)
	}
	if f.conn, err = f.st.SetConnectionSecret(f.conn.Name, name, []byte(value), k); err != nil {
		f.t.Fatal(err)
	}
}

func TestSecretsReachScriptRedacted(t *testing.T) {
	needShellTools(t)
	f := setup(t, store.RunnerNone)
	f.setSecret("PGPASSWORD", secretCanary)
	f.setSecret("PIN", "ab1") // too short to redact
	body := `echo "pw=$AIRLOCK_SECRET_PGPASSWORD pin=$AIRLOCK_SECRET_PIN"
[ "$AIRLOCK_SECRET_PGPASSWORD" = "` + secretCanary + `" ] && echo match
echo "stderr $AIRLOCK_SECRET_PGPASSWORD" >&2
`
	resp, err := f.runShell(shellDef(t, nil), body, map[string]any{"msg": "x"})
	if err != nil {
		t.Fatal(err)
	}
	if want := "pw=[redacted] pin=ab1\nmatch\n"; resp.Stdout != want {
		t.Errorf("stdout %q, want %q", resp.Stdout, want)
	}
	if resp.Stderr != "stderr [redacted]\n" {
		t.Errorf("stderr %q", resp.Stderr)
	}

	// A caller's own secrets are ignored: only the store's go out.
	ctxReq := protocol.Request{Secrets: map[string]string{"PGPASSWORD": "forged"}}
	req, _, err := f.tr.withSecrets(f.conn, ctxReq)
	if err != nil || req.Secrets["PGPASSWORD"] != secretCanary {
		t.Fatalf("secrets %v, %v", req.Secrets, err)
	}

	// A sealed vault fails the call, as it does for the credential.
	f.tr.cfg.Vault.Set(nil)
	if _, err := f.runShell(shellDef(t, nil), "true\n", map[string]any{"msg": "x"}); !errors.Is(err, vault.ErrSealed) {
		t.Fatalf("sealed vault: %v", err)
	}
}

func TestStreamSecretsRedactStderrOnly(t *testing.T) {
	needShellTools(t)
	f := setup(t, store.RunnerNone)
	f.setSecret("PGPASSWORD", secretCanary)
	s, err := f.openStream("x", `cat >/dev/null; printf '%s' "$AIRLOCK_SECRET_PGPASSWORD"; echo "bad $AIRLOCK_SECRET_PGPASSWORD" >&2; exit 0`)
	if err != nil {
		t.Fatal(err)
	}
	got, err := pump(s, nil)
	if err != nil {
		t.Fatal(err)
	}
	// The stream is the tunnel's data: untouched.
	if string(got) != secretCanary {
		t.Fatalf("stream %q", got)
	}
	if _, stderr := s.Exit(); stderr != "bad [redacted]\n" {
		t.Fatalf("stderr %q", stderr)
	}
	s.Close()
}

func TestRedactor(t *testing.T) {
	r := newRedactor(map[string]string{"A": "abcd", "B": "abcdef", "C": "xyz", "D": "abcd"})
	if got := r.apply("abcdef abcd xyz"); got != "[redacted] [redacted] xyz" {
		t.Fatalf("apply = %q", got)
	}
	err := r.err(errors.Join(transport.ErrRunner, errors.New("exit 1: abcdef")))
	if strings.Contains(err.Error(), "abcd") || !errors.Is(err, transport.ErrRunner) {
		t.Fatalf("err = %v", err)
	}
	resp := r.response(protocol.Response{Error: &protocol.Error{Code: "x", Message: "abcd"}})
	if resp.Error.Message != "[redacted]" {
		t.Fatalf("message %q", resp.Error.Message)
	}
	one := newRedactor(map[string]string{"A": "secretvalue"})
	if cut := one.response(protocol.Response{Stdout: "x secretvalue y secretva", Stderr: "sec", Truncated: true}); cut.Stdout != "x [redacted] y [redacted]" || cut.Stderr != "sec" {
		t.Fatalf("cut output %q %q", cut.Stdout, cut.Stderr)
	}
	// Output that was not cut keeps a mere prefix.
	if whole := one.response(protocol.Response{Stdout: "secretva"}); whole.Stdout != "secretva" {
		t.Fatalf("whole stdout %q", whole.Stdout)
	}
	var zero redactor
	if zero.apply("abcd") != "abcd" || zero.err(nil) != nil {
		t.Fatal("zero redactor changed text")
	}
}
