//go:build integration

package itest

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// recordings lists transcripts, newest first.
func recordings(t *testing.T, args ...string) []map[string]any {
	t.Helper()
	out := cli(t, append([]string{"recording", "list", "--json", "--limit", "200"}, args...)...)
	var l []map[string]any
	if err := json.Unmarshal([]byte(out), &l); err != nil {
		t.Fatalf("recording list: %v\n%s", err, out)
	}
	return l
}

// testShells opens shells on web-1 (the one fixture connection that allows
// them) every way airlock offers: OpenSSH against the SSH endpoint (a
// terminal, a command, scp), airlock shell over HTTPS as the owner and as
// an agent, and the run_command MCP tool. It checks exit codes come back,
// that both switches are needed, and that every session left a transcript.
//
// The interactive shell unsets HISTFILE, so bash writes no history file
// and the footprint check afterwards still holds.
func testShells(t *testing.T) {
	// An agent token with shells on web-1 and web-2; only web-1 allows them.
	shellTok := secretIn(t, cli(t, "token", "create", "itest-shell", "--connection", "web-1", "--connection", "web-2", "--all-tools", "--shell"))
	defer cli(t, "token", "revoke", "itest-shell")

	script := `set -eu
ssh-keygen -q -t ed25519 -N '' -C itest-sh -f /tmp/k
airlock sshkey create itest-sh --file /tmp/k.pub >/dev/null
ssh-keyscan -p 2222 -t ed25519 gateway 2>/dev/null > /tmp/kh
o="-o UserKnownHostsFile=/tmp/kh -o StrictHostKeyChecking=yes -o BatchMode=yes -o IdentitiesOnly=yes -o ConnectTimeout=10 -i /tmp/k"

echo "== ssh command"
set +e
ssh -p 2222 $o web-1@gateway 'echo exec-$(id -un); echo exec-err >&2; exit 3' 2>&1; echo "ssh command exit $?"

echo "== ssh terminal"
printf 'unset HISTFILE\necho tty-$((40+2))\ntty\nexit 5\n' | ssh -tt -p 2222 $o web-1@gateway; echo "ssh terminal exit $?"

echo "== scp"
head -c 300000 /dev/urandom > /tmp/up.bin
scp -q -P 2222 $o /tmp/up.bin web-1@gateway:/tmp/itest-up.bin; echo "scp up exit $?"
scp -q -P 2222 $o web-1@gateway:/tmp/itest-up.bin /tmp/down.bin; echo "scp down exit $?"
cmp /tmp/up.bin /tmp/down.bin && echo "scp round trip ok"
ssh -p 2222 $o web-1@gateway 'rm /tmp/itest-up.bin'

echo "== airlock shell as the owner"
airlock shell web-1 -- 'echo cli-$(id -un); echo cli-err >&2; exit 7' 2>/tmp/cli.err; echo "airlock shell exit $?"
grep -c cli-err /tmp/cli.err | sed 's/^/stderr kept apart: /'
echo piped-in | airlock shell web-1 -- cat
printf 'unset HISTFILE\necho htty-$((50+5))\nexit 6\n' | airlock shell web-1 -t; echo "airlock shell -t exit $?"

echo "== airlock shell as an agent"
printf '%s\n' "$SHELLTOK" | airlock token save sh --server http://gateway:8443 --token-stdin
airlock token save nosh --server http://gateway:8443 --token-stdin < /dev-state/agent.token
airlock shell web-1 --token-name sh -- 'echo agent-cli-$(id -un); exit 9'; echo "agent shell exit $?"

echo "== ssh keys held to agent tokens"
ssh-keygen -q -t ed25519 -N '' -C agent-sh -f /tmp/ak
ssh-keygen -q -t ed25519 -N '' -C agent-nosh -f /tmp/nk
airlock sshkey create itest-agent-sh --file /tmp/ak.pub --token itest-shell >/dev/null
airlock sshkey create itest-agent-nosh --file /tmp/nk.pub --token dev-agent >/dev/null
ao="-o UserKnownHostsFile=/tmp/kh -o StrictHostKeyChecking=yes -o BatchMode=yes -o IdentitiesOnly=yes -o ConnectTimeout=10"
ssh -p 2222 $ao -i /tmp/ak web-1@gateway 'echo agent-key-$(id -un)'; echo "agent key exit $?"
# dev-agent has tunnel ports on web-1 but no shell: it forwards, and gets no command.
printf 'GET /hello.txt HTTP/1.0\r\n\r\n' | ssh -p 2222 $ao -i /tmp/nk -W localhost:8080 web-1@gateway | grep 'hello from web-1'
if ssh -p 2222 $ao -i /tmp/nk web-1@gateway true 2>&1; then echo "REFUSAL FAILED: key of a token without shell"; fi
# itest-shell lists no tunnel ports: it gets a shell, and forwards nothing.
if printf '' | ssh -p 2222 $ao -i /tmp/ak -W localhost:8080 web-1@gateway 2>&1; then echo "REFUSAL FAILED: port outside the key's token"; fi
if ssh -p 2222 $ao -i /tmp/ak web-2@gateway true 2>&1; then echo "REFUSAL FAILED: agent key on web-2"; fi
airlock sshkey delete itest-agent-nosh >/dev/null

echo "== refusals"
if airlock shell web-2 -- true 2>&1; then echo "REFUSAL FAILED: owner shell on web-2"; fi
if airlock shell web-2 --token-name sh -- true 2>&1; then echo "REFUSAL FAILED: agent shell on web-2"; fi
if airlock shell web-1 --token-name nosh -- true 2>&1; then echo "REFUSAL FAILED: token without shell"; fi
if ssh -p 2222 $o web-2@gateway true 2>&1; then echo "REFUSAL FAILED: ssh to web-2"; fi
if ssh -p 2222 $o -A web-1@gateway 'test -n "${SSH_AUTH_SOCK:-}"' 2>&1; then echo "REFUSAL FAILED: agent forwarding"; fi
if ssh -p 2222 $o -s web-1@gateway netconf 2>&1; then echo "REFUSAL FAILED: other subsystem"; fi
airlock token forget sh; airlock token forget nosh
airlock sshkey delete itest-sh >/dev/null
echo done
`
	out := compose(t, "run", "--rm", "-T", "-e", "SHELLTOK="+shellTok, "client", "sh", "-c", script)
	for _, w := range []string{
		"exec-deploy", "exec-err", "ssh command exit 3",
		"tty-42", "/dev/pts/", "ssh terminal exit 5",
		"scp up exit 0", "scp down exit 0", "scp round trip ok",
		"cli-deploy", "airlock shell exit 7", "stderr kept apart: 1", "piped-in",
		"htty-55", "airlock shell -t exit 6",
		"agent-cli-deploy", "agent shell exit 9",
		"agent-key-deploy", "agent key exit 0", "hello from web-1",
		"web-2 does not allow shells", "done",
	} {
		if !strings.Contains(out, w) {
			t.Fatalf("missing %q in:\n%s", w, out)
		}
	}
	if strings.Contains(out, "REFUSAL FAILED") {
		t.Fatalf("a refusal failed:\n%s", out)
	}

	// Revoking the token (deferred above) takes its key with it; until
	// then the key is listed under the token, and its command was
	// recorded under the token's name.
	if keys := cli(t, "sshkey", "list"); !strings.Contains(keys, "token itest-shell") {
		t.Errorf("sshkey list:\n%s", keys)
	}

	// The MCP tool: listed only for the token with shell, and only for
	// the connection that allows shells.
	plain := connectAgent(t)
	if slices.Contains(plain.tools(), "run_command") {
		t.Error("run_command listed for a token without shell")
	}
	if res, err := plain.cs.CallTool(ctx(t), &mcp.CallToolParams{Name: "run_command", Arguments: map[string]any{"target": "web-1", "command": "id"}}); err == nil && !res.IsError {
		t.Errorf("run_command ran for a token without shell: %+v", res.Content)
	}
	a := connectAs(t, shellTok)
	if !slices.Contains(a.tools(), "run_command") {
		t.Fatalf("run_command not listed for the shell token: %v", a.tools())
	}
	res, body := a.call("run_command", map[string]any{"target": "web-1", "command": "echo mcp-$(id -un); echo mcp-err >&2; exit 4"})
	if body["stdout"] != "mcp-deploy\n" || body["stderr"] != "mcp-err\n" || body["exit_code"] != float64(4) || !res.IsError || body["untrusted_content"] != true {
		t.Errorf("run_command: %v", body)
	}
	if _, body := a.call("run_command", map[string]any{"target": "web-1", "command": "sleep 30", "timeout": "1s"}); body["timed_out"] != true {
		t.Errorf("a command past its timeout: %v", body)
	}
	if _, body := a.call("run_command", map[string]any{"target": "web-2", "command": "id"}); errCode(body) != "unknown_target" {
		t.Errorf("run_command on a connection without allow_shell: %v", body)
	}
	// Taking the switch off the connection takes the tool away.
	cli(t, "connection", "update", "web-1", "--allow-shell=false")
	if _, body := a.call("run_command", map[string]any{"target": "web-1", "command": "id"}); errCode(body) == "" {
		t.Errorf("run_command ran after allow_shell was turned off: %v", body)
	}
	// Live sessions hear of the change and list again.
	eventually(t, 10*time.Second, "run_command to leave the tool list", func() bool {
		return !slices.Contains(a.tools(), "run_command")
	})
	cli(t, "connection", "update", "web-1", "--allow-shell")
	eventually(t, 10*time.Second, "run_command to come back", func() bool {
		return slices.Contains(a.tools(), "run_command")
	})

	// Every session left a transcript, 0600 in a 0700 tree.
	recs := recordings(t, "--connection", "web-1")
	find := func(kind, who, command string) string {
		for _, r := range recs {
			c, _ := r["command"].(string)
			if r["kind"] == kind && r["who"] == who && strings.Contains(c, command) {
				return r["id"].(string)
			}
		}
		t.Errorf("no %s recording by %s with %q in:\n%v", kind, who, command, recs)
		return ""
	}
	for _, w := range []struct{ kind, who, command, output string }{
		{"exec", "sshkey:itest-sh", "exec-$(id -un)", "exec-deploy"},
		{"shell", "sshkey:itest-sh", "", "tty-42"},
		{"exec", "agent:itest-shell", "agent-cli-", "agent-cli-deploy"},
		{"run_command", "agent:itest-shell", "mcp-$(id -un)", "mcp-deploy"},
		{"exec", "agent:itest-shell", "agent-key-", "agent-key-deploy"},
	} {
		if id := find(w.kind, w.who, w.command); id != "" {
			if got := cli(t, "recording", "show", id); !strings.Contains(got, w.output) {
				t.Errorf("recording %s (%s by %s) lacks %q:\n%s", id, w.kind, w.who, w.output, got)
			}
		}
	}
	// A file transfer is listed, without its contents.
	if id := find("subsystem", "sshkey:itest-sh", "sftp"); id != "" {
		if raw := cli(t, "recording", "show", id, "--raw"); len(raw) > 4096 {
			t.Errorf("sftp recording holds %d bytes; it should keep counts only", len(raw))
		}
	}
	modes := compose(t, "exec", "-T", "gateway", "sh", "-c",
		`find /state/recordings -type f ! -perm 600; find /state/recordings -type d ! -perm 700; find /state/recordings -type f | wc -l`)
	if f := strings.Fields(modes); len(f) != 1 || f[0] == "0" {
		t.Errorf("recordings on disk (wrong modes, then the count):\n%s", modes)
	}
	audit := cli(t, "audit", "tail", "--connection", "web-1", "--limit", "200", "--json")
	for _, w := range []string{`"type":"shell_open"`, `"type":"shell_close"`, `"tool":"run_command"`, `"recording":"rec_`} {
		if !strings.Contains(audit, w) {
			t.Errorf("audit lacks %s", w)
		}
	}
}

// testCertificates covers short-lived certificates both ways. Toward the
// gateway: airlock sshcert issue gives a certificate that alone logs in to
// the SSH endpoint, only for the connections it names, and not once it is
// revoked. Toward servers: web-2-ca logs in to web-2 with a certificate
// from the seeded CA, which the target trusts through TrustedUserCAKeys;
// its sshd log names the certificate, and authorized_keys is unchanged.
func testCertificates(t *testing.T) {
	script := `set -eu
ssh-keygen -q -t ed25519 -N '' -C itest-cert -f /tmp/ck
ssh-keyscan -p 2222 -t ed25519 gateway 2>/dev/null > /tmp/kh
o="-p 2222 -o UserKnownHostsFile=/tmp/kh -o StrictHostKeyChecking=yes -o BatchMode=yes -o IdentitiesOnly=yes -o ConnectTimeout=10 -i /tmp/ck"
fp() { ssh-keygen -lf "/dev-state/hostkeys/$1/ssh_host_ed25519_key.pub" | awk '{print $2}'; }
airlock connection create itest-sh2 --host web-2 --user deploy --credential deploy-key --allow-shell \
  --host-key-fingerprint "$(fp web-2)" >/dev/null

echo "== before any certificate"
if ssh $o web-1@gateway true 2>&1; then echo "REFUSAL FAILED: unregistered key"; fi

echo "== issue"
airlock sshcert issue --key /tmp/ck.pub --connection web-1 --ttl 10m
ssh-keygen -Lf /tmp/ck-cert.pub | grep -A1 Principals
ssh $o web-1@gateway 'echo cert-$(id -un)'
printf 'GET /hello.txt HTTP/1.0\r\n\r\n' | ssh $o -W localhost:8080 web-1@gateway | grep 'hello from web-1'

echo "== another connection"
if ssh $o itest-sh2@gateway true 2>&1; then echo "REFUSAL FAILED: connection not in the certificate"; fi

echo "== revoke"
serial=$(airlock sshcert list --json | jq -r '.certificates[0].serial')
airlock sshcert revoke "$serial"
if ssh $o web-1@gateway true 2>&1; then echo "REFUSAL FAILED: revoked certificate"; fi
airlock sshcert list

echo "== too long"
if airlock sshcert issue --key /tmp/ck.pub --ttl 90d 2>&1; then echo "REFUSAL FAILED: 90 day certificate"; fi
airlock connection delete itest-sh2 >/dev/null
echo done
`
	out := compose(t, "run", "--rm", "-T", "client", "sh", "-c", script)
	for _, w := range []string{"web-1", "cert-deploy", "hello from web-1", "revoked", "done"} {
		if !strings.Contains(out, w) {
			t.Fatalf("missing %q in:\n%s", w, out)
		}
	}
	if strings.Contains(out, "REFUSAL FAILED") {
		t.Fatalf("a refusal failed:\n%s", out)
	}
	if n := strings.Count(out, "Permission denied"); n != 3 {
		t.Fatalf("%d refused logins, want 3 (no certificate, other connection, revoked):\n%s", n, out)
	}
	if recs := recordings(t, "--who", "sshcert:owner:1"); len(recs) == 0 {
		t.Error("no recording for the certificate's command")
	}

	// airlock to a server: a fresh key and certificate per login.
	if got := cli(t, "tool", "run", "uptime", "--connection", "web-2-ca"); !strings.Contains(got, "load average") {
		t.Fatalf("tool through the CA connection:\n%s", got)
	}
	if got := cli(t, "connection", "test", "web-2-ca"); !strings.Contains(got, "uploaded (ephemeral)") {
		t.Errorf("connection test web-2-ca:\n%s", got)
	}
	logs := compose(t, "logs", "--no-color", "web-2")
	if !strings.Contains(logs, "ID airlock:web-2-ca:") || !strings.Contains(logs, "ED25519-CERT") {
		t.Errorf("web-2's sshd log does not show the certificate login:\n%.3000s", logs)
	}
	show := cli(t, "credential", "show", "dev-ca")
	for _, w := range []string{"ssh_ca", "TrustedUserCAKeys", "cert-authority"} {
		if !strings.Contains(show, w) {
			t.Errorf("credential show dev-ca lacks %q:\n%s", w, show)
		}
	}
	// A CA the server was never told about is refused, and blocks.
	cli(t, "credential", "create", "itest-ca", "--type", "ssh_ca")
	fp := strings.Fields(onTarget(t, "web-2", "ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub"))[1]
	cli(t, "connection", "create", "itest-untrusted", "--host", "web-2", "--user", "deploy", "--credential", "itest-ca",
		"--host-key-fingerprint", fp)
	defer func() {
		cli(t, "connection", "delete", "itest-untrusted")
		cli(t, "credential", "delete", "itest-ca")
	}()
	if out, err := cliIn(nil, "tool", "run", "uptime", "--connection", "itest-untrusted"); err == nil {
		t.Errorf("a login with an untrusted CA worked:\n%s", out)
	}
	if !strings.Contains(cli(t, "connection", "show", "itest-untrusted", "--json"), `"blocked"`) {
		t.Error("the rejected certificate login did not block the connection")
	}
}
