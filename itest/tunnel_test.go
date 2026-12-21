//go:build integration

package itest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// testTunnels opens tunnels through airlockd's HTTPS endpoint to web-1's
// loopback-only file server (127.0.0.1:8080), from the client container:
// with the seeded agent token as a saved token, and as the owner with a
// grant. A 64 MiB file must arrive intact while tool calls keep working.
func testTunnels(t *testing.T) {
	want := strings.Fields(onTarget(t, "web-1", "cat /srv/files/big.bin.sha256"))[0]

	// An agent token that does not list the port, for the refusal below.
	tokOut := cli(t, "token", "create", "itest-notun", "--tag", "dev", "--all-tools")
	defer cli(t, "token", "revoke", "itest-notun")
	var noTun string
	for _, l := range strings.Split(tokOut, "\n") {
		if strings.HasPrefix(l, "alk_") {
			noTun = strings.TrimSpace(l)
		}
	}
	if noTun == "" {
		t.Fatalf("no secret in:\n%s", tokOut)
	}

	script := `set -eu
airlock token save tun --server http://gateway:8443 --token-stdin < /dev-state/agent.token
printf '%s\n' "$NOTUN" | airlock token save notun --server http://gateway:8443 --token-stdin

echo "== stdio as the agent"
printf 'GET /hello.txt HTTP/1.0\r\n\r\n' | airlock tunnel open web-1 --port 8080 --stdio --token-name tun | grep 'hello from web-1'

echo "== listen as the agent, bulk transfer with a tool call alongside"
airlock tunnel open web-1 --port 8080 --token-name tun --listen 127.0.0.1:15080 >/tmp/addr 2>/tmp/tun.err &
pid=$!
i=0; until [ -s /tmp/addr ] || [ $i -ge 100 ]; do sleep 0.1; i=$((i+1)); done
curl -sf http://127.0.0.1:15080/big.bin -o /tmp/big.bin &
dl=$!
airlock tool run uptime --connection web-1 >/dev/null
wait $dl
echo "agent sha256 $(sha256sum /tmp/big.bin | cut -d' ' -f1)"
curl -sf http://127.0.0.1:15080/hello.txt | grep 'hello from web-1'
kill $pid; wait $pid || true

echo "== as the owner, with a grant"
airlock tunnel open web-1 --port 8080 --listen 127.0.0.1:15081 >/tmp/addr2 2>/dev/null &
pid=$!
i=0; until [ -s /tmp/addr2 ] || [ $i -ge 100 ]; do sleep 0.1; i=$((i+1)); done
echo "owner sha256 $(curl -sf http://127.0.0.1:15081/big.bin | sha256sum | cut -d' ' -f1)"
kill $pid; wait $pid || true

echo "== refusals"
if printf '' | airlock tunnel open web-1 --port 22 --stdio --token-name tun 2>/tmp/e1; then echo "undeclared port opened"; exit 1; fi
cat /tmp/e1
if printf '' | airlock tunnel open web-1 --port 8080 --stdio --token-name notun 2>/tmp/e2; then echo "token without the port opened"; exit 1; fi
cat /tmp/e2
if printf '' | airlock tunnel open web-1 --port 22 --stdio 2>/tmp/e3; then echo "owner opened an undeclared port"; exit 1; fi
cat /tmp/e3
airlock token forget tun
airlock token forget notun
echo done
`
	out := compose(t, "run", "--rm", "-T", "-e", "NOTUN="+noTun, "client", "sh", "-c", script)
	for _, w := range []string{"agent sha256 " + want, "owner sha256 " + want, "done"} {
		if !strings.Contains(out, w) {
			t.Fatalf("missing %q in:\n%s", w, out)
		}
	}
	if strings.Count(out, "may not open that tunnel") != 2 || !strings.Contains(out, "not one of web-1's tunnel ports") {
		t.Fatalf("refusals:\n%s", out)
	}

	audit := cli(t, "audit", "tail", "--connection", "web-1", "--limit", "200", "--json")
	if !strings.Contains(audit, `"tunnel_close"`) || !strings.Contains(audit, `"bytes_down":67`) {
		t.Errorf("audit lacks the bulk tunnel:\n%.2000s", audit)
	}

	// A connection whose login is rejected is blocked by the first tunnel
	// and refuses the rest without another attempt.
	pub, err := os.ReadFile(filepath.Join(stateDir, "hostkeys", "web-1", "ssh_host_ed25519_key.pub"))
	if err != nil {
		t.Fatal(err)
	}
	hk, _, _, _, err := ssh.ParseAuthorizedKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	cli(t, "credential", "create", "itest-tunbad", "--type", "ssh_key")
	defer cli(t, "credential", "delete", "itest-tunbad")
	cli(t, "connection", "create", "itest-tunblk", "--host", "web-1", "--user", "itesttun",
		"--credential", "itest-tunbad", "--tag", "dev", "--tunnel-port", "8080",
		"--host-key-fingerprint", ssh.FingerprintSHA256(hk))
	defer cli(t, "connection", "delete", "itest-tunblk")
	blk := compose(t, "run", "--rm", "-T", "client", "sh", "-c", `
airlock token save tun --server http://gateway:8443 --token-stdin < /dev-state/agent.token
for i in 1 2 3; do printf '' | airlock tunnel open itest-tunblk --port 8080 --stdio --token-name tun 2>&1 || true; done`)
	if strings.Count(blk, "the target is unavailable") != 3 {
		t.Fatalf("blocked connection:\n%s", blk)
	}
	if n := strings.Count(compose(t, "logs", "--no-color", "web-1"), "Invalid user itesttun"); n != 1 {
		t.Fatalf("%d login attempts, want exactly 1", n)
	}
	if !strings.Contains(cli(t, "connection", "show", "itest-tunblk", "--json"), `"blocked"`) {
		t.Error("connection show does not report the block")
	}
}

// testSSHEndpoint uses OpenSSH in the client container against airlockd's
// SSH endpoint: a registered key forwards to web-1's loopback file server
// with -L and -W; a shell while the connection does not allow them, other
// ports, other hosts, remote forwarding and an unregistered key are
// refused. testShells covers the endpoint's shells.
func testSSHEndpoint(t *testing.T) {
	want := strings.Fields(onTarget(t, "web-1", "cat /srv/files/big.bin.sha256"))[0]
	script := `set -eu
ssh-keygen -q -t ed25519 -N '' -C itest -f /tmp/k
ssh-keygen -q -t ed25519 -N '' -C stranger -f /tmp/stranger
airlock sshkey create itest --file /tmp/k.pub
ssh-keyscan -p 2222 -t ed25519 gateway 2>/dev/null > /tmp/kh
fp=$(airlock status --json | jq -r .ssh_endpoint.fingerprint)
scan=$(ssh-keygen -lf /tmp/kh | awk '{print $2}')
[ "$fp" = "$scan" ] || { echo "status fingerprint $fp, server presents $scan"; exit 1; }
opts="-p 2222 -o UserKnownHostsFile=/tmp/kh -o StrictHostKeyChecking=yes -o BatchMode=yes -o IdentitiesOnly=yes -o ConnectTimeout=10"

echo "== -L"
ssh $opts -i /tmp/k -N -L 15090:localhost:8080 web-1@gateway &
pid=$!
i=0; until curl -sf http://127.0.0.1:15090/hello.txt >/dev/null 2>&1 || [ $i -ge 100 ]; do sleep 0.1; i=$((i+1)); done
echo "ssh sha256 $(curl -sf http://127.0.0.1:15090/big.bin | sha256sum | cut -d' ' -f1)"
kill $pid; wait $pid 2>/dev/null || true

echo "== -W"
printf 'GET /hello.txt HTTP/1.0\r\n\r\n' | ssh $opts -i /tmp/k -W localhost:8080 web-1@gateway | grep 'hello from web-1'

echo "== refusals"
# web-1 allows shells in the fixtures; without that the endpoint only forwards.
airlock connection update web-1 --allow-shell=false >/dev/null
trap 'airlock connection update web-1 --allow-shell >/dev/null' EXIT
if ssh $opts -i /tmp/k web-1@gateway true 2>&1; then echo "REFUSAL FAILED: shell"; fi
if printf '' | ssh $opts -i /tmp/k -W localhost:22 web-1@gateway 2>&1; then echo "REFUSAL FAILED: port 22"; fi
if printf '' | ssh $opts -i /tmp/k -W web-2:8080 web-1@gateway 2>&1; then echo "REFUSAL FAILED: other host"; fi
if ssh $opts -i /tmp/k -N -o ExitOnForwardFailure=yes -R 15099:localhost:80 web-1@gateway 2>&1; then echo "REFUSAL FAILED: -R"; fi
if ssh $opts -i /tmp/stranger -N web-1@gateway 2>&1; then echo "REFUSAL FAILED: stranger"; fi
airlock sshkey delete itest
echo done
`
	out := compose(t, "run", "--rm", "-T", "client", "sh", "-c", script)
	for _, w := range []string{"ssh sha256 " + want, "hello from web-1", "done", "remote port forwarding failed", "Permission denied"} {
		if !strings.Contains(out, w) {
			t.Fatalf("missing %q in:\n%s", w, out)
		}
	}
	if strings.Contains(out, "REFUSAL FAILED") {
		t.Fatalf("a refusal failed:\n%s", out)
	}
	if n := strings.Count(out, "administratively prohibited"); n != 3 {
		t.Fatalf("%d prohibited channels, want 3 (shell, port 22, other host):\n%s", n, out)
	}
	audit := cli(t, "audit", "tail", "--connection", "web-1", "--limit", "200", "--json")
	if !strings.Contains(audit, `"actor_kind":"sshkey"`) {
		t.Errorf("audit lacks the ssh tunnels:\n%.2000s", audit)
	}
}
