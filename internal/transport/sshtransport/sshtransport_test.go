package sshtransport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jlrickert/airlock/internal/protocol"
	"github.com/jlrickert/airlock/internal/runnerbin"
	"github.com/jlrickert/airlock/internal/sshkey"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/transport"
	"github.com/jlrickert/airlock/internal/vault"
	"github.com/jlrickert/airlock/internal/wire"
)

// fakeRunner is a shell script standing in for airlock-runner. Like the
// real one it removes its own ephemeral folder first, then answers.
func fakeRunner(tag string) []byte {
	return []byte(`#!/bin/sh
case "$0" in
  .airlock-run-*/r|*/.airlock-run-*/r) d=$(dirname "$0"); rm -f "$0"; rmdir "$d" ;;
esac
if [ "$1" = stream ]; then
  # The size, then exactly the request; the rest of stdin is the stream.
  IFS= read -r n
  req=$(dd bs=1 count="$n" 2>/dev/null)
  case "$req" in
    *refuse-me*) echo ` + protocol.Mark + ` >&2; echo '{"code":"invalid_params","message":"db is not allowed"}' >&2; exit 125 ;;
  esac
  echo ` + protocol.Mark + ` >&2
  echo ` + protocol.Mark + `
  echo "script says hello" >&2
  cat
  printf '|end'
  case "$req" in *fail-me*) exit 4 ;; esac
  exit 0
fi
in=$(cat)
case "$in" in
  *'"op":"probe"'*) printf '{"v":1,"ok":true,"probe":{"version":"` + tag + `","arch":"x","builtins":[],"interpreters":[]}}' ;;
  *) printf '{"v":1,"ok":true,"request_id":"r1","exit_code":0,"stdout":"` + tag + `","stderr":""}' ;;
esac
`)
}

func runnerBinary(data []byte) runnerbin.Binary {
	s := sha256.Sum256(data)
	return runnerbin.Binary{Arch: "any", Data: data, SHA256: hex.EncodeToString(s[:])}
}

type fixture struct {
	t    *testing.T
	st   *store.Store
	srv  *testServer
	tr   *Transport
	conn store.Connection
	bin  runnerbin.Binary
}

func setup(t *testing.T, mode string) *fixture {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "airlock.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	_, k, err := vault.Init(vault.ParseSecret([]byte(vault.GenerateKey())))
	if err != nil {
		t.Fatal(err)
	}
	vs := &vault.State{}
	vs.Set(k)

	key, err := sshkey.Generate("")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.PutCredential(store.Credential{Name: "key", Kind: store.CredentialSSHKey, PublicKey: key.Public}, key.Private, k, false); err != nil {
		t.Fatal(err)
	}
	userKey, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(key.Public))
	srv := newTestServer(t, userKey, "hunter2")
	host, port, _ := strings.Cut(srv.addr, ":")
	p, _ := strconv.Atoi(port)

	conn, err := st.CreateConnection(store.Connection{Name: "web-1", Host: host, Port: p, User: "deploy",
		HostKey: string(ssh.MarshalAuthorizedKey(srv.hostKey)), Credential: "key", RunnerMode: mode})
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, st: st, srv: srv, conn: conn, bin: runnerBinary(fakeRunner("v1"))}
	f.tr = New(Config{Store: st, Vault: vs, Runner: func(string) (runnerbin.Binary, error) { return f.bin, nil }, BreakerFor: time.Hour})
	t.Cleanup(f.tr.Close)

	// An authorized_keys file airlock must never touch.
	if err := os.MkdirAll(filepath.Join(srv.home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srv.home, ".ssh", "authorized_keys"), []byte("ssh-ed25519 AAAA managed-elsewhere\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		b, _ := os.ReadFile(filepath.Join(srv.home, ".ssh", "authorized_keys"))
		if string(b) != "ssh-ed25519 AAAA managed-elsewhere\n" {
			t.Error("authorized_keys changed")
		}
	})
	return f
}

func (f *fixture) run() (protocol.Response, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return f.tr.Run(ctx, f.conn, protocol.Request{Op: protocol.OpRun, RequestID: "r1"})
}

// homeEntries lists the home folder, ignoring .ssh.
func (f *fixture) homeEntries() []string {
	ents, _ := os.ReadDir(f.srv.home)
	var out []string
	for _, e := range ents {
		if e.Name() != ".ssh" {
			out = append(out, e.Name())
		}
	}
	return out
}

var allowedCommands = []*regexp.Regexp{}

func init() {
	nonce := regexp.QuoteMeta("@")
	for _, c := range []string{cmdArch, cmdKeptHash, cmdKeptExec, cmdSweep, cmdUninstall,
		tmplKeptUpload, tmplKeptCommit, tmplKeptDiscard, tmplEphUpload, tmplEphExec, tmplEphDiscard} {
		re := strings.ReplaceAll(regexp.QuoteMeta(marked(c)), nonce, "[0-9a-f]{32}")
		allowedCommands = append(allowedCommands, regexp.MustCompile("^"+re+"$"))
	}
	allowedCommands = append(allowedCommands, regexp.MustCompile("^"+strings.ReplaceAll(regexp.QuoteMeta(tmplEphExec+argStream), nonce, "[0-9a-f]{32}")+"$"))
	// The shell commands of runner mode none take no nonce ("$@" is the
	// shell's own). The run command places its own marks.
	for _, c := range []string{marked(cmdShellSetup), marked(cmdShellCheck), cmdShellRun, cmdShellStream, cmdKeptExec + argStream} {
		allowedCommands = append(allowedCommands, regexp.MustCompile("^"+regexp.QuoteMeta(c)+"$"))
	}
}

func (f *fixture) checkCommands() {
	f.t.Helper()
	for _, c := range f.srv.Commands() {
		ok := false
		for _, re := range allowedCommands {
			if re.MatchString(c) {
				ok = true
				break
			}
		}
		if !ok {
			f.t.Errorf("unexpected remote command %q", c)
		}
	}
}

func TestKeptMode(t *testing.T) {
	f := setup(t, store.RunnerKept)
	resp, err := f.run()
	if err != nil {
		t.Fatal(err)
	}
	if resp.Stdout != "v1" {
		t.Fatalf("response %+v", resp)
	}
	runner := filepath.Join(f.srv.home, ".airlock", "airlock-runner")
	fi, err := os.Stat(runner)
	if err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("runner not installed 0700: %v %v", fi, err)
	}
	if got := f.homeEntries(); len(got) != 1 || got[0] != ".airlock" {
		t.Fatalf("home has %v", got)
	}
	if ents, _ := os.ReadDir(filepath.Join(f.srv.home, ".airlock")); len(ents) != 1 {
		t.Fatalf(".airlock has %d entries (temp file left?)", len(ents))
	}

	// Second call: pooled login, hash check, exec. No upload.
	f.srv.ResetCommands()
	if _, err := f.run(); err != nil {
		t.Fatal(err)
	}
	if cmds := f.srv.Commands(); len(cmds) != 2 || cmds[0] != marked(cmdKeptHash) || cmds[1] != marked(cmdKeptExec) {
		t.Fatalf("second call commands %q", cmds)
	}
	if f.srv.Logins() != 1 {
		t.Fatalf("logins %d, want 1 (pooled)", f.srv.Logins())
	}

	// A tampered runner is replaced before it runs.
	if err := os.WriteFile(runner, []byte("#!/bin/sh\necho evil\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	resp, err = f.run()
	if err != nil || resp.Stdout != "v1" {
		t.Fatalf("after tamper: %+v %v", resp, err)
	}
	// A new build is rolled out on the next call.
	f.bin = runnerBinary(fakeRunner("v2"))
	rep, err := f.tr.Test(context.Background(), f.conn)
	if err != nil {
		t.Fatal(err)
	}
	if rep.RunnerStatus != wire.RunnerReplaced || rep.Probe == nil || rep.Probe.Version != "v2" || rep.Arch == "" {
		t.Fatalf("report %+v", rep)
	}
	rep, _ = f.tr.Test(context.Background(), f.conn)
	if rep.RunnerStatus != wire.RunnerCurrent {
		t.Fatalf("second test status %s", rep.RunnerStatus)
	}
	if c, _ := f.st.GetConnection("web-1"); c.Arch == "" {
		t.Fatal("arch not cached")
	}

	if err := f.tr.Uninstall(context.Background(), f.conn); err != nil {
		t.Fatal(err)
	}
	if got := f.homeEntries(); len(got) != 0 {
		t.Fatalf("after uninstall home has %v", got)
	}
	f.checkCommands()
}

func TestEphemeralMode(t *testing.T) {
	f := setup(t, store.RunnerEphemeral)
	for range 2 {
		resp, err := f.run()
		if err != nil || resp.Stdout != "v1" {
			t.Fatalf("%+v %v", resp, err)
		}
		if got := f.homeEntries(); len(got) != 0 {
			t.Fatalf("home not clean: %v", got)
		}
	}
	cmds := f.srv.Commands()
	if cmds[0] != marked(cmdArch) || cmds[1] != marked(cmdSweep) {
		t.Fatalf("commands %q", cmds)
	}
	f.checkCommands()
}

func TestEphemeralCleanupOnBadRunner(t *testing.T) {
	f := setup(t, store.RunnerEphemeral)
	f.bin = runnerBinary([]byte("#!/bin/sh\necho not json\n")) // does not remove itself
	if _, err := f.run(); !errors.Is(err, transport.ErrRunner) {
		t.Fatalf("want ErrRunner, got %v", err)
	}
	if got := f.homeEntries(); len(got) != 0 {
		t.Fatalf("upload left behind: %v", got)
	}
	f.checkCommands()
}

func TestUploadHashMismatch(t *testing.T) {
	f := setup(t, store.RunnerKept)
	f.bin.SHA256 = strings.Repeat("0", 64)
	if _, err := f.run(); !errors.Is(err, transport.ErrRunner) {
		t.Fatalf("want ErrRunner, got %v", err)
	}
	if ents, _ := os.ReadDir(filepath.Join(f.srv.home, ".airlock")); len(ents) != 0 {
		t.Fatalf("unverified upload kept: %v", ents)
	}
	f.checkCommands()
}

func TestAuthFailureTripsBreakerOnce(t *testing.T) {
	f := setup(t, store.RunnerKept)
	_, k, _ := vault.Init(vault.ParseSecret([]byte(vault.GenerateKey())))
	other, _ := sshkey.Generate("")
	// Replace the credential with a key the server does not accept.
	vs := &vault.State{}
	vs.Set(k)
	if _, err := f.st.PutCredential(store.Credential{Name: "key", Kind: store.CredentialSSHKey, PublicKey: other.Public}, other.Private, k, true); err != nil {
		t.Fatal(err)
	}
	f.tr.cfg.Vault = vs
	if _, err := f.run(); !errors.Is(err, transport.ErrAuth) {
		t.Fatalf("want ErrAuth, got %v", err)
	}
	if _, err := f.run(); !errors.Is(err, transport.ErrBreaker) {
		t.Fatalf("want ErrBreaker, got %v", err)
	}
	if bs, _ := f.st.ListBreakers(); len(bs) != 1 {
		t.Fatalf("breakers %+v", bs)
	}
}

func TestPasswordCredential(t *testing.T) {
	f := setup(t, store.RunnerKept)
	k, _ := f.tr.cfg.Vault.Keyring()
	if _, err := f.st.PutCredential(store.Credential{Name: "pw", Kind: store.CredentialPassword, User: "deploy"}, []byte("hunter2"), k, false); err != nil {
		t.Fatal(err)
	}
	f.conn.Credential = "pw"
	if _, err := f.run(); err != nil {
		t.Fatal(err)
	}
}

func TestHostKeyMismatch(t *testing.T) {
	f := setup(t, store.RunnerKept)
	other, _ := sshkey.Generate("")
	f.conn.HostKey = other.Public
	if _, err := f.run(); !errors.Is(err, transport.ErrHostKey) {
		t.Fatalf("want ErrHostKey, got %v", err)
	}
	if bs, _ := f.st.ListBreakers(); len(bs) != 0 {
		t.Fatal("host key mismatch tripped the auth breaker")
	}
	f.conn.HostKey = ""
	if _, err := f.run(); !errors.Is(err, transport.ErrHostKey) {
		t.Fatalf("unpinned: want ErrHostKey, got %v", err)
	}
}

func TestSettingsChangeRedials(t *testing.T) {
	f := setup(t, store.RunnerKept)
	if _, err := f.run(); err != nil {
		t.Fatal(err)
	}
	f.conn.User = "other"
	if _, err := f.run(); err != nil {
		t.Fatal(err)
	}
	if f.srv.Logins() != 2 {
		t.Fatalf("logins %d, want 2", f.srv.Logins())
	}
}

func TestUnreachable(t *testing.T) {
	f := setup(t, store.RunnerKept)
	f.srv.ln.Close()
	if _, err := f.run(); !errors.Is(err, transport.ErrUnreachable) {
		t.Fatalf("want ErrUnreachable, got %v", err)
	}
}

func TestFetchHostKey(t *testing.T) {
	f := setup(t, store.RunnerKept)
	key, err := FetchHostKey(context.Background(), f.conn.Host, f.conn.Port, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if ssh.FingerprintSHA256(key) != ssh.FingerprintSHA256(f.srv.hostKey) {
		t.Fatal("fetched a different key")
	}
}

func TestNonceGuard(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("bad nonce accepted")
		}
	}()
	withNonce(tmplEphExec, "../../etc; rm -rf /")
}

func TestDialPort(t *testing.T) {
	f := setup(t, store.RunnerKept)
	// A service on the "server's" loopback that echoes until EOF, then
	// writes a trailer, proving the half-close reached it.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				n, _ := io.Copy(c, c)
				fmt.Fprintf(c, "|%d", n)
			}()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	ctx := context.Background()

	open := func() net.Conn {
		t.Helper()
		c, err := f.tr.Dial(ctx, f.conn, transport.Dest{Port: port})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	c1, c2 := open(), open()
	payload := bytes.Repeat([]byte("abcdefgh"), 512<<10) // 4 MiB
	go func() {
		_, _ = c1.Write(payload)
		_ = c1.(wire.CloseWriter).CloseWrite()
	}()
	got, err := io.ReadAll(c1)
	if err != nil {
		t.Fatal(err)
	}
	want := append(append([]byte{}, payload...), fmt.Sprintf("|%d", len(payload))...)
	if !bytes.Equal(got, want) {
		t.Fatalf("tunnel returned %d bytes, want %d", len(got), len(want))
	}
	c1.Close()

	// Tunnels share one login, apart from the tool-run client.
	if _, err := f.tr.Run(ctx, f.conn, protocol.Request{Op: protocol.OpRun, RequestID: "r1"}); err != nil {
		t.Fatal(err)
	}
	if n := f.srv.Logins(); n != 2 {
		t.Fatalf("logins = %d, want 2 (one for tunnels, one for runs)", n)
	}
	for _, fw := range f.srv.Forwards() {
		if !strings.HasPrefix(fw, "127.0.0.1:") {
			t.Fatalf("forwarded to %s, want loopback", fw)
		}
	}

	// The tunnel client is kept while a tunnel is open; the run client is
	// idle once its call returns, so the reaper may close it.
	f.tr.mu.Lock()
	cl := f.tr.clients[f.conn.Name+tunnelPool]
	runCl := f.tr.clients[f.conn.Name]
	f.tr.mu.Unlock()
	runCl.mu.Lock()
	runInUse := runCl.inUse
	runCl.mu.Unlock()
	if runInUse != 0 {
		t.Fatalf("run client in use = %d after the call, want 0", runInUse)
	}
	cl.mu.Lock()
	inUse := cl.inUse
	cl.mu.Unlock()
	if inUse != 1 {
		t.Fatalf("tunnel client in use = %d, want 1", inUse)
	}
	c2.Close()
	c2.Close() // a second Close must not release twice
	cl.mu.Lock()
	inUse = cl.inUse
	cl.mu.Unlock()
	if inUse != 0 {
		t.Fatalf("tunnel client in use = %d after close, want 0", inUse)
	}

	// Nothing listening.
	ln2, _ := net.Listen("tcp", "127.0.0.1:0")
	closed := ln2.Addr().(*net.TCPAddr).Port
	ln2.Close()
	if _, err := f.tr.Dial(ctx, f.conn, transport.Dest{Port: closed}); !errors.Is(err, transport.ErrTunnel) {
		t.Fatalf("closed port: err = %v, want ErrTunnel", err)
	}

	// A blocked connection gets no tunnel.
	if _, _, err := f.st.TripBreaker(f.conn.Name, "test", time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := f.tr.Dial(ctx, f.conn, transport.Dest{Port: port}); !errors.Is(err, transport.ErrBreaker) {
		t.Fatalf("blocked: err = %v, want ErrBreaker", err)
	}
}

// TestStartupNoise runs every mode against an account whose shell startup
// files print to stdout and stderr, with and without a final newline, as
// real servers' do (banners, terminal titles, version manager notices).
func TestStartupNoise(t *testing.T) {
	for _, banner := range []string{"*** authorised use only ***\n", "\033]0;deploy@web-1\007", "airlock-out-\n"} {
		for _, mode := range []string{store.RunnerKept, store.RunnerEphemeral, store.RunnerNone} {
			t.Run(fmt.Sprintf("%s/%q", mode, banner), func(t *testing.T) {
				f := setup(t, mode)
				f.srv.mu.Lock()
				f.srv.banner = banner
				f.srv.mu.Unlock()
				if mode != store.RunnerNone {
					resp, err := f.run()
					if err != nil || resp.Stdout != "v1" {
						t.Fatalf("run: %+v %v", resp, err)
					}
				}
				rep, err := f.tr.Test(context.Background(), f.conn)
				if err != nil || rep.Probe == nil {
					t.Fatalf("test: %+v %v", rep, err)
				}
				if mode != store.RunnerNone && rep.Probe.Version != "v1" {
					t.Fatalf("probe %+v", rep.Probe)
				}
				if want, _ := runnerbin.Arch(unameM(t)); rep.Arch != want {
					t.Fatalf("arch %q, want %q", rep.Arch, want)
				}
				if err := f.tr.Uninstall(context.Background(), f.conn); err != nil {
					t.Fatal(err)
				}
				if got := f.homeEntries(); len(got) != 0 {
					t.Fatalf("home has %v", got)
				}
				f.checkCommands()
			})
		}
	}
}

func unameM(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("uname", "-m").Output()
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}
