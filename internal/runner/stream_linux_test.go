//go:build linux

package runner

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jlrickert/airlock/internal/protocol"
)

const streamDef = `{"name":"db_dump","type":"shell","description":"x","stream":true,
  "args":["{db}"],
  "params":{"type":"object","additionalProperties":false,"required":["db"],"properties":{
    "db":{"type":"string","enum":["app","copy"]}}}}`

func streamReq(t *testing.T, params, script string) protocol.Request {
	t.Helper()
	req := *runReq(t, streamDef, params, false)
	req.Script = []byte(script)
	return req
}

// runStream runs ServeStream with pipes for its three streams, sends the
// request and then input, and returns what came out.
func runStream(t *testing.T, req protocol.Request, input []byte) (stdout, stderr []byte, code int) {
	t.Helper()
	framed, err := protocol.EncodeStreamRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	inR, inW, _ := os.Pipe()
	outR, outW, _ := os.Pipe()
	errR, errW, _ := os.Pipe()
	go func() {
		_, _ = inW.Write(framed)
		_, _ = inW.Write(input)
		_ = inW.Close()
	}()
	type read struct{ b []byte }
	outC, errC := make(chan read, 1), make(chan read, 1)
	go func() { b, _ := io.ReadAll(outR); outC <- read{b} }()
	go func() { b, _ := io.ReadAll(errR); errC <- read{b} }()
	code = ServeStream(context.Background(), inR, outW, errW, Config{Home: t.TempDir(), CheckInterpreter: CheckInterpreterOwnership})
	_ = outW.Close()
	_ = errW.Close()
	_ = inR.Close()
	return (<-outC).b, (<-errC).b, code
}

func afterMarkLine(t *testing.T, b []byte) []byte {
	t.Helper()
	rest, ok := bytes.CutPrefix(b, []byte(protocol.Mark+"\n"))
	if !ok {
		t.Fatalf("output does not start with the mark: %q", b[:min(len(b), 80)])
	}
	return rest
}

func TestStreamRoundTrip(t *testing.T) {
	payload := make([]byte, 3<<20)
	_, _ = rand.Read(payload)
	// The script's stdin is the stream, its argument the fixed param, and
	// its environment the cleared one.
	stdout, stderr, code := runStream(t, streamReq(t, `{"db":"app"}`, `echo "db=$1 env=$(env | grep -c SECRET)" >&2; cat`), payload)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if got := afterMarkLine(t, stdout); !bytes.Equal(got, payload) {
		t.Fatalf("stream changed: %d bytes out, %d in", len(got), len(payload))
	}
	if got := string(afterMarkLine(t, stderr)); got != "db=app env=0\n" {
		t.Fatalf("stderr = %q", got)
	}
}

func TestStreamExitAndRefusal(t *testing.T) {
	_, stderr, code := runStream(t, streamReq(t, `{"db":"app"}`, `echo broke >&2; exit 7`), nil)
	if code != 7 || string(afterMarkLine(t, stderr)) != "broke\n" {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	// A refusal: nothing on stdout, the reason as JSON after the mark.
	stdout, stderr, code := runStream(t, streamReq(t, `{"db":"prod"}`, `cat`), []byte("data"))
	if code != protocol.StreamRefused || len(stdout) != 0 || !strings.Contains(string(afterMarkLine(t, stderr)), `"code":"invalid_params"`) {
		t.Fatalf("refusal: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

func TestStreamTimeoutKillsTheGroup(t *testing.T) {
	old := KillGrace
	KillGrace = 500 * time.Millisecond
	defer func() { KillGrace = old }()
	pidFile := filepath.Join(t.TempDir(), "pid")
	t.Setenv("PIDFILE", pidFile) // not passed on: the environment is cleared
	req := streamReq(t, `{"db":"app"}`, `sleep 300 & echo $! > `+pidFile+`; trap '' TERM; sleep 300`)
	req.Tool.Timeout = 1_000_000_000
	start := time.Now()
	_, _, code := runStream(t, req, nil)
	if code == 0 || time.Since(start) > 10*time.Second {
		t.Fatalf("exit %d after %s", code, time.Since(start))
	}
	b, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatal(err)
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	time.Sleep(200 * time.Millisecond)
	if alive(pid) {
		t.Fatalf("background child %d still alive", pid)
	}
}

// TestStreamEndsWhenReaderGoes: a script that neither reads nor writes
// still ends once nobody reads its output.
func TestStreamEndsWhenReaderGoes(t *testing.T) {
	old := KillGrace
	KillGrace = 500 * time.Millisecond
	defer func() { KillGrace = old }()
	framed, _ := protocol.EncodeStreamRequest(streamReq(t, `{"db":"app"}`, `sleep 300`))
	inR, inW, _ := os.Pipe()
	outR, outW, _ := os.Pipe()
	errR, errW, _ := os.Pipe()
	defer inW.Close()
	go func() { _, _ = io.Copy(io.Discard, errR) }()
	_, _ = inW.Write(framed)
	done := make(chan int, 1)
	go func() {
		done <- ServeStream(context.Background(), inR, outW, errW, Config{Home: t.TempDir(), CheckInterpreter: CheckInterpreterOwnership})
	}()
	mark := make([]byte, len(protocol.Mark)+1)
	if _, err := io.ReadFull(outR, mark); err != nil {
		t.Fatal(err)
	}
	_ = outR.Close()
	select {
	case code := <-done:
		if code == 0 {
			t.Fatal("ended with exit 0")
		}
	case <-time.After(15 * time.Second):
		t.Fatal("the script outlived its reader")
	}
	_ = errW.Close()
}
