//go:build integration

package itest

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// testSecrets: web-1's PGPASSWORD is a connection secret (seed.sh sets it),
// which db_size reads as AIRLOCK_SECRET_PGPASSWORD. A script that prints a
// secret shows the agent [redacted], with the runner and without, and the
// owner's CLI never shows a value.
func testSecrets(t *testing.T) {
	a := connectAgent(t)
	res, body := a.call("db_size", map[string]any{"target": "web-1"})
	if out, _ := body["stdout"].(string); res.IsError || !strings.Contains(out, "app|") {
		t.Errorf("db_size with the secret: %v", body)
	}

	const canary = "itest-secret-canary-3141"
	for _, conn := range []string{"web-2", "web-2-bare"} {
		if out, err := cliIn(bytes.NewReader([]byte(canary+"\n")), "secret", "set", "ITEST", "--connection", conn, "--stdin"); err != nil {
			t.Fatalf("secret set %s: %v\n%s", conn, err, out)
		}
		defer cli(t, "secret", "delete", "ITEST", "--connection", conn)
	}
	dir := t.TempDir()
	def := `{"name": "itest_secret", "type": "shell", "description": "Prints a secret.",
	  "params": {"type": "object", "additionalProperties": false, "properties": {}}}`
	if err := os.WriteFile(filepath.Join(dir, "tool.json"), []byte(def), 0o600); err != nil {
		t.Fatal(err)
	}
	body2 := "echo \"out $AIRLOCK_SECRET_ITEST\"\necho \"err $AIRLOCK_SECRET_ITEST\" >&2\n" +
		"[ \"$AIRLOCK_SECRET_ITEST\" = " + canary + " ] && echo match\nexit 3\n"
	if err := os.WriteFile(filepath.Join(dir, "script"), []byte(body2), 0o600); err != nil {
		t.Fatal(err)
	}
	cli(t, "script", "create", "itest_secret", "--type", "shell",
		"--def", filepath.Join(dir, "tool.json"), "--body", filepath.Join(dir, "script"))
	defer cli(t, "script", "delete", "itest_secret")
	eventually(t, 10*time.Second, "itest_secret to be listed", func() bool { return slices.Contains(a.tools(), "itest_secret") })
	for _, conn := range []string{"web-2", "web-2-bare"} {
		res, body := a.call("itest_secret", map[string]any{"target": conn})
		raw, _ := json.Marshal(res)
		if strings.Contains(string(raw), canary) {
			t.Errorf("%s: the agent saw the secret: %s", conn, raw)
		}
		if body["stdout"] != "out [redacted]\nmatch\n" || body["stderr"] != "err [redacted]\n" {
			t.Errorf("%s: %v", conn, body)
		}
	}
	for _, args := range [][]string{{"connection", "show", "web-2"}, {"secret", "list", "--connection", "web-2", "--json"}, {"connection", "list", "--json"}} {
		if out := cli(t, args...); strings.Contains(out, canary) {
			t.Errorf("airlock %s shows the value", strings.Join(args, " "))
		}
	}
}
