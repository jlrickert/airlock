package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestExpiredSession(t *testing.T) {
	h := newHarness(t)
	var sess Session
	p := filepath.Join(h.config, "airlock", "session.json")
	b, _ := os.ReadFile(p)
	_ = json.Unmarshal(b, &sess)
	sess.Expires = time.Now().Add(-time.Minute)
	b, _ = json.Marshal(sess)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	h.fails("script list", "", ExitError, "the session expired; run airlock login")
}
