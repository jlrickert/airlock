package store

import (
	"path/filepath"
	"sync"
	"testing"
)

func TestTokenUse(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "airlock.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, _, err := st.CreateToken(Token{Name: "ci", Kind: TokenAgent, Tools: Scope{All: true}}); err != nil {
		t.Fatal(err)
	}
	if _, ok := st.TokenUse("ci"); ok {
		t.Fatal("used before any use")
	}
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() { st.NoteTokenUse("ci", "10.0.0.5", "mcp") })
	}
	wg.Wait()
	st.NoteTokenUse("ci", "10.0.0.6", "tunnel")
	if u, ok := st.TokenUse("ci"); !ok || u.Addr != "10.0.0.6" || u.Via != "tunnel" || u.Time.IsZero() {
		t.Fatalf("use = %+v %v", u, ok)
	}
	// A revoked token's use goes with it, so a new token of the same
	// name starts clean.
	if err := st.RevokeToken("ci"); err != nil {
		t.Fatal(err)
	}
	if _, ok := st.TokenUse("ci"); ok {
		t.Fatal("use kept after revoke")
	}
}
