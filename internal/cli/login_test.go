package cli

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jlrickert/airlock/internal/api"
	"github.com/jlrickert/airlock/internal/approval"
	"github.com/jlrickert/airlock/internal/owner"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/wire"
)

// deviceServer is an API with device login on. Each user code it hands
// out is passed to decide, as the owner in the GUI would.
func deviceServer(t *testing.T, h *harness, decide func(devs *approval.Devices, userCode string)) string {
	t.Helper()
	devs := &approval.Devices{Interval: time.Millisecond}
	apiH := (&api.Server{Owner: &owner.Service{Store: h.st}, Devices: devs, WebURL: "https://gui.example.com"}).Handler()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != wire.Prefix+"/device" {
			apiH.ServeHTTP(w, r)
			return
		}
		rec := httptest.NewRecorder()
		apiH.ServeHTTP(rec, r)
		var dc wire.DeviceCode
		if err := json.Unmarshal(rec.Body.Bytes(), &dc); err == nil && dc.UserCode != "" {
			decide(devs, dc.UserCode)
		}
		for k, v := range rec.Header() {
			w.Header()[k] = v
		}
		w.WriteHeader(rec.Code)
		_, _ = w.Write(rec.Body.Bytes())
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func TestDeviceLoginCLI(t *testing.T) {
	h := newHarness(t)
	url := deviceServer(t, h, func(devs *approval.Devices, code string) {
		if _, err := devs.Approve(code); err != nil {
			t.Error(err)
		}
	})
	code, _, errs := h.run("login --server "+url, "")
	if code != 0 || !strings.Contains(errs, "https://gui.example.com/device?code=") || !strings.Contains(errs, "logged in to "+url+" until ") {
		t.Fatalf("login: exit %d\n%s", code, errs)
	}
	var sess Session
	b, _ := os.ReadFile(filepath.Join(h.config, "airlock", "session.json"))
	if err := json.Unmarshal(b, &sess); err != nil || sess.Kind != store.TokenCLI || !strings.HasPrefix(sess.Token, store.CLIPrefix) ||
		sess.Expires.Before(time.Now().Add(11*time.Hour)) {
		t.Fatalf("session: %+v %v", sess, err)
	}
	info, err := h.st.LookupToken(sess.Token)
	if err != nil {
		t.Fatal(err)
	}
	if out := h.ok("whoami", ""); !strings.Contains(out, "CLI session "+info.Name+" at "+url+" until ") {
		t.Fatalf("whoami: %s", out)
	}
	h.ok("script list", "")

	// logout ends the session on the server too.
	h.ok("logout", "")
	if _, err := h.st.LookupToken(sess.Token); err == nil {
		t.Fatal("session still valid after logout")
	}
	h.fails("script list", "", ExitError, "not logged in")
}

func TestDeviceLoginCLIDenied(t *testing.T) {
	h := newHarness(t)
	url := deviceServer(t, h, func(devs *approval.Devices, code string) {
		if _, err := devs.Deny(code); err != nil {
			t.Error(err)
		}
	})
	h.fails("login --server "+url, "", ExitDenied, "login denied")
	// The earlier owner session is untouched.
	h.ok("whoami", "")
}

func TestLoginWithoutGUI(t *testing.T) {
	h := newHarness(t)
	h.fails("login --server "+h.url, "", ExitError, "--token-stdin")
	if out := h.ok("whoami", ""); !strings.Contains(out, "owner token owner at") {
		t.Fatalf("whoami: %s", out)
	}
}

func TestExpiredSession(t *testing.T) {
	h := newHarness(t)
	var sess Session
	p := filepath.Join(h.config, "airlock", "session.json")
	b, _ := os.ReadFile(p)
	_ = json.Unmarshal(b, &sess)
	sess.Kind, sess.Expires = store.TokenCLI, time.Now().Add(-time.Minute)
	b, _ = json.Marshal(sess)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	h.fails("script list", "", ExitError, "the session expired; run airlock login")
}
