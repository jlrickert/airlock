package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jlrickert/airlock/internal/approval"
)

func TestDevicePage(t *testing.T) {
	var devs *approval.Devices
	h := setup(t, func(c *Config) {
		devs = &approval.Devices{Now: c.Now}
		c.Devices = devs
	})
	expect(t, h.login(testPassword), http.StatusSeeOther)

	code, dev, _, err := devs.Start("airlock CLI on laptop", "192.0.2.7")
	if err != nil {
		t.Fatal(err)
	}
	// The overview points at the waiting login without showing its code.
	w := h.do(req{method: "GET", path: "/"})
	expect(t, w, http.StatusOK, "A CLI login is waiting")
	if strings.Contains(w.Body.String(), dev.UserCode) {
		t.Fatal("overview shows the code")
	}

	w = h.do(req{method: "GET", path: "/device"})
	expect(t, w, http.StatusOK, `name="code"`)
	checkNoInline(t, "/device", w.Body.String())
	expect(t, h.do(req{method: "GET", path: "/device?code=BCDF-GHJK"}), http.StatusUnprocessableEntity, "No login is waiting")

	typed := strings.ToLower(strings.ReplaceAll(dev.UserCode, "-", ""))
	w = h.do(req{method: "GET", path: "/device?code=" + typed})
	expect(t, w, http.StatusOK, dev.UserCode, "airlock CLI on laptop", "192.0.2.7", `action="/device/approve"`, `action="/device/deny"`)
	checkNoInline(t, "/device?code", w.Body.String())

	// Approving needs a recent full sign-in, and comes back to this code.
	h.stale()
	w = h.post("/device/approve", url.Values{"code": {dev.UserCode}})
	reauthRedirect(t, w)
	if loc := w.Header().Get("Location"); loc != "/reauth?next="+url.QueryEscape("/device?code="+dev.UserCode) {
		t.Fatalf("reauth redirect to %q", loc)
	}
	if _, ok := devs.Lookup(dev.UserCode); !ok {
		t.Fatal("stale session approved the login")
	}
	h.refresh()
	w = h.post("/device/approve", url.Values{"code": {dev.UserCode}})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/device?notice=device-approved" {
		t.Fatalf("approve: %d %q %s", w.Code, w.Header().Get("Location"), w.Body)
	}
	if !h.audited("msg=device_approved", `subject="airlock CLI on laptop"`, "client_addr=192.0.2.7") {
		t.Fatalf("audit:\n%s", h.audit)
	}
	out, tok, _, err := devs.Poll(code, func(approval.Device) (string, time.Time, error) { return "alc_x", h.clock.now(), nil })
	if err != nil || out != "" || tok != "alc_x" {
		t.Fatalf("poll after approval: %q %q %v", out, tok, err)
	}
	expect(t, h.post("/device/approve", url.Values{"code": {dev.UserCode}}), http.StatusUnprocessableEntity, "no longer waiting")

	// Denying needs no fresh sign-in.
	code, dev, _, _ = devs.Start("other", "192.0.2.8")
	h.stale()
	w = h.post("/device/deny", url.Values{"code": {dev.UserCode}})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/device?notice=device-denied" {
		t.Fatalf("deny: %d %q", w.Code, w.Header().Get("Location"))
	}
	if out, _, _, _ := devs.Poll(code, nil); out != approval.Denied {
		t.Fatalf("poll after denial: %q", out)
	}

	// Without a session there is nothing to see or approve.
	h.cookie = nil
	if w := h.do(req{method: "GET", path: "/device"}); w.Code != http.StatusSeeOther {
		t.Fatalf("signed out: %d", w.Code)
	}
}

func TestDevicePageOff(t *testing.T) {
	h := setup(t, nil)
	expect(t, h.login(testPassword), http.StatusSeeOther)
	expect(t, h.do(req{method: "GET", path: "/device"}), http.StatusNotFound)
}
