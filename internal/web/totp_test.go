package web

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jlrickert/airlock/internal/passwd"
	"github.com/jlrickert/airlock/internal/totp"
)

// enrol turns TOTP on through the GUI and returns the secret.
func (h *harness) enrol() []byte {
	h.t.Helper()
	expect(h.t, h.do(req{method: "GET", path: "/security/totp"}), 200, "<svg", "otpauth://totp/airlock:owner@localhost?", "Turn TOTP on")
	secret, ok := h.srv.enrol.get(h.session().ID, h.clock.now())
	if !ok {
		h.t.Fatal("no pending secret")
	}
	code := totp.Code(secret, totp.Step(h.clock.now()))
	w := h.post("/security/totp", url.Values{"password": {testPassword}, "code": {code}})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/security?notice=totp-on" {
		h.t.Fatalf("enrol: %d %s", w.Code, w.Body)
	}
	return secret
}

// next moves the clock to the next TOTP step and returns its code.
func (h *harness) next(secret []byte) string {
	h.clock.add(totp.Period)
	return totp.Code(secret, totp.Step(h.clock.now()))
}

func TestTOTPEnrolAndSignIn(t *testing.T) {
	h := setup(t, nil)
	h.login(testPassword)
	expect(t, h.do(req{method: "GET", path: "/security"}), 200, "Set up TOTP")

	// A wrong code or password does not turn it on.
	expect(t, h.do(req{method: "GET", path: "/security/totp"}), 200)
	secret, _ := h.srv.enrol.get(h.session().ID, h.clock.now())
	expect(t, h.post("/security/totp", url.Values{"password": {testPassword}, "code": {"000000"}}), http.StatusUnauthorized, "That code is not right", "<svg")
	expect(t, h.post("/security/totp", url.Values{"password": {"wrong password!"}, "code": {totp.Code(secret, totp.Step(h.clock.now()))}}), http.StatusUnauthorized, "That password is not right")
	if o, _ := h.st.GetOwner(); o.TOTP != nil {
		t.Fatal("TOTP on after refusals")
	}

	secret = h.enrol()
	o, _ := h.st.GetOwner()
	if o.TOTP == nil || o.TOTPLastStep != totp.Step(h.clock.now()) {
		t.Fatalf("owner %+v", o)
	}
	if got, err := passwd.Open(testPassword, totpPurpose, o.TOTP); err != nil || string(got) != string(secret) {
		t.Fatal("stored secret does not open with the password")
	}
	expect(t, h.do(req{method: "GET", path: "/security"}), 200, "Turn TOTP off")
	// Setup is not offered again while TOTP is on.
	if w := h.do(req{method: "GET", path: "/security/totp"}); w.Code != http.StatusSeeOther {
		t.Fatalf("setup while on: %d", w.Code)
	}

	h.post("/logout", url.Values{})
	expect(t, h.login(testPassword), 200, `autocomplete="one-time-code"`, `inputmode="numeric"`)
	if h.cookie != nil || len(h.jar) != 1 {
		t.Fatalf("after password: session %v, jar %v", h.cookie, h.jar)
	}
	// The code used to enrol is not accepted again.
	replay := totp.Code(secret, totp.Step(h.clock.now()))
	expect(t, h.do(req{method: "POST", path: "/login/code", form: url.Values{"code": {replay}}}), http.StatusUnauthorized, "not right")
	w := h.do(req{method: "POST", path: "/login/code", form: url.Values{"code": {h.next(secret)}}})
	if w.Code != http.StatusSeeOther || h.cookie == nil || len(h.jar) != 0 {
		t.Fatalf("code step: %d %s", w.Code, w.Body)
	}
	if h.session().Method != "password+totp" {
		t.Fatalf("method %q", h.session().Method)
	}
}

func TestCodeStepLimits(t *testing.T) {
	h := setup(t, nil)
	h.login(testPassword)
	secret := h.enrol()
	h.post("/logout", url.Values{})

	// The code step expires.
	h.login(testPassword)
	h.clock.add(codeStepTimeout + time.Second)
	expect(t, h.do(req{method: "POST", path: "/login/code", form: url.Values{"code": {h.next(secret)}}}), http.StatusUnauthorized, "expired")

	// Without the password step there is nothing to answer.
	h.jar = map[string]*http.Cookie{}
	expect(t, h.do(req{method: "POST", path: "/login/code", form: url.Values{"code": {h.next(secret)}}}), http.StatusUnauthorized, "expired")

	// The code step does not move to another address.
	h.login(testPassword)
	w := h.do(req{method: "POST", path: "/login/code", form: url.Values{"code": {h.next(secret)}}, remote: "198.51.100.7:1"})
	expect(t, w, http.StatusUnauthorized, "expired")

	// Wrong codes count against the address and end the step.
	h.clock.add(passwd.FailureWindow)
	h.login(testPassword)
	for i := range passwd.MaxFailures {
		w := h.do(req{method: "POST", path: "/login/code", form: url.Values{"code": {"000000"}}})
		expect(t, w, http.StatusUnauthorized)
		if i < passwd.MaxFailures-1 && !strings.Contains(w.Body.String(), "not right") {
			t.Fatalf("try %d: %s", i, w.Body)
		}
	}
	w = h.do(req{method: "POST", path: "/login/code", form: url.Values{"code": {h.next(secret)}}})
	if w.Code == http.StatusSeeOther {
		t.Fatal("signed in after five wrong codes")
	}
}

// TOTP survives a password change: the secret is sealed again under the
// new password.
func TestChangePasswordKeepsTOTP(t *testing.T) {
	h := setup(t, nil)
	h.login(testPassword)
	secret := h.enrol()
	const newPassword = "a brand new owner password"
	form := func(code string) url.Values {
		return url.Values{"password": {testPassword}, "new_password": {newPassword}, "confirm_password": {newPassword}, "code": {code}}
	}
	expect(t, h.post("/security/password", form("000000")), http.StatusUnauthorized, "code is not right")
	if w := h.post("/security/password", form(h.next(secret))); w.Code != http.StatusSeeOther {
		t.Fatalf("change: %d %s", w.Code, w.Body)
	}
	h.post("/logout", url.Values{})
	expect(t, h.login(newPassword), 200, "one-time-code")
	if w := h.do(req{method: "POST", path: "/login/code", form: url.Values{"code": {h.next(secret)}}}); w.Code != http.StatusSeeOther {
		t.Fatalf("code after change: %d", w.Code)
	}
}

func TestDisableTOTP(t *testing.T) {
	h := setup(t, nil)
	h.login(testPassword)
	secret := h.enrol()
	expect(t, h.post("/security/totp/disable", url.Values{"password": {testPassword}, "code": {"000000"}}), http.StatusUnauthorized)
	expect(t, h.post("/security/totp/disable", url.Values{"password": {testPassword}}), http.StatusUnauthorized)
	if w := h.post("/security/totp/disable", url.Values{"password": {testPassword}, "code": {h.next(secret)}}); w.Code != http.StatusSeeOther {
		t.Fatalf("disable: %d %s", w.Code, w.Body)
	}
	if o, _ := h.st.GetOwner(); o.TOTP != nil {
		t.Fatal("TOTP still on")
	}
	h.post("/logout", url.Values{})
	if w := h.login(testPassword); w.Code != http.StatusSeeOther {
		t.Fatalf("sign-in after disable: %d", w.Code)
	}
}

func TestReauthWithTOTP(t *testing.T) {
	h := setup(t, nil)
	h.login(testPassword)
	secret := h.enrol()
	h.clock.add(ReauthWindow + time.Second)
	expect(t, h.do(req{method: "GET", path: "/reauth"}), 200, "one-time-code")
	expect(t, h.post("/reauth", url.Values{"password": {testPassword}}), http.StatusUnauthorized, "code is not right")
	if w := h.post("/reauth", url.Values{"password": {testPassword}, "code": {h.next(secret)}}); w.Code != http.StatusSeeOther {
		t.Fatalf("reauth: %d", w.Code)
	}
	if !h.srv.fresh(h.session()) {
		t.Fatal("session not fresh after reauth")
	}
}

func TestHolder(t *testing.T) {
	var h holder[int]
	now := time.Unix(0, 0)
	h.put("a", 1, now.Add(time.Minute), now)
	if v, ok := h.get("a", now); !ok || v != 1 {
		t.Fatal("get")
	}
	if _, ok := h.get("a", now.Add(time.Minute)); ok {
		t.Fatal("expired value returned")
	}
	for i := range maxHeld + 10 {
		h.put(string(rune('a'+i)), i, now.Add(time.Duration(i+1)*time.Second), now)
	}
	if len(h.m) > maxHeld {
		t.Fatalf("%d held", len(h.m))
	}
}

// Wrong codes from many addresses share one budget.
func TestCodeBudgetAcrossAddresses(t *testing.T) {
	h := setup(t, nil)
	h.login(testPassword)
	secret := h.enrol()
	for i := range maxWrongCodes {
		if err := h.srv.checkCode(fmt.Sprintf("198.51.100.%d", i), secret, "000000"); !errors.Is(err, errBadCode) {
			t.Fatalf("try %d: %v", i, err)
		}
	}
	if err := h.srv.checkCode("203.0.113.9", secret, h.next(secret)); !errors.Is(err, errThrottled) {
		t.Fatalf("right code past the budget: %v", err)
	}
	h.clock.add(passwd.FailureWindow + time.Second)
	if err := h.srv.checkCode("203.0.113.9", secret, h.next(secret)); err != nil {
		t.Fatalf("after the window: %v", err)
	}
}
