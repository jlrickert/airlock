package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jlrickert/airlock/internal/approval"
	"github.com/jlrickert/airlock/internal/owner"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/wire"
)

// deviceEnv is setup with device login on: a GUI at gui.example.com.
func deviceEnv(t *testing.T) (*env, *approval.Devices) {
	e := setup(t)
	devs := &approval.Devices{Interval: time.Millisecond}
	srv := httptest.NewServer((&Server{Owner: &owner.Service{Store: e.st, Vault: e.vs}, Devices: devs, WebURL: "https://gui.example.com"}).Handler())
	t.Cleanup(srv.Close)
	e.srv = srv
	return e, devs
}

func TestDeviceLoginOff(t *testing.T) {
	e := setup(t) // no GUI
	var out map[string]wire.Error
	e.doAs("", "POST", "/device", wire.DeviceStart{Client: "cli"}, http.StatusNotFound, &out)
	if !strings.Contains(out["error"].Message, "--token-stdin") {
		t.Fatalf("no-GUI answer: %+v", out)
	}
}

func TestDeviceLogin(t *testing.T) {
	e, devs := deviceEnv(t)

	var dc wire.DeviceCode
	e.doAs("", "POST", "/device", wire.DeviceStart{Client: "laptop"}, http.StatusOK, &dc)
	if dc.VerificationURI != "https://gui.example.com/device" ||
		dc.VerificationURIComplete != "https://gui.example.com/device?code="+dc.UserCode ||
		dc.ExpiresIn != 600 || dc.Interval != 1 || dc.DeviceCode == "" {
		t.Fatalf("device code: %+v", dc)
	}
	var pe wire.DeviceError
	e.doAs("", "POST", "/device/token", wire.DeviceTokenRequest{DeviceCode: dc.DeviceCode}, http.StatusBadRequest, &pe)
	if pe.Error != approval.Pending {
		t.Fatalf("before approval: %+v", pe)
	}
	dev, ok := devs.Lookup(dc.UserCode)
	if !ok || dev.Client != "laptop" || dev.Addr != "127.0.0.1" {
		t.Fatalf("pending: %+v %v", dev, ok)
	}
	if _, err := devs.Approve(dc.UserCode); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Millisecond)
	var tok wire.DeviceToken
	e.doAs("", "POST", "/device/token", wire.DeviceTokenRequest{DeviceCode: dc.DeviceCode}, http.StatusOK, &tok)
	if !strings.HasPrefix(tok.AccessToken, store.CLIPrefix) || tok.TokenType != "Bearer" ||
		tok.ExpiresIn < 11*3600 || tok.ExpiresIn > 12*3600 {
		t.Fatalf("token: %+v", tok)
	}
	// Handed out once.
	e.doAs("", "POST", "/device/token", wire.DeviceTokenRequest{DeviceCode: dc.DeviceCode}, http.StatusBadRequest, &pe)
	if pe.Error != approval.Expired {
		t.Fatalf("second collection: %+v", pe)
	}

	// The session works on the API, says what it is, and ends on request.
	var si wire.SessionInfo
	e.doAs(tok.AccessToken, "GET", "/session", nil, http.StatusOK, &si)
	if si.Kind != store.TokenCLI || !strings.HasPrefix(si.Name, "cli-") || si.Expires.IsZero() {
		t.Fatalf("session: %+v", si)
	}
	e.doAs(tok.AccessToken, "GET", "/scripts", nil, http.StatusOK, nil)
	e.doAs(e.owner, "DELETE", "/session", nil, http.StatusBadRequest, nil)
	e.doAs(e.agent, "GET", "/session", nil, http.StatusUnauthorized, nil)
	e.doAs(tok.AccessToken, "DELETE", "/session", nil, http.StatusNoContent, nil)
	e.doAs(tok.AccessToken, "GET", "/scripts", nil, http.StatusUnauthorized, nil)

	// CLI sessions are never made through POST /tokens.
	e.do("POST", "/tokens", store.Token{Name: "sneaky", Kind: store.TokenCLI}, http.StatusBadRequest, nil)
}

func TestDeviceLoginDenied(t *testing.T) {
	e, devs := deviceEnv(t)
	var dc wire.DeviceCode
	e.doAs("", "POST", "/device", wire.DeviceStart{Client: "laptop"}, http.StatusOK, &dc)
	if _, err := devs.Deny(dc.UserCode); err != nil {
		t.Fatal(err)
	}
	var pe wire.DeviceError
	e.doAs("", "POST", "/device/token", wire.DeviceTokenRequest{DeviceCode: dc.DeviceCode}, http.StatusBadRequest, &pe)
	if pe.Error != approval.Denied {
		t.Fatalf("denied: %+v", pe)
	}
}

func TestDeviceLoginLimited(t *testing.T) {
	e, _ := deviceEnv(t)
	// Starting logins counts against the address.
	for range 5 {
		e.doAs("", "POST", "/device", wire.DeviceStart{Client: "x"}, http.StatusOK, nil)
	}
	e.doAs("", "POST", "/device", wire.DeviceStart{Client: "x"}, http.StatusTooManyRequests, nil)
	// So does guessing device codes.
	for range 5 {
		e.doAs("", "POST", "/device/token", wire.DeviceTokenRequest{DeviceCode: "guess"}, http.StatusBadRequest, nil)
	}
	e.doAs("", "POST", "/device/token", wire.DeviceTokenRequest{DeviceCode: "guess"}, http.StatusTooManyRequests, nil)
}
