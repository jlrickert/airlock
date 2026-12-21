package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jlrickert/airlock/internal/approval"
	"github.com/jlrickert/airlock/internal/owner"
	"github.com/jlrickert/airlock/internal/sshkey"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/wire"
)

// certEnv is setup with the SSH endpoint on: web-1 has a tunnel port,
// web-2 allows shells, web-3 offers the endpoint nothing.
func certEnv(t *testing.T, mod func(*Server)) *env {
	e := setup(t)
	k, err := e.vs.Keyring()
	if err != nil {
		t.Fatal(err)
	}
	key, _ := sshkey.Generate("")
	if _, err := e.st.PutCredential(store.Credential{Name: "key", Kind: store.CredentialSSHKey, PublicKey: key.Public}, key.Private, k, false); err != nil {
		t.Fatal(err)
	}
	for _, c := range []store.Connection{
		{Name: "web-1", Host: "10.0.0.1", User: "deploy", Credential: "key", TunnelPorts: []int{5432}},
		{Name: "web-2", Host: "10.0.0.2", User: "deploy", Credential: "key", AllowShell: true},
		{Name: "web-3", Host: "10.0.0.3", User: "deploy", Credential: "key"},
	} {
		if _, err := e.st.CreateConnection(c); err != nil {
			t.Fatal(err)
		}
	}
	s := &Server{Owner: &owner.Service{Store: e.st, Vault: e.vs, Transport: e.tr, SSHEndpoint: &wire.SSHEndpointInfo{Listen: ":2222", Fingerprint: "SHA256:host"}}}
	if mod != nil {
		mod(s)
	}
	e.srv = httptest.NewServer(s.Handler())
	t.Cleanup(e.srv.Close)
	return e
}

func TestSSHCertsAPI(t *testing.T) {
	e := certEnv(t, nil)
	mine, _ := sshkey.Generate("me@laptop")

	var l wire.SSHCertList
	e.do("GET", "/sshcerts", nil, http.StatusOK, &l)
	if l.CA != nil || len(l.Certificates) != 0 || l.DefaultTTL != "8h0m0s" || l.MaxTTL != "24h0m0s" {
		t.Fatalf("before any issue: %+v", l)
	}

	// Without shells, only the connection with tunnel ports is served.
	var got wire.SSHCertIssued
	e.do("POST", "/sshcerts", wire.SSHCertRequest{PublicKey: mine.Public}, http.StatusCreated, &got)
	if got.Serial == 0 || got.KeyID != "owner:"+strconv.FormatUint(got.Serial, 10) || strings.Join(got.Connections, ",") != "web-1" ||
		got.Fingerprint != mine.Fingerprint || got.IssuedBy != "owner" {
		t.Fatalf("issued: %+v", got)
	}
	if d := time.Until(got.Expires); d < 7*time.Hour+59*time.Minute || d > 8*time.Hour {
		t.Fatalf("expires in %s, want 8h", d)
	}
	pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(got.Certificate))
	if err != nil {
		t.Fatal(err)
	}
	cert, ok := pk.(*ssh.Certificate)
	if !ok || cert.CertType != ssh.UserCert || cert.Serial != got.Serial || cert.KeyId != got.KeyID ||
		strings.Join(cert.ValidPrincipals, ",") != "web-1" || ssh.FingerprintSHA256(cert.Key) != mine.Fingerprint {
		t.Fatalf("certificate: %+v", cert)
	}
	if _, pty := cert.Extensions["permit-pty"]; !pty || len(cert.Extensions) != 2 || len(cert.CriticalOptions) != 0 {
		t.Fatalf("extensions %v, options %v", cert.Extensions, cert.CriticalOptions)
	}
	if int64(cert.ValidBefore) != got.Expires.Unix() || time.Unix(int64(cert.ValidAfter), 0).After(time.Now()) {
		t.Fatalf("validity %d..%d, record %s", cert.ValidAfter, cert.ValidBefore, got.Expires)
	}
	e.do("GET", "/sshcerts", nil, http.StatusOK, &l)
	if l.CA == nil || len(l.Certificates) != 1 {
		t.Fatalf("after issue: %+v", l)
	}
	ca, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(l.CA.PublicKey))
	if !bytes.Equal(cert.SignatureKey.Marshal(), ca.Marshal()) {
		t.Fatal("not signed by the listed authority")
	}
	if b, _ := json.Marshal(l); strings.Contains(string(b), "sealed") || strings.Contains(string(b), "PRIVATE") {
		t.Fatalf("listing shows the authority's key: %s", b)
	}

	// Refusals.
	for name, req := range map[string]wire.SSHCertRequest{
		"not a key":        {PublicKey: "nope"},
		"a certificate":    {PublicKey: got.Certificate},
		"unknown":          {PublicKey: mine.Public, Connections: []string{"nope"}},
		"nothing to offer": {PublicKey: mine.Public, Connections: []string{"web-3"}},
		"shells are off":   {PublicKey: mine.Public, Connections: []string{"web-2"}},
		"too long":         {PublicKey: mine.Public, TTL: "25h"},
		"too short":        {PublicKey: mine.Public, TTL: "5s"},
		"bad ttl":          {PublicKey: mine.Public, TTL: "soon"},
	} {
		var fail struct{ Error wire.Error }
		e.do("POST", "/sshcerts", req, http.StatusBadRequest, &fail)
		if fail.Error.Message == "" {
			t.Errorf("%s: no message", name)
		}
	}
	e.doAs(e.agent, "POST", "/sshcerts", wire.SSHCertRequest{PublicKey: mine.Public}, http.StatusUnauthorized, nil)
	e.doAs(e.agent, "GET", "/sshcerts", nil, http.StatusUnauthorized, nil)

	var rec store.SSHCert
	e.do("DELETE", "/sshcerts/"+strconv.FormatUint(got.Serial, 10), nil, http.StatusOK, &rec)
	if rec.Revoked.IsZero() {
		t.Fatalf("revoked: %+v", rec)
	}
	e.do("DELETE", "/sshcerts/999", nil, http.StatusNotFound, nil)
	e.do("DELETE", "/sshcerts/abc", nil, http.StatusBadRequest, nil)

	// Sealed: nothing can be signed, but the list still reads.
	e.vs.Set(nil)
	e.do("POST", "/sshcerts", wire.SSHCertRequest{PublicKey: mine.Public}, http.StatusServiceUnavailable, nil)
	e.do("GET", "/sshcerts", nil, http.StatusOK, &l)
}

func TestSSHCertLimitsAndApproval(t *testing.T) {
	e := certEnv(t, func(s *Server) {
		s.Owner.SSHCertMaxTTL = 2 * time.Hour
		s.Approvals, s.WebURL = &approval.Queue{}, "https://gui.example.com"
	})
	mine, _ := sshkey.Generate("")
	// No passkey yet, so nothing is held: the default is capped at the gateway's most.
	var got wire.SSHCertIssued
	e.do("POST", "/sshcerts", wire.SSHCertRequest{PublicKey: mine.Public}, http.StatusCreated, &got)
	if d := time.Until(got.Expires); d > 2*time.Hour || d < 119*time.Minute {
		t.Fatalf("default lifetime %s, want the gateway's 2h", d)
	}
	e.do("POST", "/sshcerts", wire.SSHCertRequest{PublicKey: mine.Public, TTL: "3h"}, http.StatusBadRequest, nil)

	// With a passkey, issuing waits for it; revoking does not.
	if err := e.st.AddPasskey(store.Passkey{ID: "pk", Name: "laptop", Credential: json.RawMessage(`{}`)}); err != nil {
		t.Fatal(err)
	}
	var held wire.ApprovalStatus
	e.do("POST", "/sshcerts", wire.SSHCertRequest{PublicKey: mine.Public, TTL: "30m"}, http.StatusAccepted, &held)
	if list, _ := e.st.ListSSHCerts(); held.Approval.ID == "" || len(list) != 1 {
		t.Fatalf("not held: %+v, %d certificates", held, len(list))
	}
	e.do("DELETE", "/sshcerts/"+strconv.FormatUint(got.Serial, 10), nil, http.StatusOK, nil)
}

func TestSSHCertsNeedTheEndpoint(t *testing.T) {
	e := setup(t)
	e.do("GET", "/sshcerts", nil, http.StatusNotFound, nil)
	e.do("POST", "/sshcerts", wire.SSHCertRequest{PublicKey: "x"}, http.StatusNotFound, nil)
}
