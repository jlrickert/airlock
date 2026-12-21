package cli

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/jlrickert/airlock/internal/api"
	"github.com/jlrickert/airlock/internal/owner"
	"github.com/jlrickert/airlock/internal/sshkey"
	"github.com/jlrickert/airlock/internal/wire"
)

func TestSSHCertCommands(t *testing.T) {
	h := newHarness(t)
	h.fails("sshcert list", "", ExitNotFound, "SSH endpoint is not enabled")

	// The same store behind an API that has the SSH endpoint on.
	h.ok("credential create key --type ssh_key", "")
	h.ok("connection create web-1 --host 10.0.0.1 --user deploy --credential key --tunnel-port 5432 --host-key-fingerprint "+h.fp, "")
	h.ok("connection create web-2 --host 10.0.0.2 --user deploy --credential key --tunnel-port 8080 --host-key-fingerprint "+h.fp, "")
	srv := httptest.NewServer((&api.Server{Owner: &owner.Service{Store: h.st, Vault: h.vs, SSHEndpoint: &wire.SSHEndpointInfo{Listen: ":2222", Fingerprint: "SHA256:host"}}}).Handler())
	t.Cleanup(srv.Close)
	h.ok("login --server "+srv.URL+" --token-stdin", h.owner+"\n")
	h.url = srv.URL

	if out := h.ok("sshcert list", ""); !strings.Contains(out, "authority: none yet") || !strings.Contains(out, "8h0m0s by default, 24h0m0s at most") {
		t.Fatalf("empty list:\n%s", out)
	}
	if out := h.ok("status", ""); !strings.Contains(out, "host key SHA256:host") || strings.Contains(out, "ssh certs:") {
		t.Fatalf("status before any certificate:\n%s", out)
	}

	// The default key is found in ~/.ssh, and the certificate lands next to it.
	home := t.TempDir()
	h.env = map[string]string{"HOME": home}
	h.fails("sshcert issue", "", ExitUsage, "give one with --key")
	mine, _ := sshkey.Generate("me@laptop")
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	pub := filepath.Join(home, ".ssh", "id_ed25519.pub")
	if err := os.WriteFile(pub, []byte(mine.Public+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := h.run("sshcert issue --connection web-1 --ttl 30m", "")
	certPath := filepath.Join(home, ".ssh", "id_ed25519-cert.pub")
	if code != 0 || !strings.Contains(errOut, "saved to "+certPath) || !strings.Contains(errOut, "for: web-1") {
		t.Fatalf("issue: %d %s", code, errOut)
	}
	data, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	pk, _, _, _, err := ssh.ParseAuthorizedKey(data)
	if err != nil {
		t.Fatal(err)
	}
	cert, ok := pk.(*ssh.Certificate)
	if !ok || strings.Join(cert.ValidPrincipals, ",") != "web-1" || ssh.FingerprintSHA256(cert.Key) != mine.Fingerprint ||
		cert.ValidBefore-cert.ValidAfter != 31*60 {
		t.Fatalf("certificate %+v", cert)
	}

	// --key takes the private key's path too; --out says where; no --connection means all.
	other := filepath.Join(t.TempDir(), "cert.pub")
	h.ok("sshcert issue --key "+strings.TrimSuffix(pub, ".pub")+" --out "+other, "")
	if data, err := os.ReadFile(other); err != nil || !strings.Contains(string(data), "-cert-v01@openssh.com") {
		t.Fatalf("--out: %v %q", err, data)
	}
	h.fails("sshcert issue --ttl 48h", "", ExitError, "at most 24h")
	h.fails("sshcert issue --ttl soon", "", ExitUsage, "--ttl")
	h.fails("sshcert issue --connection nope", "", ExitError, "no connection nope")
	h.fails("sshcert issue extra", "", ExitUsage, "unexpected argument")

	// status names the authority once it exists.
	if out := h.ok("status", ""); !strings.Contains(out, "ssh certs:    signed by SHA256:") {
		t.Fatalf("status after a certificate:\n%s", out)
	}

	list := h.ok("sshcert list", "")
	if !strings.Contains(list, "authority: SHA256:") || strings.Count(list, "valid") != 2 || !strings.Contains(list, "web-1,web-2") ||
		!strings.Contains(list, mine.Fingerprint) {
		t.Fatalf("list:\n%s", list)
	}
	h.wantComplete([]string{"1", "2"}, "sshcert", "revoke", "")
	h.ok("sshcert revoke 1", "")
	if list := h.ok("sshcert list", ""); strings.Count(list, "revoked") != 1 {
		t.Fatalf("after revoke:\n%s", list)
	}
	h.wantComplete([]string{"2"}, "sshcert", "revoke", "")
	h.fails("sshcert revoke 99", "", ExitNotFound, "")
	h.fails("sshcert revoke laptop", "", ExitUsage, "serial")
	if out := h.ok("sshcert list --json", ""); !strings.Contains(out, `"certificates"`) || strings.Contains(out, "sealed") {
		t.Fatalf("json: %s", out)
	}
}

func TestCredentialGenerateCA(t *testing.T) {
	h := newHarness(t)
	code, out, errOut := h.run("credential create ca --type ssh_ca --ttl 10m --source-address 203.0.113.7 --source-address 10.1.2.3/16", "")
	if code != 0 {
		t.Fatalf("create --type ssh_ca: %d %s", code, errOut)
	}
	// stdout is the public key alone, so it can be piped to a file.
	pub := strings.TrimSpace(out)
	pk, comment, _, _, err := ssh.ParseAuthorizedKey([]byte(pub))
	if err != nil || strings.Contains(pub, "\n") || comment != "airlock-ca:ca" {
		t.Fatalf("stdout %q: %v", out, err)
	}
	for _, want := range []string{"certificates last 10m0s", "TrustedUserCAKeys /etc/ssh/airlock_ca.pub", "cert-authority " + pub,
		"airlock never touches", "keep working"} {
		if !strings.Contains(errOut, want) {
			t.Errorf("stderr lacks %q:\n%s", want, errOut)
		}
	}
	c, err := h.st.GetCredential("ca")
	if err != nil || c.Kind != "ssh_ca" || c.Fingerprint != ssh.FingerprintSHA256(pk) || c.TTL().String() != "10m0s" ||
		strings.Join(c.SourceAddresses, ",") != "203.0.113.7/32,10.1.0.0/16" {
		t.Fatalf("stored %+v %v", c, err)
	}
	show := h.ok("credential show ca", "")
	for _, want := range []string{"kind:        ssh_ca", "cert ttl:    10m0s", "used from:   203.0.113.7/32, 10.1.0.0/16", "cert-authority " + pub} {
		if !strings.Contains(show, want) {
			t.Errorf("show lacks %q:\n%s", want, show)
		}
	}
	if strings.Contains(show, "PRIVATE") {
		t.Fatal("show prints the private key")
	}
	if list := h.ok("credential list", ""); !strings.Contains(list, "ssh_ca") {
		t.Fatalf("list:\n%s", list)
	}
	h.fails("credential create ca --type ssh_ca", "", ExitError, "exists")
	h.fails("credential create short --type ssh_ca --ttl 5s", "", ExitError, "between 1m0s and 24h0m0s")
	h.fails("credential create far --type ssh_ca --source-address nowhere", "", ExitError, "not an address or CIDR")
	h.ok("credential create plain --type ssh_ca", "")
	if c, _ := h.st.GetCredential("plain"); c.TTL().String() != "5m0s" || len(c.SourceAddresses) != 0 {
		t.Fatalf("defaults %+v", c)
	}

	// A connection uses it like any credential, and it survives a bundle.
	h.ok("connection create web-1 --host 10.0.0.1 --user deploy --credential ca --host-key-fingerprint "+h.fp, "")
	bundle := filepath.Join(h.dir, "ca.bundle")
	h.ok("credential export --file "+bundle+" --bundle-passphrase-stdin", "a long bundle passphrase\n")
	h.ok("credential import --file "+bundle+" --bundle-passphrase-stdin --replace", "a long bundle passphrase\n")
	back, err := h.st.GetCredential("ca")
	if err != nil || back.Kind != "ssh_ca" || back.Fingerprint != c.Fingerprint || back.TTL() != c.TTL() ||
		strings.Join(back.SourceAddresses, ",") != strings.Join(c.SourceAddresses, ",") {
		t.Fatalf("after the bundle round trip %+v %v", back, err)
	}
}
