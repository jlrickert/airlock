// Package web serves the owner's GUI on its own listener: sign-in, then pages
// for what the CLI does. It is server-rendered HTML with htmx, embedded
// assets, and a Content-Security-Policy that allows no inline script.
package web

import (
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/jlrickert/airlock/internal/approval"
	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/owner"
	"github.com/jlrickert/airlock/internal/passwd"
)

// Session lifetimes.
const (
	// IdleTimeout ends a session nobody has used for this long.
	IdleTimeout = 2 * time.Hour
	// MaxAge ends a session this long after sign-in, used or not.
	MaxAge = 12 * time.Hour
	// ReauthWindow is how recent a full sign-in must be for a sensitive
	// change.
	ReauthWindow = 5 * time.Minute
	// touchEvery limits how often a session's last use is written.
	touchEvery = time.Minute
)

// Config is what the GUI needs from airlockd.
type Config struct {
	// Owner makes the owner's changes and records them, and holds what
	// the GUI reads: the store and vault, what is open, recordings. Its
	// Audit log receives the GUI's own records too (sign-ins, factors).
	Owner *owner.Service
	Log   *slog.Logger
	// BaseURL is where browsers reach the GUI: its origin is the only one
	// whose changes are accepted, and https marks the cookie Secure.
	BaseURL string
	// PublicURL is where agents reach the API and /mcp, without a
	// trailing slash; the token pages print it in commands. Empty shows a
	// placeholder.
	PublicURL string
	// AllowedCIDRs limits client addresses; empty allows any.
	AllowedCIDRs []netip.Prefix
	// TrustedProxies may name the client in X-Forwarded-For.
	TrustedProxies []netip.Prefix
	Version        string
	// Tools runs a tool as the owner, through the agents' call path; nil
	// leaves the run page out.
	Tools owner.ToolRunner
	// Records holds recent audit records for the audit page; nil shows
	// none.
	Records *audit.Ring
	// Devices holds CLI logins waiting for approval on /device; nil
	// leaves the page out.
	Devices *approval.Devices
	// Approvals holds CLI changes waiting for the owner's passkey; nil
	// leaves the approval pages out.
	Approvals *approval.Queue
	// Now is the clock (default time.Now).
	Now func() time.Time
}

// Server is the GUI's handler.
type Server struct {
	cfg     Config
	origin  string
	secure  bool
	limiter *passwd.Limiter
	// codes counts wrong TOTP codes from every address together; asks
	// counts passkey sign-in prompts per address.
	codes   *passwd.Limiter
	asks    *passwd.Limiter
	pending holder[*pendingLogin]
	enrol   holder[[]byte]
	wa      *webauthn.WebAuthn
	// logins holds passkey sign-in challenges, which anyone may ask for;
	// ceremonies holds a signed-in session's, so the first cannot crowd
	// out the second.
	logins     holder[*webauthn.SessionData]
	ceremonies holder[*webauthn.SessionData]
	// runs are the Run page's results, shown again on Back or Reload.
	runs  runStore
	pages map[string]*template.Template
	etags map[string]string
	mux   *http.ServeMux
}

// New checks the configuration and builds the GUI.
func New(cfg Config) (*Server, error) {
	if cfg.Owner == nil || cfg.Owner.Store == nil || cfg.Owner.Vault == nil {
		return nil, errors.New("web: the owner service with its store and vault is required")
	}
	u, err := url.Parse(cfg.BaseURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, fmt.Errorf("web: base_url %q is not an http or https origin", cfg.BaseURL)
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	s := &Server{
		cfg:     cfg,
		origin:  u.Scheme + "://" + strings.ToLower(u.Host),
		secure:  u.Scheme == "https",
		limiter: passwd.NewLimiter(cfg.Now),
		codes:   passwd.NewLimiterMax(cfg.Now, maxWrongCodes),
		asks:    passwd.NewLimiterMax(cfg.Now, maxPasskeyAsks),
		logins:  holder[*webauthn.SessionData]{max: maxLoginPrompts},
	}
	if s.wa, err = newWebAuthn(s.origin); err != nil {
		return nil, fmt.Errorf("web: passkeys: %w", err)
	}
	if s.pages, err = parsePages(); err != nil {
		return nil, err
	}
	s.routes()
	return s, nil
}

func (s *Server) routes() {
	m := http.NewServeMux()
	m.Handle("GET /static/", s.staticFiles())
	m.HandleFunc("GET /login", s.loginPage)
	m.HandleFunc("POST /login", s.login)
	m.HandleFunc("POST /login/code", s.loginCode)
	m.HandleFunc("POST /login/passkey/options", s.passkeyLoginOptions)
	m.HandleFunc("POST /login/passkey", s.passkeyLogin)
	page := func(pattern string, h http.HandlerFunc) { m.Handle(pattern, s.signedIn(h)) }
	page("POST /logout", s.logout)
	page("GET /{$}", s.overview)
	page("GET /reauth", s.reauthPage)
	page("POST /reauth", s.reauth)
	page("GET /security", s.securityPage)
	page("GET /security/ssh", s.securityPage)
	page("GET /security/cli", s.securityPage)
	page("GET /security/sessions", s.securityPage)
	page("POST /security/ssh-endpoint", s.setSSHEndpoint)
	page("POST /security/password", s.changePassword)
	page("GET /security/totp", s.totpPage)
	page("POST /security/totp", s.enableTOTP)
	page("POST /security/totp/disable", s.disableTOTP)
	page("POST /reauth/passkey/options", s.passkeyReauthOptions)
	page("POST /reauth/passkey", s.passkeyReauth)
	page("POST /security/passkeys/rename", s.renamePasskey)
	page("POST /security/ssh-keys", s.addSSHKey)
	page("POST /security/ssh-keys/delete", s.deleteSSHKey)
	page("POST /security/ssh-certs/revoke", s.revokeSSHCert)
	page("GET /scripts", s.scriptsPage)
	page("GET /scripts/new", s.newScript)
	page("POST /scripts", s.createScript)
	page("POST /scripts/validate", s.validateScript)
	page("GET /scripts/{name}", s.scriptPage)
	page("GET /scripts/{name}/source", s.scriptPage)
	page("GET /scripts/{name}/history", s.scriptPage)
	page("GET /scripts/{name}/access", s.scriptPage)
	page("POST /scripts/{name}", s.updateScript)
	page("GET /scripts/{name}/edit", s.editScript)
	page("GET /scripts/{name}/diff", s.diffScript)
	page("POST /scripts/{name}/tags", s.saveScriptTags)
	page("POST /scripts/{name}/rollback", s.rollbackScript)
	page("POST /scripts/{name}/delete", s.deleteScript)
	page("GET /builtins/{name}", s.builtinPage)
	page("GET /settings", s.settingsPage)
	page("GET /settings/connections", s.settingsPage)
	page("POST /settings/appearance", s.saveAppearance)
	page("POST /settings/connections", s.saveConnectionDefaults)
	page("GET /vault", s.vaultPage)
	page("POST /vault/unlock", s.unlockVault)
	page("GET /connections", s.connectionsPage)
	page("GET /connections/new", s.newConnectionPage)
	page("GET /connections/import", s.importConnectionsPage)
	page("GET /connections/{name}", s.connectionPage)
	page("GET /connections/{name}/settings", s.connectionPage)
	page("GET /connections/{name}/settings/json", s.connectionPage)
	page("POST /connections/{name}/settings/json/check", s.checkConnJSON)
	page("GET /connections/{name}/tools", s.connectionPage)
	page("GET /connections/{name}/activity", s.connectionPage)
	page("POST /connections/{name}", s.updateConnection)
	page("POST /connections/{name}/test", s.testConnection)
	page("POST /connections/{name}/uninstall", s.uninstallConnection)
	page("POST /connections/{name}/unblock", s.unblockConnection)
	page("POST /connections/{name}/delete", s.deleteConnection)
	page("POST /connections/{name}/secrets", s.setSecret)
	page("POST /connections/{name}/edit/{part}", s.editConnectionPart)
	page("POST /connections/{name}/secrets/{secret}/delete", s.deleteSecret)
	page("GET /credentials", s.credentialsPage)
	page("GET /credentials/new", s.newCredentialPage)
	page("GET /credentials/import", s.importCredentialsPage)
	page("GET /credentials/{name}", s.credentialPage)
	page("GET /audit", s.auditPage)
	page("GET /audit/wait", s.auditWaitRows)
	page("GET /run/{tool}", s.runPage)
	page("POST /run/{tool}", s.runToolNow)
	page("GET /run/output/{id}", s.runOutput)
	page("GET /tokens", s.tokensPage)
	page("GET /tokens/new", s.newTokenPage)
	page("POST /tokens/new/reach", s.tokenReach)
	page("GET /tokens/{name}", s.tokenPage)
	page("GET /tokens/{name}/settings", s.tokenPage)
	page("GET /tokens/{name}/tools", s.tokenPage)
	page("GET /tokens/{name}/activity", s.tokenPage)
	page("POST /tokens/{name}/revoke", s.revokeToken)
	if s.cfg.Owner.Tunnels != nil {
		page("GET /tunnels", s.tunnelsPage)
		page("GET /tunnels/{tab}", s.tunnelsPage)
		page("GET /tunnels/lists", s.tunnelLists)
		page("POST /tunnels/end", s.endTunnel)
		page("POST /tunnels/revoke", s.revokeGrant)
		page("POST /tunnels/ssh/end", s.endSSHSession)
	}
	if s.cfg.Owner.Databases != nil {
		page("GET /databases", s.dbserversPage)
		page("GET /databases/new", s.newDBServerPage)
		page("GET /databases/{name}", s.dbserverPage)
		page("GET /databases/{name}/about", s.dbserverPage)
		page("GET /databases/{name}/settings", s.dbserverPage)
		page("POST /databases/{name}/test", s.testDBServer)
		page("POST /databases/{name}/delete", s.deleteDBServer)
		page("POST /databases/{name}/create", s.createDatabase)
		page("GET /databases/{name}/database", s.databasePage)
		page("POST /databases/{name}/drop", s.dropDatabase)
		page("GET /policies", s.policiesPage)
		page("GET /policies/new", s.newPolicyPage)
		page("GET /policies/{name}", s.policyPage)
		page("GET /jobs", s.jobsPage)
		page("GET /jobs/list", s.jobsList)
		page("GET /jobs/new", s.newJobPage)
		page("GET /jobs/names", s.databaseNames)
		page("POST /jobs", s.startJob)
		page("GET /jobs/{id}", s.jobPage)
		page("GET /jobs/{id}/state", s.jobState)
		page("POST /jobs/{id}/stop", s.stopJob)
		page("GET /backups", s.backupsPage)
		page("GET /backups/{id}", s.backupPage)
		page("POST /backups/{id}/delete", s.deleteBackup)
		page("GET /tokens/{name}/databases", s.tokenPage)
		page("POST /tokens/{name}/databases/remove", s.removeGrant)
	}
	if s.cfg.Owner.Recordings != nil {
		page("GET /recordings", s.recordingsPage)
		page("GET /recordings/open", s.openShellList)
		page("POST /recordings/end", s.endShell)
	}
	if s.cfg.Devices != nil {
		page("GET /device", s.devicePage)
		page("POST /device/approve", s.approveDevice)
		page("POST /device/deny", s.denyDevice)
	}
	if s.cfg.Approvals != nil {
		page("GET /approvals", s.approvalsPage)
		page("GET /approvals/{id}", s.approvalPage)
		page("POST /approvals/{id}/options", s.approvalOptions)
		page("POST /approvals/{id}/approve", s.approveChange)
		page("POST /approvals/{id}/deny", s.denyChange)
		page("POST /security/cli-approval", s.setCLIApproval)
	}
	fresh := func(pattern string, h http.HandlerFunc) { m.Handle(pattern, s.signedIn(s.requireFresh(h))) }
	fresh("POST /security/sessions/end", s.endSessions)
	fresh("POST /security/passkeys/options", s.passkeyRegisterOptions)
	fresh("POST /security/passkeys", s.passkeyRegister)
	fresh("POST /security/passkeys/delete", s.deletePasskey)
	fresh("POST /security/password-login", s.setPasswordLogin)
	// Creating a connection pins a host key and points a credential at a
	// host, like a re-key.
	fresh("POST /connections", s.createConnection)
	fresh("POST /connections/import", s.importConnections)
	fresh("POST /credentials", s.createCredential)
	fresh("POST /credentials/import", s.importCredentials)
	fresh("POST /credentials/export", s.exportCredentials)
	fresh("POST /credentials/{name}/delete", s.deleteCredential)
	fresh("POST /tokens", s.createToken)
	fresh("POST /tokens/{name}", s.updateToken)
	if s.cfg.Owner.Databases != nil {
		// These say where a password is sent, and what agents are kept from.
		fresh("POST /databases", s.createDBServer)
		fresh("POST /databases/{name}", s.updateDBServer)
		fresh("POST /policies", s.createPolicy)
		fresh("POST /policies/{name}", s.updatePolicy)
		fresh("POST /policies/{name}/delete", s.deletePolicy)
		fresh("POST /databases/{name}/password", s.setDatabasePassword)
		fresh("POST /tokens/{name}/databases", s.addGrant)
	}
	page("POST /connections/{name}/settings/json", s.saveConnJSON)
	fresh("POST /connections/{name}/rekey", s.rekeyConnection)
	fresh("POST /connections/{name}/rekey/confirm", s.pinHostKey)
	if s.cfg.Owner.Recordings != nil {
		// Transcripts hold what was typed, passwords included.
		fresh("POST /recordings/{id}/download", s.downloadRecording)
		// and viewing shows what was printed.
		fresh("GET /recordings/{id}", s.recordingPage)
		fresh("GET /recordings/{id}/stream", s.recordingStream)
	}
	m.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		s.notFound(w, r)
	})
	s.mux = m
}

// Handler returns the GUI with its middleware: the address check, the
// security headers, cross-origin refusal, and the session.
func (s *Server) Handler() http.Handler {
	return s.guard(s.mux)
}
