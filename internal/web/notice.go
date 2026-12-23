package web

import (
	"net/http"
	"net/url"
	"strings"
)

// notices are the messages a page shows after a change, by the key in its
// ?notice= parameter, so no text from the address reaches the page.
var notices = map[string]string{ // #nosec G101 -- messages shown after a change, not credentials
	"password":             "Password changed. Your other sessions have ended.",
	"totp-on":              "TOTP is on. Sign-in now asks for a code.",
	"totp-off":             "TOTP is off.",
	"session-ended":        "Session ended.",
	"others-ended":         "All other sessions have ended.",
	"passkey-added":        "Passkey added.",
	"passkey-renamed":      "Passkey renamed.",
	"passkey-removed":      "Passkey removed.",
	"password-on":          "Password sign-in is on.",
	"password-off":         "Password sign-in is off. Sign in with a passkey from now on.",
	"script-saved":         "Saved. The new version is live.",
	"script-tags-saved":    "Tags saved, as a new version.",
	"vault-unlocked":       "Vault unlocked.",
	"connection-saved":     "Connection saved.",
	"settings-saved":       "Settings saved.",
	"secret-set":           "Secret saved. Scripts get it from their next run.",
	"secret-removed":       "Secret removed.",
	"connection-deleted":   "Connection deleted.",
	"connection-unblocked": "Unblocked. The next call tries to log in again.",
	"runner-removed":       "Removed everything airlock placed on the server.",
	"host-key-pinned":      "Host key pinned.",
	"credential-saved":     "Credential saved.",
	"credential-deleted":   "Credential deleted.",
	"dbserver-saved":       "Database server saved.",
	"dbserver-deleted":     "Database server forgotten. Its databases and their backups stay.",
	"database-made":        "Database made.",
	"policy-saved":         "Policy saved. Agents are held to it now.",
	"policy-deleted":       "Policy deleted. Agents are no longer held to it.",
	"database-password":    "Password saved. The next login uses it.",
	"database-granted":     "Grant added.",
	"database-ungranted":   "Grant removed. Transfers that needed it stop within a few seconds.",
	"database-grant-gone":  "That grant had already been removed.",
	"job-started":          "Started. It goes on when you leave this page.",
	"job-stopped":          "Stopped. What it had already written stays.",
	"backup-deleted":       "Backup deleted.",
	"token-saved":          "Token saved.",
	"token-revoked":        "Token revoked. Agents using it are refused from now on.",
	"device-approved":      "Login approved. The terminal finishes signing in within a few seconds.",
	"device-denied":        "Login denied. The terminal is told so.",
	"change-approved":      "Change approved. It runs now, and the terminal gets its result.",
	"change-denied":        "Change denied. Nothing was changed, and the terminal is told so.",
	"change-gone":          "That change is no longer waiting: it was decided or it expired.",
	"approval-on":          "CLI changes now wait for your passkey.",
	"ssh-key-added":        "SSH key added. It can open tunnels through the SSH endpoint now.",
	"ssh-endpoint-on":      "The SSH endpoint is on.",
	"ssh-endpoint-off":     "The SSH endpoint is off. Its open sessions end within a few seconds.",
	"ssh-keys-on":          "Registered keys can log in to the SSH endpoint.",
	"ssh-keys-off":         "Registered keys can no longer log in to the SSH endpoint. Their open sessions end within a few seconds.",
	"ssh-certs-on":         "Certificates can log in to the SSH endpoint.",
	"ssh-certs-off":        "Certificates can no longer log in to the SSH endpoint. Their open sessions end within a few seconds.",
	"ssh-key-removed":      "SSH key removed. Its open tunnels close within a few seconds.",
	"ssh-cert-revoked":     "Certificate revoked. Its sessions end within a few seconds.",
	"approval-off":         "CLI changes no longer wait for your passkey.",
	"tunnel-ended":         "Tunnel ended. Its client sees the connection close.",
	"tunnel-gone":          "That tunnel had already closed.",
	"grant-revoked":        "Grant revoked. Tunnels opened with it close within a few seconds.",
	"grant-gone":           "That grant had already ended.",
	"ssh-session-ended":    "SSH session ended, with everything open on it.",
	"ssh-session-gone":     "That SSH session had already ended.",
	"shell-ended":          "Session ended. Its client is told so, and the recording is closed.",
	"shell-gone":           "That session had already ended.",
	"script-rolled-back":   "Done. That version is live now.",
	"script-deleted":       "Script deleted.",
}

// noticeURL is path with the notice to show there. A #fragment in path
// stays last; a ?query keeps its parameters.
func noticeURL(path, key string) string {
	path, frag, hasFrag := strings.Cut(path, "#")
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	u := path + sep + "notice=" + url.QueryEscape(key)
	if hasFrag {
		u += "#" + frag
	}
	return u
}

// redirectNotice sends the browser on to path after a change, to show the
// notice key there. path is built by the page address helpers, never
// taken from the request; anything but a path on this site goes to the
// overview.
func redirectNotice(w http.ResponseWriter, r *http.Request, path, key string) {
	if !localPath(path) {
		path = "/"
	}
	http.Redirect(w, r, noticeURL(path, key), http.StatusSeeOther) // #nosec G710 -- a local path, checked above
}

// localPath reports whether path is an address on this site: absolute, with
// no scheme or host, and no backslash a browser might read as a slash.
func localPath(path string) bool {
	return strings.HasPrefix(path, "/") && !strings.HasPrefix(path, "//") && !strings.Contains(path, `\`)
}
