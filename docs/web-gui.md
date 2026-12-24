# Web GUI

The GUI has its own listener, so it can sit on another address or network
than `/mcp`:

```json
"web": {
  "listen": "0.0.0.0:8444",
  "base_url": "https://airlock.example.com:8444",
  "tls": {"cert": "/etc/airlock/tls.crt", "key": "/etc/airlock/tls.key"},
  "allowed_cidrs": ["10.0.0.0/8"],
  "trusted_proxies": []
}
```

| Key | Meaning |
|---|---|
| `listen` | Address of the GUI. Without `tls` it must be loopback unless `allow_plain_http` is set (behind a TLS-terminating proxy). |
| `base_url` | Where browsers reach the GUI. Only changes from this origin are accepted, and with `https` the session cookie is `Secure` and `__Host-` prefixed. It must be a host name, not an IP address (passkeys need one), and `https` unless the host is `localhost`. |
| `allowed_cidrs` | Client addresses allowed to reach the GUI; empty allows any. |
| `trusted_proxies` | Proxies whose `X-Forwarded-For` names the client, for `allowed_cidrs` and sign-in throttling. |

Set the owner's password on the gateway, then sign in at `base_url`:

```sh
sudo -u airlock airlockd owner set-password --config /etc/airlock/airlockd.json
```

Passwords are hashed with argon2id. Five wrong passwords or codes from one
address within ten minutes hold that address back. A session ends after two
idle hours, twelve hours after sign-in, on sign-out, and whenever the password
is set again.

The Security page changes the password, turns TOTP on or off, and lists open
sessions. With TOTP on, sign-in asks for a code from an authenticator app
after the password (RFC 6238: SHA-1, six digits, 30 seconds; each code works
once). Setup shows a QR code, the key, and an `otpauth://` link. The TOTP key
is stored encrypted under a key derived from the password, not the vault, so
signing in works while the vault is sealed; changing the password in the GUI
re-encrypts it. Changes on the Security page ask for the password (and code)
again, and other sensitive changes need a full sign-in within the last five
minutes.

Passkeys sign in with the device's screen lock or a security key instead of
the password. Add them on the Security page; each one asks your device to
verify you (PIN or biometrics), so a passkey sign-in is a full sign-in. The
sign-in page offers a saved passkey in the password field's autofill and with
a "Sign in with a passkey" button. The passkey's relying party is the
`base_url` host, so passkeys made for one `base_url` do not work at another.
Once a passkey exists, password sign-in can be turned off; the last passkey
cannot then be removed until password sign-in is back on. Removing a passkey
also tells the browser's password manager to forget it, where the browser
supports that.

Security is split into tabs, each with its own address: Sign-in
(`/security`), SSH access (`/security/ssh`), CLI (`/security/cli`) and
Sessions (`/security/sessions`).

The other pages do what the CLI does:

- **Scripts**: every tool in one list, built-ins included, filtered as you
  type: search (name, description and tags), tag (picked from the tags in
  use, airlock's own included), type, kind (script, stream, built-in) and
  "writes". A tag on a row is a link to everything else with it, and the
  filters live in the address (`/scripts?tag=db`). **New script** opens a
  dialog for the name, type, tags (the tags in use to tick, and a field for
  new ones) and "stream script", then the editor; nothing is saved until you
  press Save in it. Each script has four tabs: Overview (description, facts,
  tags, parameters), Source (definition and body), History (versions, diffs,
  make live) and Access (the tokens that may call it, and why: all, by name
  or by tag; for a stream script, the services that use it). An old version keeps `?version=N` across the tabs.
  Tags are edited with **Edit tags** on the Overview, or as chips in the
  editor (the definition's JSON leaves them out); either way a save makes a
  new version.
- **Connections**: the list filters as you type. Search matches every word
  against name, description, host, user and tags; further filters are
  tags (picked from the tags in use; each one added narrows the list), runner
  mode and state, and "has tunnel ports", and "allows shells". A tag on a row or on a
  connection's page is a link to everything else with it. A connection's
  Settings offer the tags in use to tick, and a field for new ones.
  The filters live in the address (`/connections?tag=prod&q=billing`),
  so a filtered list can be bookmarked. The list shows 100 rows a page.
  Creating a connection reads the server's host key and shows its
  fingerprint for you to compare before it is pinned; an expected fingerprint
  given up front saves in one step when it matches. Each connection has four
  tabs: Overview (state, a summary, the host key, the last test), Settings
  (the edit form), Tools (what it offers, each with a Run link, with the
  Scripts list's filters: search, tags, kind, type and writes) and Activity
  (its last 50 audit records). Its page also tests it, clears a block and
  removes what airlock placed on the server. Import takes the JSON of
  `airlock connection export`.
- **Credentials**: generate a key (its public half is shown for
  `authorized_keys`), upload or paste a key, or store a password; import and
  export encrypted bundles.
- **Tokens**: the secret is shown once, on creation, with the two commands
  that [save it where the agent runs](agents.md#per-project-tokens-with-a-headers-helper)
  (`airlock token save`, `airlock use`); set `api.public_url` and they carry the
  gateway's address. Each token has four tabs: Overview (what it reaches, the
  commands to use it, last use), Settings (the scope form), Tools (every tool
  it may call now, why, and on which connections, with the same filters plus
  one by connection) and Activity (its last 50
  audit records, with a link to the live audit filter; tools its choice
  allows but a deny removes are listed apart). The form has the same chooser
  for connections and for tools: an "All" switch, then every tag in use (with
  how many carry it; airlock's own tags are marked) and every name, each set
  to —, Allow or Deny, with the token's choices listed first. It is built
  for hundreds of rows: a **Chosen n | All N** switch shows only what the
  token allows or denies (the default when it has any) or every row; typing
  in the search box searches all rows, and **Allow all**, **Deny all** and
  **Clear all** set every row the search shows at once. Without JavaScript
  every row is listed and the switch and buttons are not offered. A live
  "Reaches now" summary says what the choice reaches, why, and what deny
  removed, naming the first 10 of each list with the rest folded under
  "and N more". Last use (time, address and way in: MCP, tunnel or
  SSH, or a shell) is kept in memory only, so it starts empty when airlockd restarts.
- **Run** (from a script, built-in or connection page): a form built from the
  tool's parameters, with a dry run where the tool has one. It goes through
  the agents' call path and shows what came back: the state and exit code,
  stdout, stderr and structured data, and the raw result an agent would get.
  Each run's result is kept in memory for an hour for your sign-in, so Back
  and Reload show it again without running the tool. When output was [too
  big](scripts.md#big-output) for a result, output up to 4 MiB is shown whole, and
  either way it can be downloaded.
- **Audit**: recent records, newest first, growing live as calls happen;
  filter by connection, tool or token.
- **Vault**: its state, and unlocking it while sealed.
- **CLI login** (`/device`, reached from the link `airlock login` prints):
  approve or deny a waiting login. The overview says when one is waiting.
- **Approvals**: CLI changes waiting for your passkey (see
  [Approving CLI changes](cli.md#approving-cli-changes)).

**Settings** holds what the GUI and new connections start from, saved on the
gateway so every browser looks the same. Each has its own tab:
- **Appearance**: the theme (airlock; Kanagawa, which is Lotus when light and
  Wave when dark; or Kanagawa Dragon, which is Lotus and Dragon) and the
  scheme (system, light or dark). Every theme keeps text at WCAG AA contrast.
- **New connections**: the runner mode, user, port, credential, tags and
  roots the New connection form starts with, and whether it allows shells. A connection created with
  the CLI or the API takes the runner mode, user, port and credential when it
  leaves them out; its tags and roots only ever come from what it
  gives, and so do shells. `airlock settings show` and `airlock settings set --runner-mode
  ephemeral --user deploy …` do the same from the CLI.

A connection's page edits it three ways:
- on the **Overview**, each section (account, runner, tags, variables,
  secrets, roots and interpreters, tunnels, shells) has an **Edit** button
  that opens just that part in a dialog;
- the **Settings** tab is the whole form, for many changes at once;
- its **JSON** sub-tab is the same settings as text, in the format of
  `airlock connection export`, checked as you type. The name, the pinned host
  key and the secrets are not in it: they change on the Overview.

Lists of `NAME=value` (variables, roots, interpreters and new secrets) are
edited as **Rows** or as **Text**; switching carries what is typed across.
Without script, only the text box shows and every Edit button is a link that
opens the page with that dialog open.

Some actions need a full sign-in within the last five minutes, and the GUI asks
for one first:
- creating, importing, exporting or deleting credentials;
- creating or updating tokens;
- importing connections;
- pinning a new host key;
- turning shells on for a connection, or for new connections by default;
- turning the SSH endpoint, or one of its two ways of logging in, back on;
- approving a CLI login.

`airlockd owner set-password` on the gateway cannot re-encrypt the TOTP key,
so it turns TOTP off. `airlockd owner reset-factors` is the break-glass: it
removes TOTP and every passkey, ends all sessions, and turns password sign-in
back on.

Pages carry a strict Content-Security-Policy (only the GUI's own scripts and
styles, nothing inline, no framing), refuse cross-site requests, and check a
CSRF token on every change.
