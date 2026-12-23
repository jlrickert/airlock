# airlock

airlock lets AI agents do work on remote servers only through scripts you
have written and approved. Each script becomes one MCP tool. An agent sees
tool names, parameters and results — never hosts, accounts, credentials or
how servers are reached.

It is a single-user tool: one owner runs `airlockd` (the gateway) and manages
it with the `airlock` CLI.

It also copies, backs up and restores [databases](#databases), and lets an
agent do so without ever seeing the tables your policies deny.

For the times a script is not enough, a connection can also allow recorded
[shells](#shells), for you and, only if you say so, for an agent. That is off
by default and changes what the agent can learn; see the security model.

```
agent ──MCP──▶ airlockd ──SSH──▶ server: airlock-runner runs the approved script
               (tokens, scripts,          (no shell, sealed script, cleared env,
                vault, audit)              timeout, capped output)
```

1. The agent calls a tool, e.g. `tail_log {"target": "web-1", "log": "errors"}`.
2. airlockd checks that the agent's token allows that target and that tool (by
   name or by its [tags](#tags-allow-and-deny)), and that the
   parameters match the tool's schema.
3. airlockd logs in to the server over SSH with the credential from its
   encrypted vault, checking the pinned host key.
4. It places `airlock-runner` on the server (see [Runner modes](#runner-modes))
   and sends the request as JSON on stdin; in runner mode `none` it places
   nothing and uses the server's own shell instead.
5. The runner validates the parameters again, runs the script and prints JSON.
6. airlockd rewrites, redacts and truncates the output, marks it as untrusted
   and returns it.

## Security model

airlockd holds real login credentials for every server you add, so **airlockd
is the trust root**: whoever controls the gateway has a shell on every
connection. Run it on a machine you trust, and treat its host, its state
folder and its vault key like the SSH keys they protect.

airlock never touches `authorized_keys` on your servers; it logs in with
whatever access you gave the credential. That rules out forced commands and
`from=` restrictions, so the guarantees are about what **agents** can do:

- **An agent sees only the tools its token allows**, on the connections its
  token allows. Tokens are the main control; there is no separate read/write
  permission. A tool's `writes` flag is informational (it sets MCP's
  read-only/destructive hints), but a token can deny it
  (`--deny-tool-tag writes`). Every script is offered on every connection,
  so a token's tool choice and its connection scope together are the whole
  boundary: an "all tools" token can run every script on every connection it
  reaches. See [Tags, allow and deny](#tags-allow-and-deny).
- **Parameters never become shell.** They are validated against the tool's
  schema (enums, anchored patterns with a length limit, integer ranges) by
  airlockd and again by the runner, and travel as JSON on stdin. Each
  parameter becomes exactly one argument; there is no shell in between.
- **Scripts run confined:** the body is loaded into a sealed memfd and run by
  an absolute-path interpreter that must be root-owned and not writable by
  others; the environment is cleared; stdin is `/dev/null`; a timeout kills the
  whole process group; output is capped.
- **Built-in file tools are confined to roots** you configure per connection,
  using `openat2` with `RESOLVE_BENEATH` (no `..` or symlink escapes).
- **Output is untrusted.** Results pass through your rewrite rules and
  redaction of common secret shapes (private keys, cloud and API tokens), are
  truncated, and carry `"untrusted_content": true`. Output too big for a
  result is cleaned the same way before it is kept, in memory only, for the
  token that made the call (see [Big output](#big-output)).
- **Nothing about how a server is reached reaches the agent.** Errors are
  fixed, neutral messages; the real cause goes to the audit log. A leak test
  (`internal/gateway/leak_test.go`) plants markers in every host, user, port,
  key, path and variable and fails if any appears in anything airlock sends an
  agent. This covers what airlock writes; script descriptions, examples and
  script output are yours and are not policed.
- **Credentials are encrypted at rest** (AES-256-GCM under a data key wrapped
  by a key you supply at runtime). The key is never stored next to the
  database. So are connection [secrets](#variables-and-secrets), which no
  page, endpoint or command ever shows again, and whose values come back as
  `[redacted]` in a script's output.
- **A rejected login blocks the connection** after one attempt, so a bad or
  revoked key cannot hammer a server or lock an account.
- **Tunnels reach only listed loopback ports.** A tunnel goes to
  `127.0.0.1:PORT` on the server, and only for ports in the connection's
  `tunnel_ports`; an agent token also needs the port in its own list. See
  [Tunnels](#tunnels).
- **A tunnel service is a name, not an address.** A connection can offer
  named services; a token lists the names it may open, and the agent learns
  names and descriptions only. A port or socket service is raw access to
  whatever listens there, so what it allows is decided by that program's own
  login (a database role). A script service is only what the script does:
  the agent gets its bytes, never the command, its parameters or the
  credentials it uses. See [Tunnel services](#tunnel-services).
- **Tables a policy denies never reach an agent through airlock's database
  tools.** An agent works only on databases its token is granted, cannot send
  SQL, and is refused when a transfer, a backup or a restore touches a denied
  table. What else on that server could read those tables
  is yours to judge; see [Databases](#databases) for what airlock refuses and
  what it cannot see.

**Shells are the exception, and only where you turn them on.** A shell is the
opposite of an approved script: whoever holds it can run anything the login
account can, and can see the host name, the account and the network from
inside. So shells take two switches, both off by default and both owner
changes (a passkey approval from the CLI, a recent sign-in in the GUI):

- `allow_shell` on the **connection**. Without it nobody gets a shell there,
  not even you.
- `shell` on the **agent token**. Without it an agent has no `run_command`
  tool and no `airlock shell`, whatever its connections allow.

For a token with `shell`, on connections with `allow_shell`, airlock gives up
the guarantees above: parameters are shell, output is whatever the command
prints (still rewritten, redacted and marked untrusted), and the agent can
learn how that server is reached. What protects you there is the two
opt-ins, a transcript of every session (see [Recordings](#recordings)) and
the audit log. Everything else about that token, and every other connection,
is unchanged; the leak test asserts that `run_command` is absent unless both
switches are on.

There are two kinds of credentials, and they must never mix:

| | Agent token (`alk_…`) | Owner credentials |
|---|---|---|
| What it is | `airlock token create` or the GUI's Tokens page | GUI sign-in, `airlock login` CLI session (`alc_…`), `airlockd owner token` (`alo_…`) |
| What it reaches | `/mcp`, limited to the token's connections and tools; `/tunnel` only for the token's tunnel ports and services; `/shell` only with the token's `shell` switch, on connections that allow shells; the SSH endpoint with a key bound to the token, under the same limits | `/api` and the GUI: scripts, connections, credentials, tokens, vault; tunnels and shells through an approved grant |
| Where it may live | On the machine or VM where the agent runs | Never where an agent runs unattended |

Anything running as the same OS user as an agent can read what that user can.
So only agent tokens go near an agent (see
[Per-project tokens](#per-project-tokens-with-a-headers-helper)). Once you
have a passkey, owner power also needs you in person: every change made with
an owner token or a CLI session waits for your passkey in the browser (see
[Approving CLI changes](#approving-cli-changes)). That covers every tool run
from the CLI too. A stolen session or owner token can then read, but not
change anything.

## Install

The `airlock` CLI, on macOS or Linux, with [Homebrew](https://brew.sh):

```sh
brew install jlrickert/formulae/airlock
```

The gateway, `airlockd`, runs on Linux and comes as an archive with its
systemd units; there is one of the CLI too. Download the archive for your
platform from the
[releases](https://github.com/jlrickert/airlock/releases) and check it
against `SHA256SUMS`:

```sh
sha256sum -c --ignore-missing SHA256SUMS          # macOS: shasum -a 256 -c --ignore-missing SHA256SUMS
tar -xzf airlockd_<version>_linux_amd64.tar.gz     # the gateway (Linux), with deploy/ files
tar -xzf airlock_<version>_darwin_arm64.tar.gz     # the CLI (macOS or Linux)
```

`airlockd` embeds `airlock-runner` for linux/amd64 and linux/arm64 and
uploads the right one to each server. To build from source instead:
`mise run build` (binaries in `./bin`).

## Gateway setup

On a Linux host, from the extracted `airlockd` archive (its `deploy/` holds
the systemd units, a logrotate file and an example `airlockd.json`), with
the gateway's certificate and key as `cert.pem` and `key.pem` beside it:

```sh
sudo useradd --system --home-dir /var/lib/airlock --shell /usr/sbin/nologin airlock
sudo install -m 755 airlockd /usr/local/bin/
sudo install -d -m 755 /etc/airlock
sudo install -m 644 deploy/airlockd.json /etc/airlock/   # edit api and web, each with its tls
sudo install -d -m 750 -g airlock /etc/airlock/tls
sudo install -m 644 cert.pem /etc/airlock/tls/            # your certificate chain
sudo install -m 640 -g airlock key.pem /etc/airlock/tls/  # its key, readable by airlock
sudo -u airlock airlockd config check --config /etc/airlock/airlockd.json
sudo sh -c 'umask 077; airlockd vault genkey > /etc/airlock/vault.key'
sudo install -m 644 deploy/airlockd.service deploy/airlockd-backup.service deploy/airlockd-backup.timer /etc/systemd/system/
sudo install -m 644 deploy/airlockd.logrotate /etc/logrotate.d/airlockd
sudo systemctl daemon-reload
sudo systemd-run --wait --pipe -p User=airlock -p StateDirectory=airlock \
  -p LoadCredential=airlock-vault-key:/etc/airlock/vault.key \
  airlockd init --config /etc/airlock/airlockd.json
sudo systemctl enable --now airlockd airlockd-backup.timer
sudo -u airlock airlockd owner token --config /etc/airlock/airlockd.json --expires 30d
```

`config check` loads the certificate and key as `serve` will and shows when
each certificate expires. After renewing them, `systemctl reload airlockd`
loads the new pair without dropping open tunnels or sessions (a pair that
does not load is logged and the old one stays in use).

The last command prints an owner token for the CLI, once. Keep a copy of
`vault.key` somewhere safe and offline: without it the stored credentials
cannot be decrypted.

The vault key is read, in order, from the systemd credential
`airlock-vault-key`, the file named by `AIRLOCK_VAULT_KEY_FILE`, or
`AIRLOCK_VAULT_KEY` (removed from the environment once read). Without any of
them airlockd starts sealed: tool calls report the target as unavailable until
you run `airlock vault unlock`. `airlockd vault rekey` wraps the data key with
a new secret.

### Configuration

| Key | Meaning |
|---|---|
| `state_dir` | Database and admin socket (mode 0700). |
| `audit_log` | File for JSON audit records; stderr if empty. |
| `log_level` | `debug`, `info`, `warn` or `error`. |
| `api` | The listener for `/mcp` and `/api/v1`: `listen`, its address; `tls`, `{"cert", "key"}` files (TLS 1.3 only; without it `listen` must be loopback unless `allow_plain_http` is set, for a TLS-terminating proxy); `public_url`, optional, where agents reach it, such as `https://airlock.example.com:8443` (no path), only shown in the commands the GUI's token pages print; and `session_timeout`, after which an idle MCP session is closed (1h). |
| `web` | The optional web GUI; see below. Without it the GUI is off. |
| `ssh_endpoint` | `{"listen", "allowed_cidrs"}`: the SSH endpoint for tunnels, and shells where allowed; see [SSH endpoint](#ssh-endpoint). Off without it. Also `max_cert_ttl` (24h; 1m to 30 days), the longest [certificate](#certificates-for-the-ssh-endpoint) it issues, and `accept_keys` (true); set that to false to accept certificates only. |
| `metrics` | `{"listen", "allowed_cidrs"}`: Prometheus metrics; see [Operations](#operations). Off without it. |
| `tools` | `per_connection` (4) and `total` (32) concurrent tool calls. |
| `servers` | airlockd's SSH connections to servers: `dial_timeout` (10s), `idle_timeout` (5m) for pooled connections, and `breaker_for`, how long a rejected login blocks a connection (1h; `0s` = until unblocked by hand). |
| `tunnels` | `per_connection` (16 open tunnels), `idle_timeout` (30m) and `max_duration` (12h), and `lanes` (8 SSH channels per tunnel, 1 to turn striping off, at most 32); see [Tunnels](#tunnels). A [service](#tunnel-services) can set its own time limits. |
| `shells` | Limits for [shells](#shells): `per_connection` (4 open sessions), `idle_timeout` (30m) and `max_duration` (12h). `max_output` (1MiB) caps each stream of `run_command`. |
| `recordings` | Where shell [recordings](#recordings) go: `dir` (`state_dir/recordings`), `retention` (`90d`) and `max_size` (1GiB, then the session ends). A `dir` outside `state_dir` must be writable by airlockd: under the shipped unit, add it to `ReadWritePaths=`. |
| `databases` | Work on [databases](#databases): `max_jobs` (4 at once) and `max_duration` (12h) of a transfer, backup, restore or drop; `backups_dir` (`state_dir/backups`) and `max_backups` (20GiB in all); and `programs`, paths by name (`pg_dump`, `psql`, `mariadb-dump`, `mariadb`) of client programs that are not on the `PATH`. A `backups_dir` outside `state_dir` needs `ReadWritePaths=`, as for recordings. |
| `outputs` | [Big output](#big-output) kept for the agent to read: `ttl` (1h, at most 24h), `max_size` (32MiB a call, split across fan-out targets; at most 48MiB, 0 keeps nothing) and `max_memory` (256MiB in all, oldest dropped first). Kept in memory only; a restart drops it. |

Durations are Go durations such as `90s` or `1h30m`, or whole days such as
`30d`. Sizes are bytes, or a number with `KiB`, `MiB` or `GiB`.

`airlockd config check` validates a file.

### Web GUI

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
  that [save it where the agent runs](#per-project-tokens-with-a-headers-helper)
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
  big](#big-output) for a result, output up to 4 MiB is shown whole, and
  either way it can be downloaded.
- **Audit**: recent records, newest first, growing live as calls happen;
  filter by connection, tool or token.
- **Vault**: its state, and unlocking it while sealed.
- **CLI login** (`/device`, reached from the link `airlock login` prints):
  approve or deny a waiting login. The overview says when one is waiting.
- **Approvals**: CLI changes waiting for your passkey (see
  [Approving CLI changes](#approving-cli-changes)).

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

### Hardening

- Put airlockd on its own host or VM, reachable only from where your agents
  and you work. Use TLS, or a TLS proxy on the same host with
  `allow_plain_http`.
- The unit runs as an unprivileged user with a read-only system, no
  capabilities and a syscall filter. Prefer `LoadCredentialEncrypted=` with a
  key made by `systemd-creds encrypt` over a plain key file.
- Give each server credential only the access its scripts need: a dedicated
  account, sudo rules for exactly the commands scripts run, nothing more.
- Bind agent tokens to the addresses they are used from (`--cidr`), give them
  an expiry and a rate limit, and scope them to the fewest connections and
  tools that do the job.
- Ship `audit_log` somewhere the gateway cannot rewrite.

### Operations

`airlockd status` shows a running daemon's health: version, uptime, vault
state, listeners (with the SSH endpoint's host key), blocked connections, open
tunnels and shells, and pending approvals. It exits 1 when no daemon runs, so it also works
as a check. `--json` prints the same as JSON.

```sh
sudo -u airlock airlockd status --config /etc/airlock/airlockd.json
```

**Metrics.** With a `metrics` section airlockd serves Prometheus metrics at
`/metrics` (and `/healthz`) on their own listener:

```json
"metrics": {"listen": "127.0.0.1:9464", "allowed_cidrs": ["10.0.5.0/24"]}
```

There is no token: limit who can scrape with `allowed_cidrs`, which allows
loopback only when empty. The metrics name connections and tools, never tokens:

| Metric | Meaning |
|---|---|
| `airlock_tool_calls_total{tool,connection,result}` | Tool calls; `result` is `ok` or `error`. |
| `airlock_tool_call_duration_seconds{tool}` | Histogram of call durations. |
| `airlock_tunnels_opened_total{connection,kind,result}` | Tunnel opens by `agent`, `owner` or `sshkey`. |
| `airlock_tunnels_closed_total{connection,reason}` | Why tunnels ended (`closed`, `idle`, `max_duration`, `revoked`, `ended_by_owner`, …). |
| `airlock_tunnel_bytes_total{connection,direction}` | Bytes through closed tunnels, `up` (to the server) and `down`. |
| `airlock_tunnels_open{connection}` | Tunnels open now. |
| `airlock_shells_total{connection,kind,result}` | Shell sessions by `shell`, `exec`, `subsystem` (sftp, scp) or `run_command`; `result` is `ok` or `error` (refused). |
| `airlock_shells_open{connection}` | Shell sessions open now. |
| `airlock_ssh_logins_total{result}` | Logins on the SSH endpoint. |
| `airlock_auth_failures_total{endpoint}` | Refused credentials: `web` for GUI sign-ins and re-authentications, `mcp`, `tunnel` and `shell` for unknown bearer tokens. |
| `airlock_vault_sealed`, `airlock_connections`, `airlock_connection_blocked{connection}` | Vault and connection state. |
| `airlock_approvals_pending`, `airlock_web_sessions`, `airlock_build_info{version}` | Waiting CLI changes, GUI sessions, version. |

Worth alerting on: `airlock_vault_sealed == 1` (after a restart without a key
source, nothing runs), `airlock_connection_blocked`, and a rising
`airlock_tool_calls_total{result="error"}`.

**Backups.** `airlockd backup create --out FILE` writes a consistent copy of the
state file as of one moment, over the admin socket while airlockd runs (or from
the file when it does not), checks it, and prints its sha256.
`airlockd backup check --in FILE` checks a backup and counts what it holds.
`deploy/airlockd-backup.timer` takes one daily into `/var/lib/airlock-backups`
and keeps two weeks.

Secrets in a backup stay encrypted under the vault key. Keep the key apart from
the backups: each is useless without the other, and together they are every
credential airlock holds. To restore, stop airlockd, copy the backup to
`/var/lib/airlock/airlock.db` (owner `airlock`, mode 0600) and start it with
the same vault key. Owner grants, pending approvals and open tunnels live in
memory and are not part of a backup. Neither are recordings: they are
files under `recordings.dir`; copy that folder if you want them kept. The
same goes for backups of [databases](#client-programs-and-backups).

**Audit log rotation and certificate renewal.** airlockd reopens
`audit_log` and reloads its TLS certificates on `SIGHUP`
(`systemctl reload airlockd`), so logrotate can move the file aside without
copying it and a renewed certificate is served without a restart; `deploy/airlockd.logrotate` keeps a year of weekly files.

### Upgrading

From the extracted archive of the new version, on the gateway:

```sh
sudo ./airlockd config check --config /etc/airlock/airlockd.json   # the new version accepts your config
sudo systemctl stop airlockd
sudo cp -p /var/lib/airlock/airlock.db /var/lib/airlock/airlock.db.before-upgrade
sudo install -m 755 airlockd /usr/local/bin/
sudo install -m 644 deploy/airlockd.service deploy/airlockd-backup.service deploy/airlockd-backup.timer /etc/systemd/system/
sudo install -m 644 deploy/airlockd.logrotate /etc/logrotate.d/airlockd
sudo systemctl daemon-reload
sudo systemctl start airlockd
sudo systemctl enable --now airlockd-backup.timer
```

Then `airlockd status` shows the new version. airlockd brings the state file
up to date when it opens it (it adds what the new version keeps; nothing
already there is rewritten), and kept-mode runners on servers are replaced
on each connection's next call.

A new version may add built-in tools, whose names scripts cannot have: the
database tools took `db_list`, `db_inspect`, `db_transfer`, `db_backup`,
`db_backups`, `db_restore`, `db_create`, `db_drop` and `db_job`. A script of
yours by such a name cannot be saved again, and a token with databases gets
the built-in tool instead of it. Save it under another name and delete the
old one.

To go back, stop airlockd, reinstall the old
binary and copy `airlock.db.before-upgrade` back; delete the copy once you
are happy with the new version.

## Using the CLI

```sh
airlock login --server https://airlock.example.com:8443
airlock whoami
airlock status
```

`airlock login` signs in with a device code. It prints a link to the web GUI's
`/device` page and a code like `BCDF-GHJK`. Open the link, check that the page
shows the same code and the client you expect, and approve. Approving needs a
recent full sign-in. The CLI then gets an owner session that lasts at most 12
hours (`whoami` shows when it ends). `airlock logout` ends the session on the
server too. A login you didn't start can be denied on the same page, and the
CLI exits with code 3.

On gateways without the web GUI, `airlock login --token-stdin` reads an owner
token from `airlockd owner token` instead:

```sh
airlock login --server https://airlock.example.com:8443 --token-stdin < owner.token
```

Never log in on a machine where an AI agent runs unattended: anything running
as your user can use the session. Give agents agent tokens instead (see
[Per-project tokens](#per-project-tokens-with-a-headers-helper)).

### Shell completion

`airlock completion bash|zsh|fish|powershell` prints a completion script:

```sh
# bash (needs the bash-completion package); add to ~/.bashrc
source <(airlock completion bash)
# zsh: write to a directory on $fpath, then start a new shell
airlock completion zsh > "${fpath[1]}/_airlock"
# fish
airlock completion fish > ~/.config/fish/completions/airlock.fish
```

Tab completes commands and flags. Once you're logged in, it also completes
names from the gateway: connections, scripts, built-ins, credentials
and tokens, and also SSH keys and tunnels (for example `airlock connection show <TAB>`, or
`airlock tool run uptime --connection <TAB>`). These lookups are reads, so
they never wait for an approval. Not logged in, or the server is unreachable,
and you get no names, without an error. `airlock use`, `airlock token forget`
and `--token-name` complete the tokens saved on this machine.

### Approving CLI changes

Once you have a passkey, changes from the CLI wait for you. This covers every
create, update, delete, import and `tool run`, whether it comes from a CLI
session or an owner token. The CLI prints a link and waits:

```text
$ airlock script update tail_log --body tail_log.sh
This change needs your approval. Approve it with your passkey at:

  https://airlock.example.com:8444/approvals/5f0c…

Waiting until 14:32...
```

The GUI's Approvals page (the rail shows how many are waiting) shows:
- the request: method, path, the credential that sent it, and its address;
- its body, with passwords, private keys, passphrases and bundles hidden;
- for a script, a diff against the live version.

**Approve with passkey** asks your passkey to verify you (PIN or biometrics).
The change then runs exactly as sent, and the CLI prints its usual output.
**Deny**, or ten minutes without a decision, changes nothing, and the CLI
exits with code 3.

Some requests never wait, because they give an agent nothing:
- reads;
- `script validate`;
- fetching a host key to show its fingerprint;
- `vault unlock`;
- `logout`.

Approvals are held in memory, so a restart of airlockd drops any that are
waiting. You can turn approval off under Security → CLI changes; turning it
off needs a recent full sign-in. With a passkey registered but the GUI
switched off in the config, changes can't be approved and are refused with
`approval_unavailable`. `airlockd owner reset-factors` on the gateway removes
the passkeys, and with them the approval.

Every command is `airlock <noun> <verb> [NAME] [flags]`; `--json` gives
machine-readable output, and `--help` works everywhere. Secrets are only read
from a prompt or a `--*-stdin` flag, never from flag values.

```sh
# Credentials (stored in the vault; never shown again)
airlock credential create deploy-key --type ssh_key            # prints the public key to install yourself
airlock credential create ops-key --type ssh_key --file ~/.ssh/id_ed25519 --passphrase-stdin
airlock credential create db-login --type password --user backup --password-stdin

# A connection; every script is offered on it, and a token picks which an agent may call
airlock connection create web-1 --host web-1.example.com --user deploy \
  --credential deploy-key --tag prod --tag web \
  --root logs=/var/log/app
airlock connection test web-1                     # login, architecture, runner

# A secret its scripts get as AIRLOCK_SECRET_PGPASSWORD (sealed; never shown again)
airlock secret set PGPASSWORD --connection web-1    # prompts; or pipe it with --stdin
airlock secret list --connection web-1              # names and when each was set
airlock secret delete PGPASSWORD --connection web-1

# Try a tool exactly as an agent would
airlock tool run tail_log --connection web-1 --param log=errors --param lines=20
```

`connection create` fetches the
server's host key and asks you to confirm its fingerprint (or pass `--host-key-fingerprint SHA256:…` after checking it out
of band). It takes `--user`, `--credential`, `--port` and
`--runner-mode` from `airlock settings` when they are left out. Credentials and connections can be imported and exported in bulk
(`import --file`, `export --file`); credential exports are always an
encrypted bundle. A connection in an import file may carry its
`host_key_fingerprint`; if any server presents a different key, nothing is
imported. `script update` and `script edit` save only if no one else saved a
version since they read the script; otherwise they stop and say which
version came in between.

## Writing scripts

A script is a definition (`tool.json`) and a body. Saving one makes it live
on every connection, for the tokens that select it; each save is a new
version.

```sh
airlock script create tail_log --type shell --def tool.json --body tail_log.sh
airlock script edit tail_log            # $EDITOR on definition + body (terminal only)
airlock script history tail_log
airlock script diff tail_log --from 1 --to 2
airlock script rollback tail_log --to 1
airlock script import --dir tools/      # tools/<name>/tool.json + tools/<name>/script
```

```json
{
  "name": "tail_log",
  "type": "shell",
  "tags": ["logs"],
  "description": "Last lines of the application log or the error log.",
  "params": {
    "type": "object", "additionalProperties": false, "required": ["log"],
    "properties": {
      "log":   {"type": "string", "enum": ["app", "errors"], "description": "Which log."},
      "lines": {"type": "integer", "minimum": 1, "maximum": 2000, "default": 50}
    }
  },
  "args": ["{lines}", "{log}"],
  "output": {"format": "lines", "description": "Raw log lines, oldest first."},
  "examples": [{"description": "Last 5 errors", "params": {"log": "errors", "lines": 5}}],
  "fanout": true,
  "timeout": "15s",
  "max_output": "1MiB"
}
```

```sh
#!/bin/sh
# tail_log.sh: $1 is lines, $2 is the log name (already validated)
exec tail -n "$1" "/var/log/app/$2.log"
```

| Field | Meaning |
|---|---|
| `name` | Tool name: `^[a-z][a-z0-9_]{1,63}$`, not a built-in's name. |
| `type` | `shell`, `bash`, `python`, `node`, `perl`, `ruby`, `php`, or `custom` (needs `interpreter`). Run `airlock script types` for the default interpreters. A connection can override the path per type (`--interpreter python=/opt/py/bin/python3`). |
| `tags` | Up to 32 tags, each `^[a-z0-9][a-z0-9_.-]{0,62}$`. Tokens allow or deny tools by them (see [Tags, allow and deny](#tags-allow-and-deny)); `script`, `builtin`, the type names and `writes` are set by airlock and cannot be given. Tags are part of the definition, so a change is a new version. |
| `params` | JSON Schema subset: an object with `additionalProperties: false`. Strings need an `enum`, or an anchored `pattern` with `maxLength`; integers need `minimum` and `maximum`; booleans; arrays of those with `maxItems`. Values starting with `-` are refused unless `x-allowLeadingDash` is set. |
| `args` | Argument template. `"{p}"` alone becomes one argument (dropped if `p` is absent with no default); `"{p...}"` one argument per array item; `"--n={p}"` substitutes in place (`p` must be required or have a default). |
| `env` | Constant environment variables for the script. |
| `output` | `format` (`text`, `lines`, `json`, `table`), `description`, and optional `schema`: stdout is then parsed as JSON and returned as structured content, or the call fails with `output_mismatch`. |
| `examples` | Shown to the agent in the tool description. |
| `writes` | Informational: marks the tool as changing things. |
| `fanout` | Allow `targets` or `tags` to run on several connections at once. |
| `dry_run` | `{"args": [...], "env": {...}}` added when the agent asks for a dry run (`AIRLOCK_DRY_RUN=1` is set too). |
| `timeout`, `max_output`, `stderr` | Defaults 30s (max 10m), 1MiB (max 8MiB), `return` (or `drop`, `on_error`). `max_output` is what comes back inline; see `keep_output`. |
| `keep_output` | `overflow` (default): when output is over `max_output`, the whole of it is kept for the agent to read. `always`: every run's output is kept and only a 4 KiB preview comes back inline, for reports that are big by nature. `never`: cut off at `max_output` and dropped, for output that should not sit in memory. See [Big output](#big-output). |

Scripts also get `AIRLOCK_PARAMS` (all parameters as JSON),
`AIRLOCK_PARAM_<NAME>` for scalar parameters, `AIRLOCK_VAR_<K>` for the
connection's variables and `AIRLOCK_SECRET_<NAME>` for its secrets. The
working directory is the login user's home; `PATH` is
`/usr/local/bin:/usr/bin:/bin`.

### Variables and secrets

A connection has two kinds of named values for its scripts:

- **Variables** (`--var K=V`, the Variables field in the GUI) are plain
  settings, such as an application's root or a database name. They are
  stored as typed and shown on the connection's page and in `connection
  show`. Scripts get them as `AIRLOCK_VAR_<K>`.
- **Secrets** are for passwords and tokens. Set one with `airlock secret set
  NAME --connection CONN` (from a hidden prompt, or one line on stdin with
  `--stdin`), the API's `PUT /api/v1/connections/CONN/secrets/NAME`, or the
  Secrets section of the connection's page. Each value is sealed by the vault
  (AES-256-GCM, bound to its connection and name) and is never read back:
  pages, `connection show`, `--json` output, exports and the API list only
  names and when each was set. Scripts get them as `AIRLOCK_SECRET_<NAME>`;
  setting a name again replaces its value. A secret's value that appears in
  a script's stdout, stderr or error message, of four characters or more,
  comes back as `[redacted]`, to you and to agents, in kept output and in
  the audit log too. A stream script's stdout is the tunnel's data and is
  not changed.

Names are letters, digits and `_`, starting with a letter or `_`. While the
vault is sealed, no secret can be set and scripts on a connection that has
secrets cannot run. Removing a secret needs no open vault.

In [runner mode](#runner-modes) `none` there is no runner to hand the
environment over privately: the server's `timeout` and `env` start the
script with the variables and secrets as their arguments, so while the
script runs they show in `ps` to every account on the server (unless `/proc`
is mounted with `hidepid`). Use `kept` or `ephemeral`, which pass the
environment straight to the script, on a connection with secrets that other
accounts on the server must not see.

Descriptions and examples are for the agent; airlock never treats them as a
security control. Write them so a model can pick the right tool and
parameters without trial and error.

### Stream scripts

A definition with `"stream": true` is not a tool. It never appears over MCP
and no token can select it as one; it runs only as a connection's
[script service](#tunnel-services). Its stdin and stdout are the tunnel:
whatever the client sends arrives on stdin, whatever the script prints goes
back, as raw bytes with no size limit. Its parameters are fixed on the
service by you (and checked against the schema when the service is saved);
the client passes none.

```json
{
  "name": "db_dump",
  "type": "shell",
  "stream": true,
  "description": "pg_dump (custom format) of one database.",
  "params": {
    "type": "object", "additionalProperties": false, "required": ["db"],
    "properties": {"db": {"type": "string", "enum": ["app", "reports"]}}
  },
  "args": ["{db}"],
  "timeout": "2h"
}
```

```sh
#!/bin/sh
PGPASSWORD="$AIRLOCK_SECRET_PGPASSWORD" exec /usr/bin/pg_dump -h 127.0.0.1 -U app -Fc "$1"
```

Everything else is as for a tool: the same types and interpreters, a cleared
environment with only the connection's variables, secrets and the parameters, its own
process group, no shell around the arguments. `timeout` defaults to 24h, the
most allowed; the tunnel's `idle_timeout` and `max_duration` usually end it
sooner. `fanout`, `dry_run`, `output`, `max_output`, `keep_output` and `examples` do not
apply and are refused. stderr is not sent to the client; its last part goes
to the audit record with the exit code. When the client goes away the script
is stopped. Stream scripts work in every [runner mode](#runner-modes),
`none` included. A script behind a service cannot be deleted until the
service is removed.

### Built-in tools

Read-only file tools, offered on every connection that declares `--root
NAME=/abs/path` and has a runner (not runner mode `none`): `list_dir`,
`stat`, `read_file`, `tail_file`, `find`, `grep`, `disk_usage` and
`checksum`. Paths are relative to a root and cannot leave it. Their tags
are `builtin` and `files`.

`list_dir`, `find` and `grep` page. They walk in a stable, sorted order and
stop at `limit`; when more is left, the result has `next_offset`, and the
next call passes it as `offset`. A `truncated` result with no `next_offset`
stopped at the walk's own bound (its depth, or the most entries one call
walks): narrow `path` instead.

A token that is granted [databases](#databases) also gets the `db_…` tools.
They take a database as `SERVER/DATABASE`, not a target, and no tool choice of the token turns
them on or off: the grants do.

### Big output

A script result holds at most `max_output` inline. When a script prints more,
the result still starts with the first part, marked `truncated`, and also
has `full_output`:

```json
"full_output": {"id": "out_3f…", "uri": "airlock://output/out_3f…",
  "stdout_bytes": 3600000, "stderr_bytes": 0, "expires": "2026-12-19T15:04:05Z"}
```

The agent reads the rest two ways:

- **`read_output`**, a tool offered beside `list_targets` to tokens with a
  script (or `run_command`): `id`, `stream` (`stdout` or `stderr`), `offset`
  in bytes and `length` (64 KiB by default, 1 MiB at most). It returns
  `text`, `next_offset` while more is left, and `total_bytes`, and never
  splits a character.
- **The resource** `airlock://output/ID`, linked from the result
  (`resource_link`), for clients that read MCP resources: stdout, then stderr
  as a second item.

What is kept is exactly what the agent would have seen, just longer: the
whole output goes through the rewrite rules and redaction before it is cut
for the inline copy. Only the token that made the call can read it (the
owner's calls are read with `GET /api/v1/outputs/ID` or `airlock tool
output`); any other ID, expired, someone else's or made up, is the same "no
such output". Output is held in memory for `outputs.ttl` (1h), up to
`outputs.max_size` a call and `outputs.max_memory` in all, and is never
written to disk. Each read is audited. `run_command` output past
`shells.max_output` is kept the same way. Set `"keep_output": "never"` on a
script whose output should not be held.

### Tags, allow and deny

Connections and tools carry plain tags (`web`, `db`, `prod`): set them with
`--tag` on `connection create` and `script create`, and change them with
`--add-tag` / `--remove-tag` on update. `airlock tag list` shows every tag in
use and what carries it; the GUI offers them wherever a tag is picked.
Besides the tags you set, airlock tags every tool `script` or `builtin`, with
its type (`shell`, `python`, …), and `writes` if it writes.

Every script is a tool on every connection, and every built-in on every
connection with roots. What a token reaches is up to its scope, the same way
for connections and for tools:

| Connections | Tools | Gets |
|---|---|---|
| `--all-connections` | `--all-tools` | all of them, including ones added later |
| `--connection NAME` | `--tool NAME` | those by name (repeatable) |
| `--tag T` | `--tool-tag T` | everything with any of the tags, including ones tagged later |
| `--deny-connection NAME` | `--deny-tool NAME` | never these, however else they are allowed |
| `--deny-tag T` | `--deny-tool-tag T` | never anything with any of these tags |

Allow by name and by tag combine: anything allowed one way or the other is
reached. **Deny always wins.** So:

```sh
airlock script update db_size --add-tag db                     # a new version
airlock token create db-agent --tag prod --tool-tag db
airlock token create reader --all-connections --all-tools --deny-tool-tag writes   # read-only tools only
airlock token update reader --add-deny-tag prod                # …and never the prod hosts
airlock token show db-agent        # resolves to: each tool it may call now, and where
airlock tag list                   # every tag, with its connections and tools
airlock tool list --tag db         # the same selection, as the owner
airlock script list --tag db --type shell
```

A change to a tag, or to a token's scope, reaches open agent sessions at once
(`tools/list_changed`). Agents see a tool's tags in its `_meta["airlock/tags"]`,
and only for tools they may call. On the GUI, a script's Access tab lists the
tokens that may call it, and a token's Tools tab what it reaches and what its
denies removed.

## Tokens and connecting an agent

```sh
airlock token create claude-web --tag web --tool tail_log --tool read_file \
  --cidr 192.0.2.10/32 --rate 60/min --expires 30d      # prints the token once
```

A token reaches connections by name (`--connection`), by tag (`--tag`) or all
of them (`--all-connections`), and tools by name (`--tool`), by tag
(`--tool-tag`) or all of them (`--all-tools`); denies (`--deny-…`) always win
(see [Tags, allow and deny](#tags-allow-and-deny)). Scope changes apply to the next call; `airlock token revoke`
ends its sessions. Add it to Claude Code:

```sh
claude mcp add --transport http airlock https://airlock.example.com:8443/mcp \
  --header "Authorization: Bearer $(cat claude-web.token)"
```

The agent gets one tool per script and built-in it can reach, plus
`list_targets` (names, descriptions, tags and tools of its targets, and
[tunnel service](#tunnel-services) names — no addresses). Each tool takes `target`, and fan-out tools also `targets` or
`tags` (every target with any of them).

### The same from the CLI

Everything an agent token can do over MCP it can do with the `airlock` CLI,
for agents that have a shell and would rather pipe and script. Commands and
options are the tool calls; a tool's output goes to stdout.

| MCP | CLI with an agent token |
|---|---|
| `tools/list` | `airlock tool list`, `airlock tool show NAME` |
| `list_targets` | `airlock target list [--tag T]` |
| a tool call with `target` | `airlock tool run NAME --target T -- --PARAM VALUE …` |
| `targets` / `tags` (fan-out) | `--target T1 --target T2` / `--tag T` |
| `dry_run` | `--dry-run` |
| `run_command` | `airlock tool run run_command --target T -- --command '…'`, or `airlock shell T -- CMD` |
| `read_output`, `airlock://output/ID` | `airlock tool output ID [--stream stderr] [--offset N] [--length N]`, or `--all` for the whole of it |
| (none: MCP carries no byte streams) | `airlock tunnel open`, `airlock shell T` |

```sh
airlock target list
airlock tool show tail_log                  # parameters, targets, and the command line to run it
airlock tool run tail_log --target web-1 -- --log errors --lines 50 | grep -c timeout
airlock tool run uptime --tag prod          # each target after a "== TARGET" line on stderr
airlock --json tool run disk_report --target web-1 | jq .data
airlock tool output out_3f… --all > report.txt   # the whole of a cut-off result
```

When a result was cut off, `tool run` says so on stderr with the command that
reads the rest; a built-in cut off by `limit` says `more results: add --
--offset N`.

After `--`, options are the tool's own parameters, typed as the tool declares
them: a number where it wants one, a boolean with no value, a repeated option
for an array. `--param K=V` and `--params-file` work as well. `--json` prints
the gateway's result exactly as an MCP client receives it. The exit code is 1
when the tool or a target reports an error and 4 for a tool or target the
token does not have.

The token is picked as for `airlock tunnel open`: `--token-name NAME`, else the owner
session when logged in, else the saved token [this folder uses](#per-project-tokens-with-a-headers-helper)
or the default one. With an agent token the CLI sends the gateway the very
requests an MCP client sends, so the scope, the parameter checks, the output
handling, the rate limit and the audit log are the same, and the two cannot
drift apart. Logged in as the owner, `tool run` works on one connection as
before, `tool list` lists every script and built-in, and `target list` every
connection.

On a machine with a saved agent token and no owner session, the CLI shows
only what that token can use. Owner commands (`script`, `connection`,
`credential`, `token create`, …) are left out of `airlock --help` and of Tab
completion, and the help starts with the four commands an agent needs. An AI
reading the help so learns the workflow without spending tokens on commands
it can never run. Run anyway, an owner command stops with exit code 3 and
`no permission: this needs the owner`, before any request is sent. This is
decided from local files only (`session.json`, `.airlock.json`, the default
token), so it costs no request. It is a convenience, not a boundary: the
gateway refuses an agent token on the owner API whatever the CLI shows.

### Per-project tokens with a headers helper

Rather than pasting a token into Claude Code's config, save each agent token
on the machine where Claude runs and let Claude Code ask for it when it
connects. The token picked depends on the folder Claude is opened in, so each
project sees only the servers its token allows.

```sh
# On the machine where Claude runs: save the agent token "acme"
airlock token save acme --server https://airlock.example.com:8443 --token-stdin < acme.token
airlock token saved                    # name, gateway and a hint of the secret
airlock token saved --check            # does each gateway still accept it from here?
```

There is one thing here, the **token**, in two places. The gateway issues it
and holds its scope (`airlock token create|list|show|update|revoke`, or the
GUI). A machine where an agent runs keeps a copy of the secret under the
token's name (`airlock token save|saved|forget`). The saved copy carries no
permissions of its own: what it can do is whatever the gateway allows the
token. An agent token cannot ask the gateway for its own name, so you type the
name when saving; use the one it has on the gateway. As the owner on your own
machine, `airlock token create acme … --save` does both steps and never prints
the secret.

Then, in the project folder:

```sh
airlock use acme
```

That writes two files, which you commit. Neither holds a secret:

```json
// .airlock.json: which saved token this project uses (its name), and for which gateway
{"url": "https://airlock.example.com:8443/mcp", "token": "acme"}
```

```json
// .mcp.json: the MCP server entry for Claude Code
{"mcpServers": {"airlock": {"type": "http",
  "url": "https://airlock.example.com:8443/mcp",
  "headersHelper": "airlock mcp headers"}}}
```

`airlock use` updates the nearest `.airlock.json` at or above the current
folder, or creates one here if there is none, and says which file it wrote.
In `.mcp.json` beside it, it sets only the `airlock` entry: other servers and
keys are kept, and a file that already has the entry is left untouched. A
`.mcp.json` that doesn't parse stops the command before anything is written.
`--no-mcp` leaves `.mcp.json` alone, and `--mcp-name NAME` uses another entry
name. Run `airlock use other` to switch the project to another saved token;
Claude Code picks the change up when it next connects (`/mcp`, or a restart).

```sh
airlock use                    # what is in effect here, and where it comes from
airlock use acme --global      # the default token, for folders with no .airlock.json
airlock use --global --unset   # forget the default
```

Which saved token applies is decided in one order everywhere:
1. `--token-name NAME` on the command;
2. the nearest `.airlock.json`;
3. the default token from `airlock use NAME --global`.

When Claude Code connects (once you trust the folder), it runs
`airlock mcp headers` in the project folder, which follows that order and
prints `{"Authorization":"Bearer …"}` for that token. It fails if nothing
names a saved token, and a `.airlock.json` that is broken is an error rather
than a fall-through to the default. It also fails if the saved token's gateway isn't
the server named in `.airlock.json` or in Claude Code's
`CLAUDE_CODE_MCP_SERVER_URL`, so a token is never sent to another server.

`airlock tunnel open` uses your session when you're logged
in. On a machine with no session, such as an agent's container, it follows
the same order and prints which saved token it picked. `airlock shell` does the same.

`.airlock.json` is a pointer, not a permission. Anything running as you can
edit it, run `airlock use`, or pass `--token-name`, and so reach any token
saved for your OS user. To keep an agent to one token, save only that one on
its machine or container.

Saved tokens live in `~/.config/airlock/tokens/NAME.json` (mode 0600). Only
agent tokens (`alk_…`) can be saved. Anything running as the same OS user as
Claude can read what that user can, including these files. So a saved token is
worth no more than the token's own scope. Owner tokens and CLI sessions are
refused.

To rotate a token: create a new one, `airlock token save` it under the same
name, then `airlock token revoke` the old one. `airlock token forget NAME`
deletes the saved copy; the gateway accepts the token until it is revoked.

On a locked-down VM for agents:
- save only agent tokens there, and never run `airlock login` on it;
- create tokens elsewhere (your workstation or the GUI) and bind them to the VM's
  address with `--cidr`, so a copied token is useless anywhere else;
- optionally add Claude Code deny rules for `Bash(airlock:*)` and
  `Read(~/.config/airlock/**)`. They make leaks less likely, but they aren't a
  security boundary.

## Tunnels

A tunnel reaches a port on a server's loopback, such as a database or an admin
UI. Nothing is opened to the network on the server and `authorized_keys` is
untouched: airlockd connects to `127.0.0.1:PORT` as seen from the server, over
SSH with the connection's credential, pinned host key and block state. Only
ports listed in the connection's `tunnel_ports` can be reached:

```sh
airlock connection update db-1 --add-tunnel-port 5432
```

The server's sshd must allow TCP forwarding (`AllowTcpForwarding yes` or
`local`, the OpenSSH default).

**As the owner:**

```sh
airlock tunnel open db-1 --port 5432          # prints 127.0.0.1:PORT; Ctrl-C stops it
airlock tunnel open db-1 --port 5432 --listen 127.0.0.1:15432
psql "host=127.0.0.1 port=15432 user=app dbname=app"
```

`tunnel open` asks the gateway for a grant for exactly that connection and
port. With passkey approval on, that is one approval per `tunnel open`; every
connection made through it afterwards goes straight through. A grant ends when
the command stops, when the CLI session ends or is revoked, and after
`max_duration`. The tunnel endpoint never accepts an owner token or CLI session
itself. `--listen` only takes loopback addresses.

**For an agent:** tokens have no tunnels until you list ports. The port must be
in both the token's and the connection's lists.

```sh
airlock token update ci-db --add-tunnel-port 5432
airlock tunnel open db-1 --port 5432 --token-name ci-db --stdio   # e.g. as an ssh ProxyCommand
```

An agent sees the same refusal whatever the reason; the audit log has the cause.

**Large transfers.** Each local connection is its own HTTPS request upgraded to
a raw byte stream (`Upgrade: airlock-tunnel/1`): no framing, and no stream
shared with other tunnels. So one long dump never holds up another tunnel, and
tunnels use their own SSH connection per server, so tool calls are not held up
either. An EOF is passed on as a half-close, so a dump piped into a restore ends
cleanly. There is no byte limit; a tunnel ends after `idle_timeout` without
traffic or after `max_duration`.

```sh
airlock tunnel open db-1 --port 5432 --listen 127.0.0.1:15432 &
pg_dump -h 127.0.0.1 -p 15432 -Fd -j 4 -f app.dump app
```

- **Lanes.** One SSH channel moves at most one flow-control window (2 MiB) per
  round trip, about 25 MB/s at 80 ms, and one TCP connection is held back by
  the server's send buffer as well. So airlockd stripes each tunnel over
  several **lanes** (`tunnels.lanes`, default 8), each a channel on its own
  pooled SSH connection, and `airlock-runner relay` on the server puts the
  bytes back in order before they reach the port or socket. The client sees
  one ordinary connection. In the dev stack with 80 ms added
  (`mise run bench:tunnel`), a binary `COPY` through one tunnel went from about
  20 MB/s to about 100 MB/s each way.
- Lanes need a runner on the connection (`kept` or `ephemeral`) and
  `AllowStreamLocalForwarding` on the server (the OpenSSH default). Without
  them, a tunnel uses one channel; the
  lane count is in the `tunnel_open` audit record and on the Tunnels page. Script
  services always use one channel.
- `pg_dump` and `pg_restore` make many small round trips of their own (catalog
  queries, one connection per `-j` job), so over a long link they gain less
  than a plain `COPY`. Parallel jobs (`-Fd -j 4`) still add up.
- For a far link, use the HTTPS way in (`airlock tunnel open`). Through the
  [SSH endpoint](#ssh-endpoint), the leg from the client to airlockd is a
  single SSH channel with its 2 MiB window, whatever airlockd does behind it.
- A reverse proxy in front of airlockd must pass HTTP/1.1 upgrades (in nginx:
  `proxy_http_version 1.1` with the `Upgrade` and `Connection` headers), and
  its own timeouts must be longer than `idle_timeout`.

Every tunnel writes `tunnel_open` and `tunnel_close` audit records with the
token, connection, port or service, way in (`via`), bytes each way, duration
and why it ended.

**Three words** for where things happen, used on the Tunnels page and below:

- **Way in:** how a client reaches airlock: `airlock tunnel open` over HTTPS, or
  the [SSH endpoint](#ssh-endpoint) (one address for every connection).
- **Entry:** where the client hands over its bytes: a **local port** on its own
  machine, or **direct**, with no listener at all (a program holding the
  stream itself: `--stdio`, a database client's SSH tab, `ssh -W`).
- **Exit:** where the bytes come out on the server: a listed loopback port or
  one of the connection's [services](#tunnel-services). Never anywhere else.

**Watching and ending tunnels.** The GUI's Tunnels page has four tabs,
refreshed every few seconds, with the counts on the tabs:

- **Direct:** tunnels with no local listener, where a program holds the
  stream itself (`ssh -W`, siphon, `airlock tunnel open --stdio`).
- **Forwarded:** tunnels from a local port (`ssh -L`, a database client's SSH
  tab, `airlock tunnel open` with a port), and any whose client did not say.
- **SSH endpoint:** its address and host key, and every login, idle ones too
  (Navicat between queries, an idle `ssh -L`): who, from where, the client
  program (`OpenSSH_9.9`, `libssh2_1.11`), the connection, and how many
  direct and forwarded tunnels it has open, and how many shells.
- **About:** what the words mean.

On Direct and Forwarded, tunnels are grouped by the login or command that
opened them, each with its exit, age, bytes and idle time. One SSH login can
hold both kinds, so it can show on both. **End session** closes an SSH login
with everything on it. Your own `airlock tunnel open` is its grant, so it
shows from the moment it starts, idle or not, and **Revoke** ends it. An agent
token's command shows only while a connection is open through it, because the
gateway hears nothing before.

`airlock tunnel open` says where it takes the bytes in; it is only shown,
never used for access. An SSH client does not say, so airlock goes by the
origin port it sends with each forward: none (0, as Go's SSH library sends)
or 65535 (what OpenSSH sends for `ssh -W`) means direct; any other is a
local port.

Ending and revoking need no approval, since they only take access away. From
the CLI:

```sh
airlock tunnel list                 # open tunnels (with VIA and ENTRY) and grants, with their IDs
airlock tunnel end tun_1a2b3c4d   # end one tunnel (audited as ended_by_owner)
airlock tunnel revoke 0f1e2d3c4b5a  # end a grant
```

### Tunnel services

`tunnel_ports` gives a client a port number. A **service** gives it a name, and
lets you decide what is behind the name. This is how to give an AI something
narrower than a shell: SQL, one protocol on one socket, or one approved command
whose input and output are the stream.

A connection's service ends in exactly one of three places:

| Kind | Ends in | Use it for |
|---|---|---|
| `port` | `127.0.0.1:PORT` on the server | a database, an admin UI, a mail or FTP daemon on loopback |
| `socket` | a unix socket on the server | PostgreSQL or MySQL sockets, a custom command server |
| `script` | an approved [stream script](#stream-scripts) with parameters you fix | a dump, a restore, a log follower, any "do this one thing" wrapper |

```sh
airlock connection update db-1 \
  --set-service sql=port:5432 --service-description sql="PostgreSQL, role app_ro" \
  --set-service pg=socket:/var/run/postgresql/.s.PGSQL.5432 \
  --set-service dump_app=script:db_dump --service-param dump_app.db=app \
  --service-description dump_app="A pg_dump of the app database"
airlock connection update db-1 --unset-service pg
airlock connection show db-1          # lists them
```

(`connection create` takes the same as `--service NAME=KIND:VALUE`.) Names are
lower-case letters, digits, `_` and `-`. In the GUI they are a text field on the
connection's Settings tab, one per line: `sql = port 5432 # PostgreSQL`.
A socket service needs `AllowStreamLocalForwarding yes` on the server (the
OpenSSH default). Services share the tunnel limits and audit records with
ports; the records carry the service name.

**Time limits per service.** A service can replace airlockd's `idle_timeout`
and `max_duration` for its own tunnels, up to 168h each. Raise them for long
transfers, such as a restore that builds indexes and sends nothing for an
hour. A grant's or token's expiry still ends the tunnel first.

```sh
airlock connection update db-1 --service-idle-timeout sql=3h --service-max-duration sql=72h
airlock connection update db-1 --service-idle-timeout sql=0   # back to airlockd's
```

In the GUI's services field: `sql = port 5432 idle_timeout=3h max_duration=72h # PostgreSQL`.

**Tokens list names.** A token may open a service when it lists the name and
the connection is in its scope. One name can exist on many connections, so a
token with `sql` and a tag gets SQL on all of them, whatever port
each one uses.

```sh
airlock token create mover --tag prod --service dump_app
airlock token update mover --add-service sql --remove-service dump_app
```

**What the agent sees.** `list_targets` and `airlock target list` show each
target's service names and your descriptions, and nothing else: not the port,
the socket path, the script or its parameters. A refusal reads the same
whatever the reason.

**Opening one.** Through the CLI, `--service` takes the place of `--port`:

```sh
airlock tunnel open db-1 --service sql --listen 127.0.0.1:15432
airlock tunnel open db-1 --service dump_app --stdio > app.dump
airlock tunnel open db-2 --service restore_app --stdio < app.dump
```

Through the [SSH endpoint](#ssh-endpoint) the service name is the destination
host, with any port number:

```sh
ssh -N -L 15432:sql:1 -p 2222 db-1@airlock.example.com
ssh -p 2222 -W dump_app:1 db-1@airlock.example.com > app.dump
```

In Navicat or DBeaver, the SSH tab is the endpoint as before and the database
host is `sql` in place of `localhost`. A tool that takes an SSH jump host and a
database host (siphon, for one) needs no change: the database host is the
service name.

A port service can also be opened by its number (`--port 5432`,
`localhost:5432`) by anyone allowed the service, for clients that only know
ports.

**A database copy with no password on the AI's side.** The scripts read the
database password from a connection secret (`airlock secret set
PGPASSWORD --connection db-1`, passed as `AIRLOCK_SECRET_PGPASSWORD`) or from the
account's own `~/.pgpass`. The token
holds two names:

```sh
airlock tunnel open db-1 --service dump_app --stdio --token-name mover |
  airlock tunnel open db-2 --service restore_app --stdio --token-name mover
```

That token cannot open a SQL session or reach any other port. Nor can it get a shell.

**When a script fails.** If a stream script exits non-zero, airlockd breaks the
client's connection instead of closing it, so `airlock tunnel open` ends with
an error and a cut-off dump is not taken for a whole one; the `tunnel_close`
audit record has the exit code and the end of the script's stderr. Over the
SSH endpoint the protocol has no way to say this to a forwarded connection:
there a failed script looks like a normal end, so check the result (a
restore's own exit status, a dump's size or `pg_restore --list`) or use the
CLI. Not built: filtering inside a protocol, such as read-only SQL. Give the
service's users a database role that can only do what you mean to allow.

### SSH endpoint

For people and tools that speak SSH, such as Navicat, DBeaver, siphon or plain
`ssh`, airlockd can run an SSH server on its own listener. It is **one
address for every connection**: the SSH user picks the connection, and the
destination must be one of its tunnel ports on `localhost` or one of its
services by name. It forwards ports, and on connections that allow them it
gives [shells](#shells):

```json
"ssh_endpoint": {"listen": "0.0.0.0:2222", "allowed_cidrs": ["192.0.2.0/24"]}
```

The port is `listen` here; it is bound at start, so changing it means editing
the file and restarting (the GUI switches below turn the endpoint off and on
without that). Its host key is made on first start in `state_dir/ssh_host_ed25519_key` (mode
0600, outside the vault so the endpoint works while it is sealed).
`airlock status` and the GUI overview show its fingerprint; check it the first
time you connect.

**Turning it off and on.** Security → SSH access in the GUI has three
switches: the endpoint as a whole, logins with registered keys, and logins
with certificates. Off takes effect at once: new logins are refused, and open
SSH sessions and tunnels through the endpoint end within seconds. The port
stays bound, so turning it back on needs no restart; turning something on
needs a recent full sign-in, turning it off does not. Both are audited.
`accept_keys: false` in the configuration wins over the keys switch. There
is no CLI command for these switches; `airlock status` and `airlockd status`
report what the endpoint accepts when it is not everything. Tunnels and
shells through the `airlock` CLI go over HTTPS and are not affected.

Register your own public key, or use a
[short-lived certificate](#certificates-for-the-ssh-endpoint) instead.
Adding a key is an owner change, so with approval
on it waits for your passkey; in the GUI it is on the Security page and needs a
recent sign-in.

```sh
airlock sshkey create laptop --file ~/.ssh/id_ed25519.pub
airlock sshkey list
```

Log in with the connection's name as the user. Only `localhost` ports in that
connection's tunnel ports can be forwarded, and its
[services](#tunnel-services) by name (`-L 15432:sql:1`):

```sh
ssh -N -L 15432:localhost:5432 -p 2222 db-1@airlock.example.com
psql "host=127.0.0.1 port=15432 user=app dbname=app"

# or with no local port at all:
ssh -o ProxyCommand="ssh -p 2222 -W localhost:%p db-1@airlock.example.com" …
```

In Navicat, set the SSH tab to `airlock.example.com`, port 2222, user `db-1` and
your key, and the General tab to `localhost:5432` with the database's own login.

A connection with no tunnel ports and no services cannot be logged in to
at all, unless it has `allow_shell`. Without `allow_shell` there is no shell, command or sftp. There is
never agent forwarding, X11, remote
forwarding (`-R`) or a subsystem other than sftp; other destinations and ports are refused. Five failed logins
from one address (one /64 for IPv6) lock it out for ten minutes. Logins and tunnels are audited
like HTTPS tunnels, under the key's name. Removing a key ends its sessions and
open tunnels within 15 seconds. Any open tunnel also ends when what allowed it goes:
the port or service leaves the connection, or the token is revoked or
loses the connection, the port, the service or the client's address.

**Keys for an agent.** A key registered as above is *yours*: it reaches
everything the endpoint serves, so never register one an agent can read. If
an agent should use plain `ssh` (rather than the `airlock` CLI with a
saved token), register its key bound to an agent token:

```sh
airlock sshkey create claude-vm --file claude-vm.pub --token claude-ops
```

That key acts as the token and is held to its scope: only the token's
connections, only the tunnel ports and services the token lists, a shell only if the token
has `shell` (and the connection `allow_shell`), only from the token's
`--cidr` addresses and until it expires. Its logins and tunnels are audited
under the token's name, and so are its recordings. Narrowing the token ends what it no
longer allows within seconds; `airlock token revoke` removes its keys with
it. So an agent has the same permissions whether you hand it a key or the
CLI with a token: the token decides.

## Databases

airlock can copy one database into another, back databases up and restore
them, for PostgreSQL and MariaDB (MySQL too), through the connections you
already have. An agent can be granted some of that, and kept from the tables
it must not see. The work is done by
[siphon](https://github.com/jlrickert/siphon), as a library inside airlockd.

airlock connects to **database servers**, not to single databases. Record a
server once and every database on it is there to use, new ones included,
written `SERVER/DATABASE`:

```sh
# The password comes from a prompt
airlock dbserver create reports --host db.example.com --engine postgresql --user app
# Through an SSH tunnel: on these connections' own machines
airlock dbserver create test --connection web-1 --engine postgresql --user app --tag test
airlock dbserver create dev --connection web-2 --engine postgresql --user app --tag dev
airlock dbserver test dev
airlock database list                # what every server holds now

# A copy to work on, under any name you like, and gone again after
airlock database transfer test/shop dev/my_feature --create-database
airlock database inspect dev/my_feature
airlock database drop dev/my_feature

airlock database transfer test/shop dev/shop --dry-run
airlock database transfer test/shop dev/shop --exclude 'log*' --limit 1000 --time-column created_at
airlock database backup test/shop
airlock backup list
airlock backup restore bak_… --to dev/shop --replace
airlock job list                     # what runs, and what ran since airlockd started
```

The GUI's Databases page does the same. airlock keeps no list of databases: it
asks the server each time, and leaves out the ones the server keeps for itself
(`postgres`, `mysql` and the like), which cannot be used or dropped.

Passwords are sealed in the vault. Dump and load programs run on the airlockd
host and get a private socket that is already logged in, never the password.
Data passes through airlockd, which keeps none of it but backups. To make and
drop databases, the login needs the right to: `createdb` in PostgreSQL, a grant
on the names in MariaDB.

Before a transfer or a restore replaces anything, and before a database is
dropped, airlock backs up what would be lost; `airlock job show` names that
backup. PostgreSQL drops no database that others are connected to.
`--read-only` on a server refuses every change to its databases, yours too.

### Reaching a server

- **Directly**, airlockd connects to `--host` itself, over TLS. `127.0.0.1` is
  then airlockd's own machine.
- **Through an SSH tunnel** (`--connection`), airlockd logs in to that
  connection's machine and reaches the database from there: at `127.0.0.1`, or
  at a `--host` the machine can reach.

Everything else works the same on both. `airlock dbserver update` moves a
server from one to the other (`--connection web-1`, or `--direct --host HOST`),
and a server is recorded only once, whichever way. Without a tunnel, `--tls`
says what the server must show:

| `--tls` | Means |
|---|---|
| `verify` (default) | The certificate must be valid for the host, by the authorities the system trusts, or by those in `--ca-file`. |
| `unverified` | TLS with any certificate. Nobody can listen in, but airlockd would not notice another machine in the server's place. |
| `plain` | No encryption, for a network you trust. |

With the first two, a server that offers no TLS is refused before the login
begins. Through a tunnel there is nothing to choose: SSH protects the way to
its machine, and TLS is used past it when the database offers it, unverified.

`--compress` has a MariaDB or MySQL server compress what goes between it and
airlockd, either way, which helps on a slow network. A server that does not
offer it is used without. PostgreSQL has no such thing.

airlock logs in by password: SCRAM on PostgreSQL, `mysql_native_password` or
`ed25519` on MariaDB and MySQL. It cannot log in with MySQL 8's default
`caching_sha2_password`, a client certificate or a cloud provider's identity.

### Policies

A policy is a rule every agent is held to, whatever its token says. It names
servers, by name or by tag, and can be limited to some databases on them:

```sh
# On the test and production servers, these tables are never an agent's
airlock policy create personal-data --dbserver-tag test --dbserver-tag prod \
  --deny-table users --deny-table logins --deny-table 'pay_*'
# Agents may not drop the shared databases
airlock policy create shared --dbserver dev --database 'shared_*' --deny-action drop
# With nothing named to deny, the databases are closed to agents
airlock policy create hr --all-dbservers --database '/^hr/'
airlock database rules test/shop     # the policies on it, and which tokens may use it
```

You are not held to policies, only agents are. And **a copy carries no
protection with it**: the policies of where it lands apply. An agent's own copy
never holds a denied table, but if you copy all of `test/shop` to `dev/shop`,
its `users` are open to agents there unless a policy covers `dev`.

### What an agent may do

A token starts with no databases. Each grant gives it actions on some servers,
by name or by tag, and there on every database or on those whose names match:

```sh
airlock token grant dev-db --dbserver test --action read --action backup
airlock token grant dev-db --dbserver dev --database 'agent_*' --action create --action write --action drop
airlock token grant dev-db --dbserver blog --action read --table 'posts*' --deny-table posts_drafts
airlock token show dev-db            # its grants, numbered
airlock token ungrant dev-db --number 3
```

| Action | Allows |
|---|---|
| `read` | Transfer out of it. |
| `backup` | Back it up, and restore its backups into a database the token may write to. |
| `write` | Transfer and restore into it. |
| `create` | Make a database of that name, empty or as the destination of a transfer or a restore (which also needs `write`). |
| `drop` | Drop it, after a backup. |

Any action also lets it list the tables. The agent then has the tools
`db_list`, `db_inspect`, `db_transfer`, `db_backup`, `db_backups`,
`db_restore`, `db_create`, `db_drop` and `db_job`, as far as its grants have a
use for them, and no way to send SQL. The rules:

- **What a policy denies, no grant gives back.** The agent sees a denied
  table's name and that it is denied, and nothing else of it.
- **Deny wins.** A deny in any of the token's grants beats every allow, and so
  does denying the connection a server is on.
- **An agent hears only of databases its grants match.** For any other name the
  answer is the same whether there is such a database or not.
- **A request that touches a table kept back is refused**, naming the tables,
  until the agent excludes them. Nothing is left out silently.
- **Partitions and child tables** follow the tables they belong to.
- **Backups are no way around.** A backup's tables are checked against today's
  rules for the database it was taken of, also in a backup you took yourself.
- **An agent cannot change a database with tables kept from it**, nor any
  database on a MariaDB server where a policy or a grant keeps something back:
  what it loads could bring a trigger or a function that copies them.
- **No raw conditions and no snapshots** where tables are kept back. Row
  limits and time windows are fine.

A job ends within seconds when its token is revoked, its grant removed, or a
policy takes something it relies on.

**Other ways to the same tables.** A token that is kept from something on a
database server cannot also have a shell, a tunnel to the server's port, or a
unix socket service on that machine. For a server airlockd connects to
directly, that is any connection to the same host. airlock refuses to save any side of such
a combination, and checks again at each use. It cannot judge scripts, script
services and file tools: the token's and the server's pages list those under
"possible way around", for you to look at.

What airlock cannot see:

- another server, or a program of yours, that reaches the database over the
  network;
- that two different host names are the same machine;
- that a table no policy names holds copies of a denied one's rows;
- on MariaDB, that a view or trigger an agent loads into one database reads
  another that it was not granted. A policy that closes the other one makes
  airlock refuse the load; so does a login without rights there.

So the **database login's own permissions are the last word**. Give airlock a
user that can read and write no more than the work needs; a table that user
cannot read cannot leak.

### Client programs and backups

airlockd runs `pg_dump` and `psql`, or `mariadb-dump` and `mariadb`, from its
own host. The airlockd image has them. Elsewhere, install the ones you need;
`pg_dump` must be no older than the server it reads. PostgreSQL's must be a
release that refuses commands hidden in a dump: 18 or later, or 17.6, 16.10,
15.14, 14.19 or 13.22. airlock refuses to run older ones.

Backups are folders under `databases.backups_dir`, readable by airlockd's
account only, and stay until you delete them. They are **not encrypted**, and
`airlockd backup` does not include them. When they reach
`databases.max_backups`, new ones are refused until you delete some.

## Shells

Scripts are the normal way to work through airlock. A shell is for what they
don't cover: looking around after an incident, a one-off fix, copying a file.
Turn it on per connection:

```sh
airlock connection update web-1 --allow-shell        # --allow-shell=false turns it off
```

From then on you can open a shell on `web-1` in two ways. Each shell logs in with the
connection's credential, pinned host key and block state, exactly like tools,
and `authorized_keys` on the server is untouched.

**Over HTTPS, with the CLI.** Nothing to set up; each shell is one passkey
approval (when approval is on):

```sh
airlock shell web-1                       # a login shell on a terminal
airlock shell web-1 -- uptime             # one command; its exit code is yours
airlock shell web-1 -- 'ps aux | grep nginx'
tar cz ./site | airlock shell web-1 -- 'tar xz -C /srv/www'
```

A command's words are joined with spaces and run by the account's shell, as
`ssh` does, so quote pipes and redirections that should happen on the server.
stdout and stderr stay apart; `-t` forces a terminal, `-T` none.

**Over SSH, with any client.** Through the [SSH endpoint](#ssh-endpoint),
with a registered key or a certificate. The user is the connection:

```sh
ssh -p 2222 web-1@airlock.example.com
ssh -p 2222 web-1@airlock.example.com uptime
scp -P 2222 ./nginx.conf web-1@airlock.example.com:/tmp/
sftp -P 2222 web-1@airlock.example.com
```

A `Host` entry in `~/.ssh/config` with `Port 2222` and `User web-1` shortens
that to `ssh web-1`.

Limits come from the `shells` config section: four open sessions per connection
(yours and agents', however opened), 30 minutes idle, 12 hours at most.
Open sessions are on the GUI's Recordings page, where **End** stops one. A
session also ends within seconds when what allowed it goes: `allow_shell` is
turned off, the SSH key is removed, the certificate expires or is revoked, or
the token loses its `shell` switch or the connection.

### Shells for an agent

An agent gets nothing of this unless its token says so:

```sh
airlock token create claude-ops --connection web-1 --tool uptime --shell
airlock token update claude-ops --shell=false        # take it away again
```

With `shell`, on the token's connections that have `allow_shell`, the agent
gets shells there: `airlock shell web-1 --token-name NAME` opens one with an
agent's [saved token](#per-project-tokens-with-a-headers-helper). So does plain
`ssh` with a key [bound to the token](#ssh-endpoint). The agent also gets one
more MCP tool:

```json
run_command {"target": "web-1", "command": "systemctl status nginx", "timeout": "30s"}
```

It runs one command without a terminal on one target (no fan-out), for at most
`timeout` (30s by default, 10m at most), and returns `exit_code`, `stdout`,
`stderr`, `timed_out` and `truncated`. Output is capped (`shells.max_output`; more is kept as [big output](#big-output)),
goes through the same rewrite rules and redaction as tool output, and is marked
untrusted; the tool carries MCP's destructive hint. The tool is not listed for
tokens without `shell`, and its `target` lists only connections that allow
shells.

Read the [security model](#security-model) before turning this on: on those
connections the agent is no longer held to your scripts.

### Recordings

Every shell and command is recorded (file transfers too), yours and an
agent's alike, as an [asciicast v2](https://docs.asciinema.org/manual/asciicast/v2/)
file under `recordings.dir/YYYY/MM/DD/` (mode 0600; `state_dir/recordings` by default). Recording is not
optional: if the file cannot be created no session starts, and if a write
fails or the file passes `recordings.max_size` the session ends.

- A terminal session records what was printed **and what was typed**. A
  password typed at a `sudo` prompt is in the recording even though the
  terminal did not echo it. Treat recordings like the credentials they may
  hold.
- A command records the command line, then stdout and stderr.
- `scp` and `sftp` record who, when and how many bytes, not file contents.

```sh
airlock recording list --connection web-1 --since 24h
airlock recording show rec_20261218T101502_4f1c2a9e            # print what it printed
airlock recording show rec_20261218T101502_4f1c2a9e --file s.cast   # save; play with asciinema
```

Reading one is treated like a change: from the CLI it waits for your passkey
(when approval is on), and the GUI's Recordings page needs a recent sign-in to
view or download one. The page filters by connection, connection tag (every
tag chosen must match), who and kind, each picked from the values in use.
**View** draws what a session printed with [xterm.js](https://xtermjs.org/),
and **Watch** on an open session follows it live; what was typed is never
shown, only downloaded. Each `shell_open` and `shell_close` audit record names its
recording, and the GUI's audit page links to it. Files older than
`recordings.retention` (`90d`) are deleted daily.

## Certificates instead of long-lived keys

SSH certificates replace keys that work forever with ones that work for
minutes or hours. airlock can use them in both directions, independently.

### Certificates for the SSH endpoint

Instead of registering a key with `airlock sshkey create`, ask airlockd to sign
the key you already have. airlockd keeps its own certificate authority in the
vault (made on first use; `airlock sshcert list` and `airlock status` show its
fingerprint).

```sh
airlock sshcert issue                                   # signs ~/.ssh/id_ed25519.pub for 8h
airlock sshcert issue --key ~/.ssh/work.pub --connection web-1 --ttl 1h
ssh -p 2222 web-1@airlock.example.com                   # ssh finds the certificate itself
airlock sshcert list
airlock sshcert revoke 12
```

Issuing is an owner change: one passkey approval, then no more until it
expires. The certificate is saved next to the key as `KEY-cert.pub`, which
`ssh` picks up without configuration. It is good only for the connections it
names (all the endpoint serves, unless you pass `--connection`), for at most
`ssh_endpoint.max_cert_ttl`. Revoking one, or its expiry, ends its sessions
within seconds; the GUI's Security page lists and revokes them too. With
`"accept_keys": false` the endpoint accepts certificates only, so no
long-lived key can log in to it.

### Certificate login to servers

A connection normally logs in with a key that sits in the vault for as long as
the public half sits in the server's `authorized_keys`. A certificate
authority credential removes the long-lived key: for every login airlockd makes
a new key in memory, signs a certificate for it that lasts five minutes, and
throws both away.

```sh
airlock credential create ops-ca --type ssh_ca                   # prints the CA's public key
airlock credential create ops-ca --type ssh_ca --ttl 2m --source-address 192.0.2.10
```

Each server has to trust the CA **once**. You (or your configuration
management) install that; airlock never writes to a server's SSH setup.
`airlock credential show ops-ca` prints both ways with the key filled in:

1. **For every account on the server**, as root: put the public key in
   `/etc/ssh/airlock_ca.pub`, add `TrustedUserCAKeys /etc/ssh/airlock_ca.pub`
   to `sshd_config`, and reload sshd. sshd then accepts a certificate signed
   by that CA for the account it names, while it is valid.
2. **For one account only**, where you can't change `sshd_config`: add one
   line to that account's `authorized_keys`:
   `cert-authority ssh-ed25519 AAAA… airlock-ca:ops-ca`.

Either way this works **beside** `authorized_keys`: keys already there keep
working and nothing in the file changes (with the second way, you add one
line). To move a connection over:

```sh
airlock connection update web-1 --credential ops-ca
airlock connection test web-1
```

and, when you are ready, remove the old key from the server yourself.

Each certificate names the connection's user as its only principal, carries
the ID `airlock:<connection>:<random>` (sshd logs it with every login and
airlockd logs it when it signs, so the two logs can be matched), permits port forwarding
only if the connection has tunnel ports and a terminal only if it allows
shells, and never agent or X11 forwarding. With `--source-address` sshd also
refuses it from anywhere but the gateway. A server that rejects the
certificate blocks the connection like any rejected login. What stays
long-lived is the CA key in the vault: whoever holds the gateway and its vault
key can still log in, as before; what goes away is a login key that could be
copied and used from elsewhere, or that keeps working after you forget it.

## Runner modes

By default airlock places a small static binary on the server to run scripts
safely. Choose per connection with `--runner-mode`, and the one new
connections start with under Settings (`airlock settings set --runner-mode`):

- **kept** (default unless Settings says otherwise): stays at `~/.airlock/airlock-runner`. Its SHA-256 is
  checked before every call and it is replaced if it differs.
- **ephemeral**: uploaded to `~/.airlock-run-<random>/` for each call; the
  runner deletes itself before running anything. Leftovers older than ten
  minutes (from a killed upload) are swept on the next connection.

- **none**: nothing is placed. Scripts run through a fixed `/bin/sh` command
  that receives the environment, arguments and script on stdin (base64, never
  parsed by a shell), clears the environment with `env -i` and stops the script
  with `timeout`; anything the script leaves running in the background is
  killed when it exits. The server needs `env`, `base64`, `timeout`, `readlink`
  and `find`. `timeout` must be GNU coreutils' (or a BSD one): BusyBox's neither stops
  the whole script nor reports a timeout, so a server with it is
  refused.
  Interpreters get the same root-ownership check. What you give up:
  - **built-in tools** are not offered on the connection, since keeping them
    inside `roots` needs the runner's kernel-enforced path checks;
  - the script reaches the interpreter through a pipe rather than a sealed
    in-memory file, so an interpreter that must seek in its script file won't work;
  - tunnels use one SSH channel, with no [lanes](#tunnels);
  - stopping a timed-out script relies on the server's `timeout`, and the output
    limit is enforced by closing the session.

In every mode, whatever the account's shell startup files print (a
banner, a terminal title) is dropped before airlock reads a command's
output, so a chatty `.bashrc` does not get in the way.

For a script the runner is one-shot in both of its modes. The one thing that
stays running is a tunnel **relay** (`airlock-runner relay`), one per pooled
SSH connection that carries striped tunnels: it listens on a socket in a
private folder under `~/.airlock/relay-*`, accepts only lanes that present the
secret airlockd gave it on stdin, reaches only the loopback port or socket the
tunnel was granted, and exits and removes its folder (and an empty
`~/.airlock`) when that SSH connection closes (leftovers are swept by the next one). `airlock connection uninstall
NAME` removes the runner and stops the relay, which ends striped tunnels open
on it. The commands airlockd runs over
SSH are fixed strings; the only variable part is a random hex nonce.

### Blocked connections

When a server rejects airlock's login, the connection is blocked for
`servers.breaker_for` without further attempts; agents see it as unavailable.
`airlock connection list` shows `blocked`; fix the credential and run
`airlock connection unblock NAME`.

### Audit

Everything airlockd does for someone writes one JSON record to `audit_log`:
tool calls, tunnels, shells, SSH logins and logouts, sign-ins, approvals, and
every owner change, whether it came from the API, the web GUI or the admin
socket. A record's `msg` is its type (`tool_call`, `tunnel_open`,
`connection_update`, `token_revoke`, `web_signin`, …), and every record uses
the same keys:

| Key | Meaning |
| --- | --- |
| `actor`, `actor_kind` | Who did it (a token name, an SSH key, or `owner`) and what they are. |
| `via`, `addr` | How they came in (`mcp`, `api`, `web`, `ssh`, `admin`) and from where. |
| `login` | The SSH login it happened in, for a tunnel or a shell opened over SSH. |
| `target` | The connection it happened on. |
| `subject` | What was acted on when that is not the connection: a script, token, secret, switch. |
| `tool` | The tool called. |
| `ok`, `error` | Whether it happened, and if not the real cause, which an agent is not shown. |

A tool call also records its request id and duration. The gateway keeps the
last 2000 records in memory:

```sh
airlock audit tail                               # the last 50 records
airlock audit tail --connection web-1 --follow   # keep printing new ones
airlock audit tail --tool restart_app --json     # one JSON record per line
airlock audit tail --actor laptop-claude         # what this token did
airlock audit tail --type tunnel                 # tunnel_open and tunnel_close
```

## Before using airlock on real servers

- Tell whoever watches those servers: a binary named `airlock-runner` will
  appear in the login user's home (or briefly, in ephemeral mode) and run
  scripts over SSH. If that is unwelcome, use runner mode `none`.
- Install the credential's public key the way you normally manage access;
  airlock does not touch `authorized_keys`.
- Start with read-only scripts and a narrow token, and read the audit log.
- Leave `allow_shell` off until you need it, and take the footprint (below)
  before your first interactive shell: a shell's own startup and history
  files (`.bash_history`) are the account's, not airlock's, and will show in
  a later diff.
- If the gateway's certificate comes from an internal CA, the machines that
  run the CLI must trust it: on macOS that means the keychain (the CLI uses
  the system's trust store, not `SSL_CERT_FILE`); on Linux, the system store
  or `SSL_CERT_FILE`.

### Acceptance on a first server

`scripts/footprint.sh` is a read-only snapshot of what airlock could change
on a server: the login account's home (modes, owners, sizes and SHA-256 of
files), every `authorized_keys` file sshd may read for it, its crontab, and
any process running from `.airlock`. Run it through your own SSH access, not
airlock's:

```sh
ssh ops@web-1.example.com sh -s < scripts/footprint.sh > before.txt
# keys outside home, and sshd_config not readable by the account (RHEL):
ssh ops@web-1.example.com sh -s -- /etc/ssh/authorized_keys/%u < scripts/footprint.sh > before.txt
```

Then, with the connection in kept mode:

1. `airlock connection test web-1` shows the architecture and `installed`.
2. Through your agent (or `airlock tool run`): one script tool, one built-in,
   a fan-out call across two connections, and a dry run of a tool that has
   `dry_run`. Check each in `airlock audit tail`.
3. `airlock connection uninstall web-1`.
4. Take `after.txt` the same way. `diff before.txt after.txt` must print
   nothing: `authorized_keys` untouched, nothing left in home, nothing
   running.

`mise run test:install` runs this whole list against throwaway hosts first; see
[Install test](#install-test).

## Development

Requirements: [mise](https://mise.jdx.dev) and Podman (or Docker).

```sh
mise install          # Go and golangci-lint at pinned versions
mise run build        # ./bin
mise run test         # unit tests
mise run test:linux   # every unit test inside a Linux container (runner tests need Linux)
mise run lint
```

### Dev stack

A local airlockd with two OpenSSH test servers, for trying things by hand.
`AIRLOCK_ENGINE=docker` picks Docker; otherwise Podman is used when installed.

```sh
mise run stack         # build and start; bare (empty database)
mise run stack:seed    # load dev/fixtures: credentials, tagged scripts,
                       # connections web-1 (shells allowed), web-2 (ephemeral runner),
                       # web-2-bare (no runner), web-2-ca (certificate login), web-1-pw,
                       # SSH key dev, agent token dev-agent (all tools, ports 8080 and 5432, services sql and dump_app,
                       # no shell), agent token dev-db (web-1, tools tagged db; reads and backs up what the test
                       # database servers hold, and has databases dev_* on the dev ones), a PostgreSQL and a MariaDB
                       # server on each machine, a PostgreSQL server without SSH (direct-pg), and the policy
                       # personal-data on the test ones
mise run shell:admin   # shell with the airlock CLI, logged in as the owner (tab completion on);
                       # `mise run shell` is the same
mise run shell:agent   # shell with only the dev-agent token: what an agent gets
mise run stack:logs
mise run stack:down    # stop, keep data
mise run stack:reset   # remove data (keys in .dev/ are kept)
```

| Service | Where | Notes |
|---|---|---|
| gateway | `http://127.0.0.1:8443` (MCP at `/mcp`) | plain HTTP, published on loopback only |
| web GUI | `http://localhost:8445` | password in `.dev/owner.password` |
| SSH endpoint | `127.0.0.1:2222` | tunnels, and shells on web-1; the seed registers `.dev/keys/id_ed25519` as key `dev` |
| metrics | `http://127.0.0.1:9464/metrics` | Prometheus text |
| web-1, web-2 | inside the stack only | users `deploy` (key) and `pwuser` (password), logs in `/var/log/app`; on their own loopback, a file server on `127.0.0.1:8080` and PostgreSQL on `127.0.0.1:5432` (role and database `app`, password `airlock-dev-db`), with the sample database `shop`, and MariaDB on `127.0.0.1:3306` with `blog` (user `app`, the same password); web-1 lists both as tunnel ports, and has the services `sql` (port), `pg` (socket), `dump_app` and `restore_copy` (the stream scripts `db_dump` and `db_load`, with the password in the connection's secret `PGPASSWORD`). Their sshd trusts the CA in `/etc/ssh/airlock_ca.pub`, which `stack:seed` fills with `dev-ca`'s key as root |
| db-1 | inside the stack only | the same image, whose PostgreSQL and MariaDB listen on the network, with a certificate for `db-1` from the CA `.dev/tls/ca.crt` (`/dev-state/tls/ca.crt` in `shell:admin`); no connection leads to it |

Keys, the vault key and tokens, and the GUI password, are generated into `.dev/`
(gitignored) on the first `mise run stack`. Open the GUI at `localhost`, not
`127.0.0.1`: it accepts only its `base_url` origin. To point Claude Code at the stack after seeding:

```sh
claude mcp add --transport http airlock-dev http://127.0.0.1:8443/mcp \
  --header "Authorization: Bearer $(cat .dev/agent.token)"
```

**Two shells, two points of view.** Both run in the stack's network and have
Claude Code installed (Anthropic's native installer, in the dev client image
only):

| | `shell:admin` | `shell:agent` |
|---|---|---|
| airlock credential | owner session, from `.dev/owner.token` | the agent token `dev-agent`, saved under its name |
| Mounted | `.dev/` at `/dev-state`; not the repo | one file, the agent token; nothing else from the host |
| Starts in | `/work`, a scratch folder | `/work`, a scratch project already set up with `airlock use dev-agent` (`.airlock.json`, `.mcp.json`) |
| Claude Code sees | the `airlock` CLI as the owner | the `airlock` MCP server through the headers helper |

The agent shell is the rule from
[Per-project tokens](#per-project-tokens-with-a-headers-helper) made concrete:
no owner credential sits next to the agent, so `airlock connection list` and
the like are refused there, and the token decides what Claude can do. It is a
model for a locked-down agent container.

Inside Claude Code the status line says which one is open: `airlock ADMIN ·
owner @ gateway:8443` in cyan or `airlock AGENT · token dev-agent @
gateway:8443` in yellow, with the model and folder. A status line you set
yourself in a shell is kept.

Run `claude` and `/login` once in each shell; the sign-in is kept in a volume
per shell until `mise run stack:reset`. The shells never receive
`ANTHROPIC_API_KEY` (the entrypoint drops it), so Claude Code there cannot
bill the API by accident. The containers run as root, which Claude Code's
`--dangerously-skip-permissions` refuses. Building the image downloads Claude
Code, so the first `mise run stack` and `mise run itest` need the network.

Fixtures use the CLI's own import formats (`dev/fixtures/credentials.json`,
`connections.json`, `tools/<name>/{tool.json,script}`), so editing them is
also a way to try those formats. In `mise run shell:admin`, try
`airlock shell web-1`, `ssh -i /dev-state/keys/id_ed25519 -p 2222 web-1@gateway`
and `airlock recording list`.

### Integration tests

```sh
mise run itest         # builds, then runs ./itest against its own stack
```

The tests start a separate stack (project `airlock-itest` on
`127.0.0.1:18443`, `18444`, `18422` and `18464`, state in `.itest/`), so the dev stack keeps running. They
cover tools end to end (all three runner modes, password logins, fan-out, built-ins),
big output (`read_output` pages and the resource compared by SHA-256, another token refused) and `find`/`grep` paging,
live catalog changes, replacement of a tampered runner, sweeping of stale
ephemeral folders, blocking after one rejected login, what the agent sees,
GUI sign-in and sign-out, CLI login and `mcp headers`, tunnels over HTTPS and the SSH
endpoint (64 MiB transfers checked by SHA-256, and every refusal), a ~100 MB
PostgreSQL `pg_dump`/`pg_restore` through tunnels, over HTTPS and through the SSH endpoint, compared row for row,
striped tunnels (lanes in the audit log, one lane without a runner) and a service's own `idle_timeout`,
shells (OpenSSH with a terminal, a command and `scp` through the SSH endpoint,
`airlock shell` as the owner and as an agent, `run_command` with both switches
and without either, a transcript for each), certificates both ways (issue,
log in, wrong connection, revoke; a server that trusts the CA and one that
does not),
databases on real PostgreSQL and MariaDB servers (what an agent's rules refuse, from every side, partitions,
backups made before a table was denied, databases made and dropped by name, names that are commands, a token revoked or a policy
added during a transfer),
metrics, `airlockd status` and a backup, and the footprint on the servers: `authorized_keys` unchanged, nothing left by the
ephemeral runner or with no runner, only `~/.airlock/airlock-runner` by the kept one (and a tunnel relay's folder while it runs), nothing
after `airlock connection uninstall`. `AIRLOCK_ITEST_KEEP=1` leaves the stack up
for a look afterwards. CI runs them on Docker and Podman.

### Releasing

```sh
mise run release:dry   # builds the archives and the Homebrew formula into ./dist
git tag -s --cleanup=whitespace -F notes.md v1.2.3 && git push origin v1.2.3
```

Pushing the tag releases it (`.goreleaser.yaml`): the archives and
`SHA256SUMS` go to GitHub, and the formula to
[homebrew-formulae](https://github.com/jlrickert/homebrew-formulae) with the
`HOMEBREW_TAP_GITHUB_TOKEN` secret. The first line of `notes.md` is a title;
the rest is the release's notes.

### Install test

```sh
mise run test:install   # builds the release, then installs and checks it on systemd hosts
```

The install test (`installtest/`, `scripts/install-test.sh`) installs airlock the
way this README says, on hosts that behave like VMs: systemd as PID 1, the
release tarball, the setup commands above run verbatim (extracted from this
file, so they cannot drift), the hardened `deploy/` unit, TLS from a
throwaway CA. The servers are Debian and AlmaLinux with `authorized_keys`
under `/etc/ssh`, owned by root, and a `.bashrc` that prints a banner. It
checks the unit's sandbox (`systemd-analyze security`, no syscall-filter
kills), TLS 1.3 only, GUI sign-in over HTTPS, the acceptance list above with
`scripts/footprint.sh`, both kinds of tunnel (striped through the relay under
a real sshd, then uninstalled), recorded commands over HTTPS
and SSH with transcripts private to the service, certificate logins set up
both ways (`TrustedUserCAKeys` on AlmaLinux, a `cert-authority` line on
Debian) with a source address, a PostgreSQL and a MariaDB database copied,
backed up and restored by the service, logrotate and reload, a
certificate renewal by reload, the backup timer's unit and a restore, and a
vault that starts sealed without its credential. The hosts use
`127.0.0.1:19443`, `19444`, `19422` and `19464` and the `airlock-installtest`
network; `AIRLOCK_INSTALLTEST_KEEP=1` leaves them up (`scripts/install-test.sh on
client bash` for a shell, `scripts/install-test.sh down` to remove them). The
`deploy/` units run as shipped; in a container systemd cannot give the
backup unit its own network namespace and says so, which is the one setting
this test does not exercise. It is not part of CI.

## License

[Apache-2.0](LICENSE)
