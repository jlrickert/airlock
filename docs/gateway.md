# Gateway setup

On a Linux host, from the extracted `airlockd` [archive](../README.md#install) (its `deploy/` holds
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

## Configuration

| Key | Meaning |
|---|---|
| `state_dir` | Database and admin socket (mode 0700). |
| `audit_log` | File for JSON audit records; stderr if empty. |
| `log_level` | `debug`, `info`, `warn` or `error`. |
| `api` | The listener for `/mcp` and `/api/v1`: `listen`, its address; `tls`, `{"cert", "key"}` files (TLS 1.3 only; without it `listen` must be loopback unless `allow_plain_http` is set, for a TLS-terminating proxy); `trusted_proxies`, the CIDRs of proxies whose `X-Forwarded-For` names the client, see [Behind a proxy](#behind-a-proxy); `public_url`, optional, where agents reach it, such as `https://airlock.example.com:8443` (no path), only shown in the commands the GUI's token pages print; and `session_timeout`, after which an idle MCP session is closed (1h). |
| `web` | The optional [web GUI](web-gui.md). Without it the GUI is off. |
| `ssh_endpoint` | `{"listen", "allowed_cidrs"}`: the SSH endpoint for tunnels, and shells where allowed; see [SSH endpoint](tunnels.md#ssh-endpoint). Off without it. Also `max_cert_ttl` (24h; 1m to 30 days), the longest [certificate](certificates.md#certificates-for-the-ssh-endpoint) it issues, and `accept_keys` (true); set that to false to accept certificates only. |
| `metrics` | `{"listen", "allowed_cidrs"}`: Prometheus metrics; see [Operations](#operations). Off without it. |
| `tools` | `per_connection` (4) and `total` (32) concurrent tool calls. |
| `servers` | airlockd's SSH connections to servers: `dial_timeout` (10s), `idle_timeout` (5m) for pooled connections, and `breaker_for`, how long a rejected login blocks a connection (1h; `0s` = until unblocked by hand). |
| `tunnels` | `per_connection` (16 open tunnels), `idle_timeout` (30m) and `max_duration` (12h), and `lanes` (8 SSH channels per tunnel, 1 to turn striping off, at most 32); see [Tunnels](tunnels.md). A [service](tunnels.md#tunnel-services) can set its own time limits. |
| `shells` | Limits for [shells](shells.md): `per_connection` (4 open sessions), `idle_timeout` (30m) and `max_duration` (12h). `max_output` (1MiB) caps each stream of `run_command`. |
| `recordings` | Where shell [recordings](shells.md#recordings) go: `dir` (`state_dir/recordings`), `retention` (`90d`) and `max_size` (1GiB, then the session ends). A `dir` outside `state_dir` must be writable by airlockd: under the shipped unit, add it to `ReadWritePaths=`. |
| `databases` | Work on [databases](databases.md): `max_jobs` (4 at once) and `max_duration` (12h) of a transfer, backup, restore or drop; `backups_dir` (`state_dir/backups`) and `max_backups` (20GiB in all); and `programs`, paths by name (`pg_dump`, `psql`, `mariadb-dump`, `mariadb`) of client programs that are not on the `PATH`. A `backups_dir` outside `state_dir` needs `ReadWritePaths=`, as for recordings. |
| `outputs` | [Big output](scripts.md#big-output) kept for the agent to read: `ttl` (1h, at most 24h), `max_size` (32MiB a call, split across fan-out targets; at most 48MiB, 0 keeps nothing) and `max_memory` (256MiB in all, oldest dropped first). Kept in memory only; a restart drops it. |

Durations are Go durations such as `90s` or `1h30m`, or whole days such as
`30d`. Sizes are bytes, or a number with `KiB`, `MiB` or `GiB`.

`airlockd config check` validates a file.

## Behind a proxy

A reverse proxy can put the API and the [web GUI](web-gui.md) on one address,
such as `https://airlock.example.com`, without a port. Send `/mcp`,
`/api/v1/`, `/tunnel/` and `/shell/` to the `api` listener and everything else
to `web`; the GUI uses none of those paths. With the proxy on the same host:

```json
"api": {
  "listen": "127.0.0.1:8443",
  "trusted_proxies": ["127.0.0.1/32"],
  "public_url": "https://airlock.example.com"
},
"web": {
  "listen": "127.0.0.1:8444",
  "trusted_proxies": ["127.0.0.1/32"],
  "base_url": "https://airlock.example.com"
}
```

- Set `trusted_proxies` on both. Without it every client has the proxy's
  address: token `--cidr` limits and `allowed_cidrs` check the wrong one,
  sign-in throttling treats everyone as one client, and the audit log doesn't
  show who called. On loopback, `/mcp` also refuses every request that
  doesn't name `localhost` in its `Host` header until it is set.
- List only the proxy itself. Whatever can connect from a trusted address can
  claim to be any client.
- The proxy must add the client's address to `X-Forwarded-For`, pass HTTP/1.1
  upgrades and not buffer responses, and its timeouts must be longer than the
  `idle_timeout` of `tunnels` and `shells`.
- The [SSH endpoint](tunnels.md#ssh-endpoint) isn't HTTP and keeps a port of
  its own.

## Hardening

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

## Operations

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
same goes for backups of [databases](databases.md#client-programs-and-backups).

**Audit log rotation and certificate renewal.** airlockd reopens
`audit_log` and reloads its TLS certificates on `SIGHUP`
(`systemctl reload airlockd`), so logrotate can move the file aside without
copying it and a renewed certificate is served without a restart; `deploy/airlockd.logrotate` keeps a year of weekly files.

## Audit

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

## Upgrading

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
