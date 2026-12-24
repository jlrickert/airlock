# Contributing

Requirements: [mise](https://mise.jdx.dev) and Podman (or Docker).

```sh
mise install          # Go and golangci-lint at pinned versions
mise run build        # ./bin
mise run test         # unit tests
mise run test:linux   # every unit test inside a Linux container (runner tests need Linux)
mise run lint
```

## Dev stack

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
[Per-project tokens](docs/agents.md#per-project-tokens-with-a-headers-helper) made concrete:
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

## Integration tests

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

## Install test

```sh
mise run test:install   # builds the release, then installs and checks it on systemd hosts
```

The install test (`installtest/`, `scripts/install-test.sh`) installs airlock the
way the docs say, on hosts that behave like VMs: systemd as PID 1, the
release tarball, the commands of [Gateway setup](docs/gateway.md) run verbatim (extracted
from that page, so they cannot drift), the hardened `deploy/` unit, TLS from a
throwaway CA. The servers are Debian and AlmaLinux with `authorized_keys`
under `/etc/ssh`, owned by root, and a `.bashrc` that prints a banner. It
checks the unit's sandbox (`systemd-analyze security`, no syscall-filter
kills), TLS 1.3 only, GUI sign-in over HTTPS, the [acceptance list](docs/servers.md#acceptance-on-a-first-server) with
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

## Releasing

```sh
mise run release:dry   # builds the archives and the Homebrew formula into ./dist
git tag -s --cleanup=whitespace -F notes.md v1.2.3 && git push origin v1.2.3
```

Pushing the tag releases it (`.goreleaser.yaml`): the archives and
`SHA256SUMS` go to GitHub, and the formula to
[homebrew-formulae](https://github.com/jlrickert/homebrew-formulae) with the
`HOMEBREW_TAP_GITHUB_TOKEN` secret. The first line of `notes.md` is a title;
the rest is the release's notes.
