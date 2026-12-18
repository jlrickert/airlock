# airlock

airlock lets AI agents do work on remote servers only through scripts you
have written and approved. Each script becomes one MCP tool. An agent sees
tool names, parameters and results — never hosts, accounts, credentials or
how servers are reached.

> **Status:** under construction. See the plan in progress; the README will
> cover setup, the security model and writing scripts once the core lands.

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
mise run stack:seed    # load dev/fixtures: credentials, scripts, group "base",
                       # connections web-1, web-2 (ephemeral runner), web-1-pw, and agent token dev-agent
mise run shell         # shell with the airlock CLI, logged in as the owner
mise run stack:logs
mise run stack:down    # stop, keep data
mise run stack:reset   # remove data (keys in .dev/ are kept)
```

| Service | Where | Notes |
|---|---|---|
| gateway | `http://127.0.0.1:8443` (MCP at `/mcp`) | plain HTTP, published on loopback only |
| web-1, web-2 | inside the stack only | users `deploy` (key) and `pwuser` (password), logs in `/var/log/app` |

Keys, the vault key and tokens are generated into `.dev/` (gitignored) on the
first `mise run stack`. To point Claude Code at the stack after seeding:

```sh
claude mcp add --transport http airlock-dev http://127.0.0.1:8443/mcp \
  --header "Authorization: Bearer $(cat .dev/agent.token)"
```

Fixtures use the CLI's own import formats (`dev/fixtures/credentials.json`,
`connections.json`, `tools/<name>/{tool.json,script}`), so editing them is
also a way to try those formats.

### Integration tests

```sh
mise run itest         # builds, then runs ./itest against its own stack
```

The tests start a separate stack (project `airlock-itest` on
`127.0.0.1:18443`, state in `.itest/`), so the dev stack keeps running. They
cover tools end to end (both runner modes, password logins, fan-out, built-ins),
live catalog changes, replacement of a tampered runner, sweeping of stale
ephemeral folders, blocking after one rejected login, what the agent sees, and
the footprint on the servers: `authorized_keys` unchanged, nothing left by the
ephemeral runner, only `~/.airlock/airlock-runner` by the kept one, nothing
after `airlock connection uninstall`. `AIRLOCK_ITEST_KEEP=1` leaves the stack up
for a look afterwards. CI runs them on Docker and Podman.

## License

[Apache-2.0](LICENSE)
