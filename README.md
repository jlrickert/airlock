# airlock

airlock lets AI agents do work on remote servers only through scripts you
have written and approved. Each script becomes one MCP tool. An agent sees
tool names, parameters and results — never hosts, accounts, credentials or
how servers are reached.

It is a single-user tool: one owner runs `airlockd` (the gateway) and manages
it with the `airlock` CLI or a web GUI.

```
agent ──MCP──▶ airlockd ──SSH──▶ server: airlock-runner runs the approved script
               (tokens, scripts,          (no shell, sealed script, cleared env,
                vault, audit)              timeout, capped output)
```

1. The agent calls a tool, e.g. `tail_log {"target": "web-1", "log": "errors"}`.
2. airlockd checks that the agent's token allows that target and that tool (by
   name or by its [tags](docs/scripts.md#tags-allow-and-deny)), and that the
   parameters match the tool's schema.
3. airlockd logs in to the server over SSH with the credential from its
   encrypted vault, checking the pinned host key.
4. It places `airlock-runner` on the server (see [Runner modes](docs/servers.md#runner-modes))
   and sends the request as JSON on stdin; in runner mode `none` it places
   nothing and uses the server's own shell instead.
5. The runner validates the parameters again, runs the script and prints JSON.
6. airlockd rewrites, redacts and truncates the output, marks it as untrusted
   and returns it.

Besides scripts, airlock offers:

- **[Databases](docs/databases.md):** copy, back up and restore PostgreSQL,
  MariaDB and MySQL, without an agent ever seeing the tables your policies
  deny.
- **[Tunnels](docs/tunnels.md):** reach a port or a named service on a
  server, from the CLI or any SSH client.
- **[Shells](docs/shells.md):** recorded, for you and, only if you say so, for
  an agent.

## Security in brief

- airlockd holds real login credentials for every server you add. Whoever
  controls the gateway has a shell on all of them, so run it on a machine you
  trust.
- An agent gets only the tools and servers its token allows. Parameters are
  checked against a schema and never pass through a shell.
- Credentials are encrypted at rest and never shown to an agent. Everything
  done through airlock is in the audit log.
- Shells are off by default. Where you allow an agent one, it can run anything
  and learn how that server is reached.

Read the [security model](docs/security.md) before you add real servers.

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

Then set up the gateway: [Gateway setup](docs/gateway.md).

## Quick start

With a gateway running, on your own machine:

```sh
airlock login --server https://airlock.example.com:8443

# A key for the server. This prints the public half; install it there yourself
airlock credential create deploy-key --type ssh_key
airlock connection create web-1 --host web-1.example.com --user deploy --credential deploy-key
airlock connection test web-1
```

A script is a definition and a body:

```sh
cat > tool.json <<'EOF'
{
  "name": "disk_free",
  "type": "shell",
  "description": "Free space on the file system that holds a folder.",
  "params": {
    "type": "object", "additionalProperties": false, "required": ["folder"],
    "properties": {"folder": {"type": "string", "enum": ["/", "/var"]}}
  },
  "args": ["{folder}"]
}
EOF
cat > disk_free.sh <<'EOF'
#!/bin/sh
exec df -h "$1"
EOF
airlock script create disk_free --type shell --def tool.json --body disk_free.sh
airlock tool run disk_free --connection web-1 --param folder=/var

# What an agent may do. This prints the token, once
airlock token create my-agent --connection web-1 --tool disk_free
```

On the machine where the agent runs, in its project folder:

```sh
airlock token save my-agent --server https://airlock.example.com:8443 --token-stdin < my-agent.token
airlock use my-agent        # writes .airlock.json and .mcp.json for Claude Code; neither holds the token
```

Give agents only agent tokens. Never run `airlock login` where one runs
unattended.

## Documentation

- [Security model](docs/security.md): what airlock protects, what it does not, and the two kinds of credentials.
- [Gateway setup](docs/gateway.md): installing `airlockd`, its configuration, hardening, metrics, backups, the audit log and upgrades.
- [Web GUI](docs/web-gui.md): turning it on, signing in, and what each page does.
- [Using the CLI](docs/cli.md): logging in, shell completion, and approving changes with a passkey.
- [Writing scripts](docs/scripts.md): definitions, variables and secrets, stream scripts, built-in tools, and tags.
- [Connecting an agent](docs/agents.md): tokens, Claude Code, and the CLI for agents.
- [Tunnels](docs/tunnels.md): ports, named services, and the SSH endpoint.
- [Databases](docs/databases.md): servers, policies, and what an agent may do.
- [Shells](docs/shells.md): for you and for an agent, and their recordings.
- [Certificates](docs/certificates.md): short-lived ones instead of long-lived SSH keys.
- [Servers](docs/servers.md): what airlock places on them, and what to check before the first real one.

To build, test or release airlock, see [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[Apache-2.0](LICENSE)
