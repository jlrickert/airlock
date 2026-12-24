# Tokens and connecting an agent

```sh
airlock token create claude-web --tag web --tool tail_log --tool read_file \
  --cidr 192.0.2.10/32 --rate 60/min --expires 30d      # prints the token once
```

A token reaches connections by name (`--connection`), by tag (`--tag`) or all
of them (`--all-connections`), and tools by name (`--tool`), by tag
(`--tool-tag`) or all of them (`--all-tools`); denies (`--deny-…`) always win
(see [Tags, allow and deny](scripts.md#tags-allow-and-deny)). Scope changes apply to the next call; `airlock token revoke`
ends its sessions. Add it to Claude Code:

```sh
claude mcp add --transport http airlock https://airlock.example.com:8443/mcp \
  --header "Authorization: Bearer $(cat claude-web.token)"
```

The agent gets one tool per script and built-in it can reach, plus
`list_targets` (names, descriptions, tags and tools of its targets, and
[tunnel service](tunnels.md#tunnel-services) names — no addresses). Each tool takes `target`, and fan-out tools also `targets` or
`tags` (every target with any of them).

## The same from the CLI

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

## Per-project tokens with a headers helper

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
