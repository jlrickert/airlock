# Security model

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
  reaches. See [Tags, allow and deny](scripts.md#tags-allow-and-deny).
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
  token that made the call (see [Big output](scripts.md#big-output)).
- **Nothing about how a server is reached reaches the agent.** Errors are
  fixed, neutral messages; the real cause goes to the audit log. A leak test
  (`internal/gateway/leak_test.go`) plants markers in every host, user, port,
  key, path and variable and fails if any appears in anything airlock sends an
  agent. This covers what airlock writes; script descriptions, examples and
  script output are yours and are not policed.
- **Credentials are encrypted at rest** (AES-256-GCM under a data key wrapped
  by a key you supply at runtime). The key is never stored next to the
  database. So are connection [secrets](scripts.md#variables-and-secrets), which no
  page, endpoint or command ever shows again, and whose values come back as
  `[redacted]` in a script's output.
- **A rejected login blocks the connection** after one attempt, so a bad or
  revoked key cannot hammer a server or lock an account.
- **Tunnels reach only listed loopback ports.** A tunnel goes to
  `127.0.0.1:PORT` on the server, and only for ports in the connection's
  `tunnel_ports`; an agent token also needs the port in its own list. See
  [Tunnels](tunnels.md).
- **A tunnel service is a name, not an address.** A connection can offer
  named services; a token lists the names it may open, and the agent learns
  names and descriptions only. A port or socket service is raw access to
  whatever listens there, so what it allows is decided by that program's own
  login (a database role). A script service is only what the script does:
  the agent gets its bytes, never the command, its parameters or the
  credentials it uses. See [Tunnel services](tunnels.md#tunnel-services).
- **Tables a policy denies never reach an agent through airlock's database
  tools.** An agent works only on databases its token is granted, cannot send
  SQL, and is refused when a transfer, a backup or a restore touches a denied
  table. What else on that server could read those tables
  is yours to judge; see [Databases](databases.md) for what airlock refuses and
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
opt-ins, a transcript of every session (see [Recordings](shells.md#recordings)) and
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
[Per-project tokens](agents.md#per-project-tokens-with-a-headers-helper)). Once you
have a passkey, owner power also needs you in person: every change made with
an owner token or a CLI session waits for your passkey in the browser (see
[Approving CLI changes](cli.md#approving-cli-changes)). That covers every tool run
from the CLI too. A stolen session or owner token can then read, but not
change anything.
