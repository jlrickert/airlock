# Writing scripts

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

## Variables and secrets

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

In [runner mode](servers.md#runner-modes) `none` there is no runner to hand the
environment over privately: the server's `timeout` and `env` start the
script with the variables and secrets as their arguments, so while the
script runs they show in `ps` to every account on the server (unless `/proc`
is mounted with `hidepid`). Use `kept` or `ephemeral`, which pass the
environment straight to the script, on a connection with secrets that other
accounts on the server must not see.

Descriptions and examples are for the agent; airlock never treats them as a
security control. Write them so a model can pick the right tool and
parameters without trial and error.

## Stream scripts

A definition with `"stream": true` is not a tool. It never appears over MCP
and no token can select it as one; it runs only as a connection's
[script service](tunnels.md#tunnel-services). Its stdin and stdout are the tunnel:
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
is stopped. Stream scripts work in every [runner mode](servers.md#runner-modes),
`none` included. A script behind a service cannot be deleted until the
service is removed.

## Built-in tools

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

A token that is granted [databases](databases.md) also gets the `db_…` tools.
They take a database as `SERVER/DATABASE`, not a target, and no tool choice of the token turns
them on or off: the grants do.

## Big output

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

## Tags, allow and deny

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
