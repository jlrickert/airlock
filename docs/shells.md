# Shells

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

**Over SSH, with any client.** Through the [SSH endpoint](tunnels.md#ssh-endpoint),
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

## Shells for an agent

An agent gets nothing of this unless its token says so:

```sh
airlock token create claude-ops --connection web-1 --tool uptime --shell
airlock token update claude-ops --shell=false        # take it away again
```

With `shell`, on the token's connections that have `allow_shell`, the agent
gets shells there: `airlock shell web-1 --token-name NAME` opens one with an
agent's [saved token](agents.md#per-project-tokens-with-a-headers-helper). So does plain
`ssh` with a key [bound to the token](tunnels.md#ssh-endpoint). The agent also gets one
more MCP tool:

```json
run_command {"target": "web-1", "command": "systemctl status nginx", "timeout": "30s"}
```

It runs one command without a terminal on one target (no fan-out), for at most
`timeout` (30s by default, 10m at most), and returns `exit_code`, `stdout`,
`stderr`, `timed_out` and `truncated`. Output is capped (`shells.max_output`; more is kept as [big output](scripts.md#big-output)),
goes through the same rewrite rules and redaction as tool output, and is marked
untrusted; the tool carries MCP's destructive hint. The tool is not listed for
tokens without `shell`, and its `target` lists only connections that allow
shells.

Read the [security model](security.md) before turning this on: on those
connections the agent is no longer held to your scripts.

## Recordings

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
