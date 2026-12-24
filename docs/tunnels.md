# Tunnels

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

## Tunnel services

`tunnel_ports` gives a client a port number. A **service** gives it a name, and
lets you decide what is behind the name. This is how to give an AI something
narrower than a shell: SQL, one protocol on one socket, or one approved command
whose input and output are the stream.

A connection's service ends in exactly one of three places:

| Kind | Ends in | Use it for |
|---|---|---|
| `port` | `127.0.0.1:PORT` on the server | a database, an admin UI, a mail or FTP daemon on loopback |
| `socket` | a unix socket on the server | PostgreSQL or MySQL sockets, a custom command server |
| `script` | an approved [stream script](scripts.md#stream-scripts) with parameters you fix | a dump, a restore, a log follower, any "do this one thing" wrapper |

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

## SSH endpoint

For people and tools that speak SSH, such as Navicat, DBeaver, siphon or plain
`ssh`, airlockd can run an SSH server on its own listener. It is **one
address for every connection**: the SSH user picks the connection, and the
destination must be one of its tunnel ports on `localhost` or one of its
services by name. It forwards ports, and on connections that allow them it
gives [shells](shells.md):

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
[short-lived certificate](certificates.md#certificates-for-the-ssh-endpoint) instead.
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
