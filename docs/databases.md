# Databases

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

## Reaching a server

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

## Policies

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

## What an agent may do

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

## Client programs and backups

airlockd runs `pg_dump` and `psql`, or `mariadb-dump` and `mariadb`, from its
own host. The airlockd image has them. Elsewhere, install the ones you need;
`pg_dump` must be no older than the server it reads. PostgreSQL's must be a
release that refuses commands hidden in a dump: 18 or later, or 17.6, 16.10,
15.14, 14.19 or 13.22. airlock refuses to run older ones.

Backups are folders under `databases.backups_dir`, readable by airlockd's
account only, and stay until you delete them. They are **not encrypted**, and
`airlockd backup` does not include them. When they reach
`databases.max_backups`, new ones are refused until you delete some.
