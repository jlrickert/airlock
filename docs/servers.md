# Servers

## Runner modes

By default airlock places a small static binary on the server to run scripts
safely. Choose per connection with `--runner-mode`, and the one new
connections start with under Settings (`airlock settings set --runner-mode`):

- **kept** (default unless Settings says otherwise): stays at `~/.airlock/airlock-runner`. Its SHA-256 is
  checked before every call and it is replaced if it differs.
- **ephemeral**: uploaded to `~/.airlock-run-<random>/` for each call; the
  runner deletes itself before running anything. Leftovers older than ten
  minutes (from a killed upload) are swept on the next connection.

- **none**: nothing is placed. Scripts run through a fixed `/bin/sh` command
  that receives the environment, arguments and script on stdin (base64, never
  parsed by a shell), clears the environment with `env -i` and stops the script
  with `timeout`; anything the script leaves running in the background is
  killed when it exits. The server needs `env`, `base64`, `timeout`, `readlink`
  and `find`. `timeout` must be GNU coreutils' (or a BSD one): BusyBox's neither stops
  the whole script nor reports a timeout, so a server with it is
  refused.
  Interpreters get the same root-ownership check. What you give up:
  - **built-in tools** are not offered on the connection, since keeping them
    inside `roots` needs the runner's kernel-enforced path checks;
  - the script reaches the interpreter through a pipe rather than a sealed
    in-memory file, so an interpreter that must seek in its script file won't work;
  - tunnels use one SSH channel, with no [lanes](tunnels.md);
  - stopping a timed-out script relies on the server's `timeout`, and the output
    limit is enforced by closing the session.

In every mode, whatever the account's shell startup files print (a
banner, a terminal title) is dropped before airlock reads a command's
output, so a chatty `.bashrc` does not get in the way.

For a script the runner is one-shot in both of its modes. The one thing that
stays running is a tunnel **relay** (`airlock-runner relay`), one per pooled
SSH connection that carries striped tunnels: it listens on a socket in a
private folder under `~/.airlock/relay-*`, accepts only lanes that present the
secret airlockd gave it on stdin, reaches only the loopback port or socket the
tunnel was granted, and exits and removes its folder (and an empty
`~/.airlock`) when that SSH connection closes (leftovers are swept by the next one). `airlock connection uninstall
NAME` removes the runner and stops the relay, which ends striped tunnels open
on it. The commands airlockd runs over
SSH are fixed strings; the only variable part is a random hex nonce.

### Blocked connections

When a server rejects airlock's login, the connection is blocked for
`servers.breaker_for` without further attempts; agents see it as unavailable.
`airlock connection list` shows `blocked`; fix the credential and run
`airlock connection unblock NAME`.

## Before using airlock on real servers

- Tell whoever watches those servers: a binary named `airlock-runner` will
  appear in the login user's home (or briefly, in ephemeral mode) and run
  scripts over SSH. If that is unwelcome, use runner mode `none`.
- Install the credential's public key the way you normally manage access;
  airlock does not touch `authorized_keys`.
- Start with read-only scripts and a narrow token, and read the audit log.
- Leave `allow_shell` off until you need it, and take the [footprint](#acceptance-on-a-first-server)
  before your first interactive shell: a shell's own startup and history
  files (`.bash_history`) are the account's, not airlock's, and will show in
  a later diff.
- If the gateway's certificate comes from an internal CA, the machines that
  run the CLI must trust it: on macOS that means the keychain (the CLI uses
  the system's trust store, not `SSL_CERT_FILE`); on Linux, the system store
  or `SSL_CERT_FILE`.

### Acceptance on a first server

`scripts/footprint.sh` is a read-only snapshot of what airlock could change
on a server: the login account's home (modes, owners, sizes and SHA-256 of
files), every `authorized_keys` file sshd may read for it, its crontab, and
any process running from `.airlock`. Run it through your own SSH access, not
airlock's:

```sh
ssh ops@web-1.example.com sh -s < scripts/footprint.sh > before.txt
# keys outside home, and sshd_config not readable by the account (RHEL):
ssh ops@web-1.example.com sh -s -- /etc/ssh/authorized_keys/%u < scripts/footprint.sh > before.txt
```

Then, with the connection in kept mode:

1. `airlock connection test web-1` shows the architecture and `installed`.
2. Through your agent (or `airlock tool run`): one script tool, one built-in,
   a fan-out call across two connections, and a dry run of a tool that has
   `dry_run`. Check each in `airlock audit tail`.
3. `airlock connection uninstall web-1`.
4. Take `after.txt` the same way. `diff before.txt after.txt` must print
   nothing: `authorized_keys` untouched, nothing left in home, nothing
   running.

`mise run test:install` runs this whole list against throwaway hosts first; see
[Install test](../CONTRIBUTING.md#install-test).
