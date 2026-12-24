# Using the CLI

```sh
airlock login --server https://airlock.example.com:8443
airlock whoami
airlock status
```

`airlock login` signs in with a device code. It prints a link to the web GUI's
`/device` page and a code like `BCDF-GHJK`. Open the link, check that the page
shows the same code and the client you expect, and approve. Approving needs a
recent full sign-in. The CLI then gets an owner session that lasts at most 12
hours (`whoami` shows when it ends). `airlock logout` ends the session on the
server too. A login you didn't start can be denied on the same page, and the
CLI exits with code 3.

On gateways without the web GUI, `airlock login --token-stdin` reads an owner
token from `airlockd owner token` instead:

```sh
airlock login --server https://airlock.example.com:8443 --token-stdin < owner.token
```

Never log in on a machine where an AI agent runs unattended: anything running
as your user can use the session. Give agents agent tokens instead (see
[Per-project tokens](agents.md#per-project-tokens-with-a-headers-helper)).

## Shell completion

`airlock completion bash|zsh|fish|powershell` prints a completion script:

```sh
# bash (needs the bash-completion package); add to ~/.bashrc
source <(airlock completion bash)
# zsh: write to a directory on $fpath, then start a new shell
airlock completion zsh > "${fpath[1]}/_airlock"
# fish
airlock completion fish > ~/.config/fish/completions/airlock.fish
```

Tab completes commands and flags. Once you're logged in, it also completes
names from the gateway: connections, scripts, built-ins, credentials
and tokens, and also SSH keys and tunnels (for example `airlock connection show <TAB>`, or
`airlock tool run uptime --connection <TAB>`). These lookups are reads, so
they never wait for an approval. Not logged in, or the server is unreachable,
and you get no names, without an error. `airlock use`, `airlock token forget`
and `--token-name` complete the tokens saved on this machine.

## Approving CLI changes

Once you have a passkey, changes from the CLI wait for you. This covers every
create, update, delete, import and `tool run`, whether it comes from a CLI
session or an owner token. The CLI prints a link and waits:

```text
$ airlock script update tail_log --body tail_log.sh
This change needs your approval. Approve it with your passkey at:

  https://airlock.example.com:8444/approvals/5f0c…

Waiting until 14:32...
```

The GUI's Approvals page (the rail shows how many are waiting) shows:
- the request: method, path, the credential that sent it, and its address;
- its body, with passwords, private keys, passphrases and bundles hidden;
- for a script, a diff against the live version.

**Approve with passkey** asks your passkey to verify you (PIN or biometrics).
The change then runs exactly as sent, and the CLI prints its usual output.
**Deny**, or ten minutes without a decision, changes nothing, and the CLI
exits with code 3.

Some requests never wait, because they give an agent nothing:
- reads;
- `script validate`;
- fetching a host key to show its fingerprint;
- `vault unlock`;
- `logout`.

Approvals are held in memory, so a restart of airlockd drops any that are
waiting. You can turn approval off under Security → CLI changes; turning it
off needs a recent full sign-in. With a passkey registered but the GUI
switched off in the config, changes can't be approved and are refused with
`approval_unavailable`. `airlockd owner reset-factors` on the gateway removes
the passkeys, and with them the approval.

## Commands

Every command is `airlock <noun> <verb> [NAME] [flags]`; `--json` gives
machine-readable output, and `--help` works everywhere. Secrets are only read
from a prompt or a `--*-stdin` flag, never from flag values.

```sh
# Credentials (stored in the vault; never shown again)
airlock credential create deploy-key --type ssh_key            # prints the public key to install yourself
airlock credential create ops-key --type ssh_key --file ~/.ssh/id_ed25519 --passphrase-stdin
airlock credential create db-login --type password --user backup --password-stdin

# A connection; every script is offered on it, and a token picks which an agent may call
airlock connection create web-1 --host web-1.example.com --user deploy \
  --credential deploy-key --tag prod --tag web \
  --root logs=/var/log/app
airlock connection test web-1                     # login, architecture, runner

# A secret its scripts get as AIRLOCK_SECRET_PGPASSWORD (sealed; never shown again)
airlock secret set PGPASSWORD --connection web-1    # prompts; or pipe it with --stdin
airlock secret list --connection web-1              # names and when each was set
airlock secret delete PGPASSWORD --connection web-1

# Try a tool exactly as an agent would
airlock tool run tail_log --connection web-1 --param log=errors --param lines=20
```

`connection create` fetches the
server's host key and asks you to confirm its fingerprint (or pass `--host-key-fingerprint SHA256:…` after checking it out
of band). It takes `--user`, `--credential`, `--port` and
`--runner-mode` from `airlock settings` when they are left out. Credentials and connections can be imported and exported in bulk
(`import --file`, `export --file`); credential exports are always an
encrypted bundle. A connection in an import file may carry its
`host_key_fingerprint`; if any server presents a different key, nothing is
imported. `script update` and `script edit` save only if no one else saved a
version since they read the script; otherwise they stop and say which
version came in between.
