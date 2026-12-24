# Certificates instead of long-lived keys

SSH certificates replace keys that work forever with ones that work for
minutes or hours. airlock can use them in both directions, independently.

## Certificates for the SSH endpoint

Instead of registering a key with `airlock sshkey create`, ask airlockd to sign
the key you already have. airlockd keeps its own certificate authority in the
vault (made on first use; `airlock sshcert list` and `airlock status` show its
fingerprint).

```sh
airlock sshcert issue                                   # signs ~/.ssh/id_ed25519.pub for 8h
airlock sshcert issue --key ~/.ssh/work.pub --connection web-1 --ttl 1h
ssh -p 2222 web-1@airlock.example.com                   # ssh finds the certificate itself
airlock sshcert list
airlock sshcert revoke 12
```

Issuing is an owner change: one passkey approval, then no more until it
expires. The certificate is saved next to the key as `KEY-cert.pub`, which
`ssh` picks up without configuration. It is good only for the connections it
names (all the endpoint serves, unless you pass `--connection`), for at most
`ssh_endpoint.max_cert_ttl`. Revoking one, or its expiry, ends its sessions
within seconds; the GUI's Security page lists and revokes them too. With
`"accept_keys": false` the endpoint accepts certificates only, so no
long-lived key can log in to it.

## Certificate login to servers

A connection normally logs in with a key that sits in the vault for as long as
the public half sits in the server's `authorized_keys`. A certificate
authority credential removes the long-lived key: for every login airlockd makes
a new key in memory, signs a certificate for it that lasts five minutes, and
throws both away.

```sh
airlock credential create ops-ca --type ssh_ca                   # prints the CA's public key
airlock credential create ops-ca --type ssh_ca --ttl 2m --source-address 192.0.2.10
```

Each server has to trust the CA **once**. You (or your configuration
management) install that; airlock never writes to a server's SSH setup.
`airlock credential show ops-ca` prints both ways with the key filled in:

1. **For every account on the server**, as root: put the public key in
   `/etc/ssh/airlock_ca.pub`, add `TrustedUserCAKeys /etc/ssh/airlock_ca.pub`
   to `sshd_config`, and reload sshd. sshd then accepts a certificate signed
   by that CA for the account it names, while it is valid.
2. **For one account only**, where you can't change `sshd_config`: add one
   line to that account's `authorized_keys`:
   `cert-authority ssh-ed25519 AAAA… airlock-ca:ops-ca`.

Either way this works **beside** `authorized_keys`: keys already there keep
working and nothing in the file changes (with the second way, you add one
line). To move a connection over:

```sh
airlock connection update web-1 --credential ops-ca
airlock connection test web-1
```

and, when you are ready, remove the old key from the server yourself.

Each certificate names the connection's user as its only principal, carries
the ID `airlock:<connection>:<random>` (sshd logs it with every login and
airlockd logs it when it signs, so the two logs can be matched), permits port forwarding
only if the connection has tunnel ports and a terminal only if it allows
shells, and never agent or X11 forwarding. With `--source-address` sshd also
refuses it from anywhere but the gateway. A server that rejects the
certificate blocks the connection like any rejected login. What stays
long-lived is the CA key in the vault: whoever holds the gateway and its vault
key can still log in, as before; what goes away is a login key that could be
copied and used from elsewhere, or that keeps working after you forget it.
