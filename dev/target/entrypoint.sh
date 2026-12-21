#!/bin/sh
# Installs the fixed host key, the deploy user's authorized_keys and the
# trusted CA file from /seed (the stack's .dev folder), writes sample logs, starts a file server
# and PostgreSQL on the loopback only (for tunnels), then runs sshd.
#
# authorized_keys is owned and writable by deploy, as on a real server.
# airlock must never change it; its sha256 is kept in /root for checks.
set -eu
name="${TARGET_NAME:?}"
install -m 600 "/seed/hostkeys/$name/ssh_host_ed25519_key" /etc/ssh/ssh_host_ed25519_key
install -m 644 "/seed/hostkeys/$name/ssh_host_ed25519_key.pub" /etc/ssh/ssh_host_ed25519_key.pub
install -d -m 700 -o deploy -g deploy /home/deploy/.ssh
install -m 600 -o deploy -g deploy /seed/keys/id_ed25519.pub /home/deploy/.ssh/authorized_keys
sha256sum /home/deploy/.ssh/authorized_keys > /root/authorized_keys.sha256
# The CA that sshd trusts for certificate logins (TrustedUserCAKeys). Empty
# until the seed makes the dev CA; `stack.sh seed` installs it here as root.
if [ -s /seed/airlock_ca.pub ]; then
  install -m 644 /seed/airlock_ca.pub /etc/ssh/airlock_ca.pub
else
  : > /etc/ssh/airlock_ca.pub
fi

if [ ! -s /var/log/app/app.log ]; then
  i=1
  while [ "$i" -le 300 ]; do
    echo "2026-12-17T10:$(printf %02d $((i % 60))):00Z INFO $name request $i ok" >> /var/log/app/app.log
    [ $((i % 25)) -eq 0 ] && echo "2026-12-17T10:$(printf %02d $((i % 60))):00Z ERROR $name request $i failed" >> /var/log/app/errors.log
    i=$((i + 1))
  done
  chmod 644 /var/log/app/*.log
fi
# A service only reachable on the server itself: tunnels reach it at
# 127.0.0.1:8080. big.bin (64 MiB) tests bulk transfers; its sha256 is
# beside it.
if [ ! -s /srv/files/big.bin ]; then
  install -d -m 755 /srv/files
  head -c 67108864 /dev/urandom > /srv/files/big.bin
  (cd /srv/files && sha256sum big.bin > big.bin.sha256)
  echo "hello from $name" > /srv/files/hello.txt
  chmod 644 /srv/files/*
fi
runuser -u nobody -- python3 -m http.server 8080 --bind 127.0.0.1 --directory /srv/files >/dev/null 2>&1 &
# PostgreSQL at 127.0.0.1:5432 only (Debian's default listen_addresses and
# pg_hba, plus password login for app on the unix socket): role and
# database app, password airlock-dev-db. It starts in
# the background so sshd is not kept waiting; stack.sh waits for both.
(
  pg_ctlcluster "$(ls /etc/postgresql)" main start
  if [ "$(runuser -u postgres -- psql -tAc "select 1 from pg_roles where rolname = 'app'")" != 1 ]; then
    runuser -u postgres -- psql -q -c "create role app login password 'airlock-dev-db'" -c "create database app owner app"
  fi
  # app_copy is where the dev stack's restore_copy service restores to.
  if [ "$(runuser -u postgres -- psql -tAc "select 1 from pg_database where datname = 'app_copy'")" != 1 ]; then
    runuser -u postgres -- psql -q -c "create database app_copy owner app"
  fi
  touch /run/postgres-ready
) &
exec /usr/sbin/sshd -D -e
