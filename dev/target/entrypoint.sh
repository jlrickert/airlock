#!/bin/sh
# Installs the fixed host key and the deploy user's authorized_keys from
# /seed (the stack's .dev folder), writes sample logs, then runs sshd.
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

if [ ! -s /var/log/app/app.log ]; then
  i=1
  while [ "$i" -le 300 ]; do
    echo "2026-12-17T10:$(printf %02d $((i % 60))):00Z INFO $name request $i ok" >> /var/log/app/app.log
    [ $((i % 25)) -eq 0 ] && echo "2026-12-17T10:$(printf %02d $((i % 60))):00Z ERROR $name request $i failed" >> /var/log/app/errors.log
    i=$((i + 1))
  done
  chmod 644 /var/log/app/*.log
fi
exec /usr/sbin/sshd -D -e
