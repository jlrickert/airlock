#!/bin/sh
# Shared setup for the install test's servers, run at image build. It makes a
# box that looks managed: authorized_keys lives under /etc/ssh, owned by
# root (config management places keys; airlock must never write them), the
# login user has a noisy shell startup and a few dotfiles, and a service
# listens on the loopback only.
set -eu
useradd --create-home --shell /bin/bash ops
install -d -m 755 /etc/ssh/authorized_keys
cat > /etc/ssh/sshd_config.d/10-installtest.conf <<'CONF'
AuthorizedKeysFile /etc/ssh/authorized_keys/%u
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
AllowTcpForwarding yes
CONF
# A banner printed before any interactive check: a common slip that shows
# whether airlock copes with stray output from startup files.
printf 'echo "*** test server: authorised use only ***"\n' > /home/ops/.bashrc
printf '. ~/.bashrc\necho "last backup: ok"\n' > /home/ops/.bash_profile
printf '[user]\n\tname = ops\n' > /home/ops/.gitconfig
install -d -m 700 /home/ops/notes
echo 'keep this' > /home/ops/notes/todo.txt
chown -R ops:ops /home/ops

install -d -m 755 /var/log/app /srv/files
i=1
while [ "$i" -le 200 ]; do
  echo "2026-12-18T10:$(printf %02d $((i % 60))):00Z INFO request $i ok" >> /var/log/app/app.log
  i=$((i + 1))
done
chmod 644 /var/log/app/app.log
echo "hello from the install test" > /srv/files/hello.txt
cat > /etc/systemd/system/files.service <<'UNIT'
[Unit]
Description=Loopback-only file server (tunnel target)
[Service]
ExecStartPre=+/bin/sh -c 'test -s /srv/files/big.bin || { head -c 33554432 /dev/urandom > /srv/files/big.bin; cd /srv/files && sha256sum big.bin > big.bin.sha256; chmod 644 /srv/files/*; }'
ExecStart=/usr/bin/python3 -m http.server 8080 --bind 127.0.0.1 --directory /srv/files
User=nobody
[Install]
WantedBy=multi-user.target
UNIT
systemctl enable files.service
