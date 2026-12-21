# Rehearsal server (Debian): systemd, OpenSSH with root-managed
# authorized_keys, and a loopback-only service. See server-setup.sh.
FROM docker.io/library/debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      systemd systemd-sysv dbus openssh-server python3 procps \
    && rm -rf /var/lib/apt/lists/* \
    && systemctl mask systemd-logind.service getty.target console-getty.service systemd-modules-load.service
COPY server-setup.sh /tmp/server-setup.sh
RUN sh /tmp/server-setup.sh && rm /tmp/server-setup.sh && systemctl enable ssh.service
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
