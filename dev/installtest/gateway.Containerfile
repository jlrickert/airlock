# Install test gateway host: a plain Debian box with systemd as PID 1, as a
# real VM would have. airlock is not in the image: scripts/install-test.sh
# copies the release tarball in and runs the install steps of docs/gateway.md.
FROM docker.io/library/debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      systemd systemd-sysv dbus sudo logrotate openssl curl ca-certificates jq procps \
    && rm -rf /var/lib/apt/lists/* \
    && systemctl mask systemd-logind.service getty.target console-getty.service systemd-modules-load.service \
    && systemctl set-default multi-user.target
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
