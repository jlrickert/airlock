# Install test server (AlmaLinux 9): a second distribution for the static
# runner and for runner mode none. See server-setup.sh.
FROM docker.io/library/almalinux:9
RUN dnf -y install systemd openssh-server python3 procps-ng findutils \
    && dnf clean all \
    && systemctl mask systemd-logind.service getty.target console-getty.service systemd-modules-load.service
COPY server-setup.sh /tmp/server-setup.sh
RUN sh /tmp/server-setup.sh && rm /tmp/server-setup.sh && systemctl enable sshd.service
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
