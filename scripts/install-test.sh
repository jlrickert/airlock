#!/bin/sh
# The install test's hosts: installs airlock the way the README tells a user
# to, from the release tarball, on VM-like hosts with systemd as PID 1, and
# leaves them running for the tests (go test -tags installtest
# ./installtest/). Nothing here touches the dev or integration stacks.
#
#   install-test.sh up      build the release and images, start the hosts, install
#   install-test.sh down    remove the hosts, the network and .installtest/
#   install-test.sh on HOST CMD...   run CMD as root on gw, srv-1, srv-2 or client
#
# Hosts (network airlock-installtest, 10.89.77.0/24):
#   gw      10.89.77.10  airlock.install.test; airlockd from the tarball under
#                        the deploy/ unit. Published on 127.0.0.1: 19443 (API),
#                        19444 (GUI), 19422 (SSH endpoint), 19464 (metrics).
#   srv-1   10.89.77.31  Debian, OpenSSH, root-managed authorized_keys,
#                        PostgreSQL and MariaDB on the loopback
#   srv-2   10.89.77.32  AlmaLinux 9, same
#   client  10.89.77.20  the owner's CLI (linux tarball), trusts the CA
#
# State (CA, owner token) is in .installtest/ (gitignored).
set -eu
unset CDPATH
cd "$(dirname "$0")/.."
root=$(pwd)
dir="$root/.installtest"
net=airlock-installtest
pre=airlock-inst
version=0.0.0-dev
engine() { scripts/engine.sh "$@"; }
on() { h="$1"; shift; engine exec -i "$pre-$h" "$@"; }

# host_cidr is the address the gateway sees for connections from this machine through a
# published port: podman machine forwards through gvproxy, otherwise the
# bridge's gateway.
host_cidr() {
  if [ -n "${AIRLOCK_INSTALLTEST_HOST_CIDR:-}" ]; then
    echo "$AIRLOCK_INSTALLTEST_HOST_CIDR"
  elif [ "$(engine_name)" = podman ] && podman machine inspect >/dev/null 2>&1; then
    echo 192.168.127.1/32
  else
    echo 10.89.77.1/32
  fi
}

# engine_name picks the engine as scripts/engine.sh does.
engine_name() {
  e="${AIRLOCK_ENGINE:-}"
  if [ -z "$e" ]; then
    if command -v podman >/dev/null 2>&1; then e=podman; else e=docker; fi
  fi
  basename "$e"
}

arch() {
  a=$(engine info --format '{{.Host.Arch}}' 2>/dev/null || engine info --format '{{.Architecture}}')
  case "$a" in
    arm64 | aarch64) echo arm64 ;;
    amd64 | x86_64) echo amd64 ;;
    *) echo "unknown engine architecture $a" >&2; exit 1 ;;
  esac
}

# systemd as PID 1, unprivileged. Privileged podman breaks systemd
# credentials (LoadCredential= directories never appear), so the hosts run
# without it. The deploy/ units run as shipped; only PrivateNetwork= in the
# backup unit cannot take effect (systemd says so and carries on).
run_host() { # name ip image [args...]
  name="$1" ip="$2" image="$3"
  shift 3
  if [ "$(engine_name)" = podman ]; then
    flags="--systemd=always"
  else
    flags="--privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw --tmpfs /run --tmpfs /run/lock"
  fi
  # shellcheck disable=SC2086
  engine run -d --name "$pre-$name" --hostname "$name" --network "$net" --ip "$ip" \
    $flags "$@" "$image" >/dev/null
}

wait_systemd() {
  for h in "$@"; do
    i=0
    until s=$(on "$h" systemctl is-system-running 2>/dev/null) && [ "$s" = running ]; do
      i=$((i + 1))
      if [ "$i" -ge 60 ]; then
        echo "$h: systemd is $s" >&2
        on "$h" systemctl --failed --no-pager >&2 || true
        exit 1
      fi
      sleep 1
    done
  done
}

down() {
  for h in gw srv-1 srv-2 client; do
    engine rm -f "$pre-$h" >/dev/null 2>&1 || true
  done
  engine network rm "$net" >/dev/null 2>&1 || true
  rm -rf "$dir"
}

# readme_block prints the first sh block after a heading of a README.
readme_block() { # heading [file]
  awk -v h="$1" '$0 == h {f=1} f&&/^```sh/{g=1;next} g&&/^```/{exit} g' "${2:-README.md}"
}

# run_block runs a README block as root on gw in an extracted archive.
run_block() { # name archive-dir
  on gw sh -c "cat > /root/$1.sh" < "$dir/$1.sh"
  on gw sh -euc "cd /root/$2 && sh -eux /root/$1.sh" > "$dir/$1.log" 2>&1 || {
    cat "$dir/$1.log" >&2
    exit 1
  }
}

# new_config writes the example config, edited as the README says (api, web
# and their tls), for this network.
new_config() { # archive-dir
  echo "   config: web on 19444 for $hc and the network; SSH endpoint and metrics for the client only"
  on gw sh -eu -c "cd /root/$1 && jq --arg hc '$hc' '
      .web.listen = \"0.0.0.0:19444\" | .web.base_url = \"https://localhost:19444\" |
      .web.allowed_cidrs = [\$hc, \"10.89.77.0/24\"] |
      .ssh_endpoint.allowed_cidrs = [\"10.89.77.20/32\"] |
      .metrics = {listen: \"0.0.0.0:9464\", allowed_cidrs: [\"10.89.77.20/32\"]}
    ' deploy/airlockd.json > j && mv j deploy/airlockd.json"
}

wait_gateway() {
  i=0
  until on gw curl -fsS --cacert /root/ca/ca.pem https://localhost:8443/healthz >/dev/null 2>&1; do
    i=$((i + 1))
    if [ "$i" -ge 60 ]; then
      on gw journalctl -u airlockd --no-pager -n 30 >&2
      exit 1
    fi
    sleep 1
  done
}

owner_token() { # log
  (umask 077 && grep '^alo_' "$1" | tail -1 > "$dir/owner.token")
  [ -s "$dir/owner.token" ] || { echo "no owner token in $1" >&2; cat "$1" >&2; exit 1; }
}

install_new() { # arch
  echo "== install airlockd (README \"Gateway setup\", verbatim)"
  d="airlockd_${version}_linux_$1"
  engine cp "dist/$d.tar.gz" "$pre-gw:/root/"
  on gw sh -eu -c "cd /root && tar -xzf $d.tar.gz && cp ca/cert.pem ca/key.pem $d/"
  new_config "$d"
  readme_block "## Gateway setup" > "$dir/setup.sh"
  [ -s "$dir/setup.sh" ] || { echo "no setup block found in README.md" >&2; exit 1; }
  run_block setup "$d"
  # The last command prints the owner token.
  owner_token "$dir/setup.log"
}

up() {
  down
  mkdir -p "$dir"
  chmod 700 "$dir"
  a=$(arch)
  echo "== release $version ($a)"
  mise run release:dry >/dev/null 2>&1 || { echo "mise run release:dry failed" >&2; exit 1; }
  echo "== images"
  for img in gateway server server-alma client; do
    engine build -q -t "localhost/airlock-installtest/$img" -f "dev/installtest/$img.Containerfile" dev/installtest >/dev/null
  done
  engine network create --subnet 10.89.77.0/24 "$net" >/dev/null
  run_host gw 10.89.77.10 localhost/airlock-installtest/gateway --network-alias airlock.install.test \
    -p 127.0.0.1:19443:8443 -p 127.0.0.1:19444:19444 -p 127.0.0.1:19422:2222 -p 127.0.0.1:19464:9464
  run_host srv-1 10.89.77.31 localhost/airlock-installtest/server
  run_host srv-2 10.89.77.32 localhost/airlock-installtest/server-alma
  engine run -d --name "$pre-client" --hostname client --network "$net" --ip 10.89.77.20 \
    -e SSL_CERT_FILE=/etc/installtest/ca.pem -e XDG_CONFIG_HOME=/root/.config \
    localhost/airlock-installtest/client >/dev/null
  wait_systemd gw srv-1 srv-2

  echo "== CA and server certificate"
  on gw sh -eu -c '
    mkdir -p /root/ca && cd /root/ca
    openssl req -x509 -newkey ed25519 -nodes -days 7 -subj "/CN=airlock install test CA" \
      -keyout ca.key -out ca.pem 2>/dev/null
    openssl req -newkey ed25519 -nodes -subj /CN=airlock.install.test -keyout key.pem -out req.pem 2>/dev/null
    printf "subjectAltName=DNS:airlock.install.test,DNS:localhost,IP:127.0.0.1\n" > ext
    openssl x509 -req -in req.pem -CA ca.pem -CAkey ca.key -days 7 -extfile ext -out cert.pem 2>/dev/null'
  on gw cat /root/ca/ca.pem > "$dir/ca.pem"
  on client mkdir -p /etc/installtest
  on client sh -c 'cat > /etc/installtest/ca.pem' < "$dir/ca.pem"

  hc=$(host_cidr)
  echo "$hc" > "$dir/host_cidr"
  install_new "$a"

  echo "== CLI on the client"
  engine cp "dist/airlock_${version}_linux_$a.tar.gz" "$pre-client:/root/"
  on client sh -eu -c "cd /root && tar -xzf airlock_${version}_linux_$a.tar.gz && install -m 755 airlock_${version}_linux_$a/airlock /usr/local/bin/"
  on client airlock login --server https://airlock.install.test:8443 --token-stdin < "$dir/owner.token"

  cat <<EOF
== ready
  GUI       https://localhost:19444  (CA: $dir/ca.pem)
  API       https://localhost:19443
  shell     scripts/install-test.sh on client bash
  tests     go test -tags installtest ./installtest/
  remove    scripts/install-test.sh down
EOF
}

case "${1:-}" in
  up) up ;;
  down) down ;;
  on)
    shift
    on "$@"
    ;;
  *)
    echo "usage: install-test.sh up|down|on HOST CMD..." >&2
    exit 2
    ;;
esac
