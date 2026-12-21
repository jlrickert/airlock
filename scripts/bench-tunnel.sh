#!/bin/sh
# Tunnel throughput bench on the dev stack: a PostgreSQL dump (down) and a
# restore (up) through `airlock tunnel open` to web-1, first as is, then
# with BENCH_DELAY ms added to every packet web-1 sends (so to the round
# trip between airlockd and the server).
#
# BENCH_SIZE_MB (default 1024) sizes the table; BENCH_DELAY (default 80)
# is the added delay in ms; BENCH_DELAYS overrides the list of delays to run
# (default "0 $BENCH_DELAY"). Needs a running, seeded stack (mise run stack,
# mise run stack:seed).
set -eu
unset CDPATH
cd "$(dirname "$0")/.."
size_mb="${BENCH_SIZE_MB:-1024}"
delay="${BENCH_DELAY:-80}"
delays="${BENCH_DELAYS:-0 $delay}"
compose() { scripts/stack.sh compose "$@"; }
target() { compose exec -T web-1 sh -c "$1"; }

# Each row's pad is 1 KiB, so rows ≈ size in KiB.
rows=$((size_mb * 1024))
echo "== table bench: $rows rows (~${size_mb} MiB) on web-1"
target "set -eu
psql() { runuser -u postgres -- psql -v ON_ERROR_STOP=1 -qtA \"\$@\"; }
have=\$(psql -d app -c \"select coalesce((select count(*) from pg_class where relname = 'bench'), 0)\")
if [ \"\$have\" = 1 ] && [ \"\$(psql -d app -c 'select count(*) from bench')\" = $rows ]; then exit 0; fi
psql -d app -c 'drop table if exists bench' \
  -c 'create table bench (id int primary key, pad text)' \
  -c \"insert into bench select g, repeat(md5(g::text), 32) from generate_series(1, $rows) g\" \
  -c 'alter table bench owner to app'"
target 'echo "web-1 tcp_wmem $(cat /proc/sys/net/ipv4/tcp_wmem), tcp_rmem $(cat /proc/sys/net/ipv4/tcp_rmem)"'

cleanup() { target 'tc qdisc del dev eth0 root 2>/dev/null || true'; }
trap cleanup EXIT INT TERM

for d in $delays; do
  if [ "$d" -gt 0 ]; then
    # A large queue: netem's default 1000 packets would drop at speed and
    # measure the queue, not the tunnel.
    target "tc qdisc replace dev eth0 root netem delay ${d}ms limit 1000000"
  else
    cleanup
  fi
  echo "== added delay ${d} ms"
  compose run --rm -T client sh -c 'set -eu
export PGPASSWORD=airlock-dev-db PGHOST=127.0.0.1 PGUSER=app PGCONNECT_TIMEOUT=30 PGOPTIONS="-c client_min_messages=warning"
airlock tunnel open web-1 --port 5432 --listen 127.0.0.1:15432 >/tmp/addr 2>/tmp/tun.err &
pid=$!
i=0; until [ -s /tmp/addr ] || [ $i -ge 300 ]; do sleep 0.1; i=$((i+1)); done
[ -s /tmp/addr ] || { cat /tmp/tun.err; exit 1; }
now() { date +%s.%N; }
rate() { awk -v b="$1" -v s="$2" -v e="$3" "BEGIN { t = e - s; printf \"%.1f MB/s (%d MB in %.1fs)\", b / t / 1e6, b / 1e6, t }"; }
# One COPY each way: the rate of the tunnel itself, with only a few round trips
# around it.
s=$(now); psql -p 15432 -q -d app -c "\\copy bench to /tmp/bench.bin with (format binary)"; e=$(now)
n=$(stat -c %s /tmp/bench.bin)
echo "down (copy):       $(rate "$n" "$s" "$e")"
psql -p 15432 -q -d app_copy -c "drop table if exists bench_raw" -c "create table bench_raw (id int, pad text)"
s=$(now); psql -p 15432 -q -d app_copy -c "\\copy bench_raw from /tmp/bench.bin with (format binary)"; e=$(now)
echo "up (copy):         $(rate "$n" "$s" "$e")"
psql -p 15432 -q -d app_copy -c "drop table bench_raw"
rm -f /tmp/bench.bin
# pg_dump and pg_restore: what a transfer tool does, catalog queries
# (each a round trip) included.
s=$(now); pg_dump -p 15432 -Fc -Z0 -t bench -f /tmp/bench.dump app; e=$(now)
n=$(stat -c %s /tmp/bench.dump)
echo "down (pg_dump):    $(rate "$n" "$s" "$e")"
psql -p 15432 -q -d app_copy -c "drop table if exists bench"
s=$(now); pg_restore -p 15432 --no-owner -d app_copy /tmp/bench.dump; e=$(now)
echo "up (pg_restore):   $(rate "$n" "$s" "$e")"
psql -p 15432 -q -d app_copy -c "drop table bench"
kill $pid; wait $pid 2>/dev/null || true'
done
