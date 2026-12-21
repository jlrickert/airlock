//go:build integration

package itest

import (
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// testPostgres moves a ~100 MB table between PostgreSQL databases on
// web-1's loopback, as an operator moving a database would: pg_dump
// through an agent tunnel into a file, pg_restore from it through the
// same tunnel, then a dump piped straight into a restore through the SSH
// endpoint. The copies must match the source row for row, and a tool call
// during the dump must still work.
func testPostgres(t *testing.T) {
	onTarget(t, "web-1", `set -eu
psql() { runuser -u postgres -- psql -v ON_ERROR_STOP=1 -q "$@"; }
psql -c "drop database if exists app_copy" -c "create database app_copy owner app"
psql -d app -c "drop table if exists big" \
  -c "create table big (id int primary key, pad text)" \
  -c "insert into big select g, repeat(md5(g::text), 32) from generate_series(1, 100000) g" \
  -c "alter table big owner to app"`)

	script := `set -eu
export PGPASSWORD=airlock-dev-db PGHOST=127.0.0.1 PGUSER=app PGCONNECT_TIMEOUT=10
q="select count(*) || ' ' || md5(string_agg(md5(pad), '' order by id)) from big"
airlock token save tun --server http://gateway:8443 --token-stdin < /dev-state/agent.token

echo "== agent tunnel: dump to a file, restore from it"
airlock tunnel open web-1 --port 5432 --token-name tun --listen 127.0.0.1:15432 >/tmp/addr 2>/tmp/tun.err &
pid=$!
i=0; until [ -s /tmp/addr ] || [ $i -ge 100 ]; do sleep 0.1; i=$((i+1)); done
pg_dump -p 15432 -Fc -Z0 -t big -f /tmp/app.dump app &
dump=$!
airlock tool run uptime --connection web-1 >/dev/null
wait $dump
echo "dump bytes $(stat -c %s /tmp/app.dump)"
pg_restore -p 15432 --no-owner -d app_copy /tmp/app.dump
echo "source $(psql -p 15432 -tA -d app -c "$q")"
echo "tunnel copy $(psql -p 15432 -tA -d app_copy -c "$q")"
kill $pid; wait $pid || true

echo "== ssh endpoint: dump piped into restore"
ssh-keygen -q -t ed25519 -N '' -C itest-pg -f /tmp/k
airlock sshkey create itest-pg --file /tmp/k.pub
ssh-keyscan -p 2222 -t ed25519 gateway 2>/dev/null > /tmp/kh
ssh -p 2222 -o UserKnownHostsFile=/tmp/kh -o StrictHostKeyChecking=yes -o BatchMode=yes -o IdentitiesOnly=yes \
  -o ExitOnForwardFailure=yes -i /tmp/k -N -L 15433:localhost:5432 web-1@gateway &
pid=$!
i=0; until pg_isready -q -p 15433 || [ $i -ge 100 ]; do sleep 0.1; i=$((i+1)); done
psql -p 15433 -q -d app_copy -c "drop table big"
pg_dump -p 15433 -Fc -Z0 -t big app | pg_restore -p 15433 --no-owner -d app_copy
echo "ssh copy $(psql -p 15433 -tA -d app_copy -c "$q")"
kill $pid; wait $pid 2>/dev/null || true
airlock sshkey delete itest-pg
airlock token forget tun
echo done
`
	out := compose(t, "run", "--rm", "-T", "client", "sh", "-c", script)
	src := regexp.MustCompile(`(?m)^source (100000 [0-9a-f]{32})$`).FindStringSubmatch(out)
	if src == nil || !strings.Contains(out, "\ndone") {
		t.Fatalf("no source checksum:\n%s", out)
	}
	for _, copyOf := range []string{"tunnel copy ", "ssh copy "} {
		if !strings.Contains(out, copyOf+src[1]+"\n") {
			t.Errorf("%sdiffers from %q:\n%s", copyOf, src[1], out)
		}
	}
	m := regexp.MustCompile(`dump bytes (\d+)`).FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no dump size:\n%s", out)
	}
	if n, _ := strconv.Atoi(m[1]); n < 90<<20 {
		t.Errorf("dump is %d bytes, want over 90 MiB", n)
	}
	onTarget(t, "web-1", `runuser -u postgres -- psql -q -d app_copy -c "drop table big" && runuser -u postgres -- psql -q -d app -c "drop table big"`)
}
