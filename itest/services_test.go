//go:build integration

package itest

import (
	"regexp"
	"strings"
	"testing"
)

// secretOf picks the token secret out of airlock token create's output.
func secretOf(t *testing.T, out string) string {
	t.Helper()
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "alk_") {
			return strings.TrimSpace(l)
		}
	}
	t.Fatalf("no secret in:\n%s", out)
	return ""
}

// testServices uses web-1's named tunnel services from the client
// container. A token with only dump_app copies a database (a pg_dump
// stream through airlock tunnel open and through ssh -W) without ever
// holding the database password, and is refused everything else. A token
// with sql and pg reaches PostgreSQL by name through both ways in.
func testServices(t *testing.T) {
	onTarget(t, "web-1", `set -eu
psql() { runuser -u postgres -- psql -v ON_ERROR_STOP=1 -q "$@"; }
[ "$(psql -tAc "select 1 from pg_database where datname = 'app_copy'")" = 1 ] || psql -c "create database app_copy owner app"
psql -d app_copy -c "drop table if exists svc"
psql -d app -c "drop table if exists svc" \
  -c "create table svc (id int primary key, pad text)" \
  -c "insert into svc select g, repeat(md5(g::text), 8) from generate_series(1, 20000) g" \
  -c "alter table svc owner to app"`)
	defer onTarget(t, "web-1", `runuser -u postgres -- psql -q -d app -c "drop table if exists svc"; runuser -u postgres -- psql -q -d app_copy -c "drop table if exists svc"`)

	dump := secretOf(t, cli(t, "token", "create", "itest-dump", "--connection", "web-1", "--service", "dump_app"))
	defer cli(t, "token", "revoke", "itest-dump")
	sql := secretOf(t, cli(t, "token", "create", "itest-sql", "--connection", "web-1", "--service", "sql", "--service", "pg"))
	defer cli(t, "token", "revoke", "itest-sql")

	script := `set -eu
export PGPASSWORD=airlock-dev-db PGHOST=127.0.0.1 PGUSER=app PGCONNECT_TIMEOUT=10
q="select count(*) || ' ' || md5(string_agg(md5(pad), '' order by id)) from svc"
printf '%s\n' "$DUMP" | airlock token save dump --server http://gateway:8443 --token-stdin
printf '%s\n' "$SQL" | airlock token save sql --server http://gateway:8443 --token-stdin
ssh-keygen -q -t ed25519 -N '' -C itest-dump -f /tmp/kd
ssh-keygen -q -t ed25519 -N '' -C itest-sql -f /tmp/ks
airlock sshkey create itest-svc-dump --file /tmp/kd.pub --token itest-dump
airlock sshkey create itest-svc-sql --file /tmp/ks.pub --token itest-sql
ssh-keyscan -p 2222 -t ed25519 gateway 2>/dev/null > /tmp/kh
opts="-p 2222 -o UserKnownHostsFile=/tmp/kh -o StrictHostKeyChecking=yes -o BatchMode=yes -o IdentitiesOnly=yes -o ExitOnForwardFailure=yes"

echo "== what the dump token is told"
airlock target list --token-name dump --json > /tmp/targets
cat /tmp/targets
echo

echo "== dump through airlock tunnel open, restore as the owner"
airlock tunnel open web-1 --service dump_app --stdio --token-name dump </dev/null > /tmp/cli.dump
echo "cli dump magic $(head -c 5 /tmp/cli.dump)"
airlock tunnel open web-1 --service restore_copy --stdio < /tmp/cli.dump
airlock tunnel open web-1 --service sql --token-name sql --listen 127.0.0.1:15440 >/tmp/addr 2>/tmp/tun.err &
pid=$!
i=0; until [ -s /tmp/addr ] || [ $i -ge 100 ]; do sleep 0.1; i=$((i+1)); done
echo "source $(psql -p 15440 -tA -d app -c "$q")"
echo "cli copy $(psql -p 15440 -tA -d app_copy -c "$q")"
psql -p 15440 -q -d app_copy -c "drop table svc"

echo "== dump through the SSH endpoint, by service name"
ssh $opts -i /tmp/kd -W dump_app:1 web-1@gateway </dev/null > /tmp/ssh.dump
echo "ssh dump magic $(head -c 5 /tmp/ssh.dump)"
airlock tunnel open web-1 --service restore_copy --stdio < /tmp/ssh.dump
echo "ssh copy $(psql -p 15440 -tA -d app_copy -c "$q")"
kill $pid; wait $pid || true

echo "== sql by name through the SSH endpoint, and the socket service"
ssh $opts -i /tmp/ks -N -L 15441:sql:1 web-1@gateway &
pid=$!
i=0; until pg_isready -q -p 15441 || [ $i -ge 100 ]; do sleep 0.1; i=$((i+1)); done
echo "ssh sql $(psql -p 15441 -tA -d app -c "select count(*) from svc")"
kill $pid; wait $pid 2>/dev/null || true
airlock tunnel open web-1 --service pg --token-name sql --listen 127.0.0.1:15442 >/tmp/addr3 2>/dev/null &
pid=$!
i=0; until [ -s /tmp/addr3 ] || [ $i -ge 100 ]; do sleep 0.1; i=$((i+1)); done
echo "socket $(psql -p 15442 -tA -d app -c "select count(*) from svc")"
kill $pid; wait $pid || true

echo "== a failed script is not taken for a clean end"
if head -c 4096 /dev/urandom | airlock tunnel open web-1 --service restore_copy --stdio 2>/tmp/bad; then echo "REFUSAL FAILED: bad restore ended cleanly"; fi

echo "== refusals for the dump token"
no() { what=$1; shift; if "$@" </dev/null >/tmp/o 2>&1; then echo "REFUSAL FAILED: $what"; else echo "refused: $what: $(tail -n 1 /tmp/o)"; fi; }
no "sql" airlock tunnel open web-1 --service sql --stdio --token-name dump
no "restore_copy" airlock tunnel open web-1 --service restore_copy --stdio --token-name dump
no "port 5432" airlock tunnel open web-1 --port 5432 --stdio --token-name dump
no "shell" airlock shell web-1 --token-name dump -- true
no "ssh sql" ssh $opts -i /tmp/kd -W sql:1 web-1@gateway
no "ssh port" ssh $opts -i /tmp/kd -W localhost:5432 web-1@gateway
no "ssh shell" ssh $opts -i /tmp/kd web-1@gateway true
no "ssh other connection" ssh $opts -i /tmp/kd -W dump_app:1 web-2@gateway
no "sql token dumps" airlock tunnel open web-1 --service dump_app --stdio --token-name sql

airlock sshkey delete itest-svc-dump
airlock sshkey delete itest-svc-sql
airlock token forget dump
airlock token forget sql
echo done
`
	out := compose(t, "run", "--rm", "-T", "-e", "DUMP="+dump, "-e", "SQL="+sql, "client", "sh", "-c", script)
	src := regexp.MustCompile(`(?m)^source (20000 [0-9a-f]{32})$`).FindStringSubmatch(out)
	if src == nil || !strings.Contains(out, "\ndone") {
		t.Fatalf("no source checksum:\n%s", out)
	}
	for _, w := range []string{"cli copy " + src[1] + "\n", "ssh copy " + src[1] + "\n", "cli dump magic PGDMP", "ssh dump magic PGDMP",
		"ssh sql 20000\n", "socket 20000\n"} {
		if !strings.Contains(out, w) {
			t.Errorf("missing %q in:\n%s", w, out)
		}
	}
	// Each no line is one refusal.
	if strings.Contains(out, "REFUSAL FAILED") || strings.Count(out, "\nrefused: ") != strings.Count(script, "\nno \"") {
		t.Errorf("refusals:\n%s", out)
	}
	// The dump token learns the service's name and description, never
	// where it ends.
	targets := out[strings.Index(out, "== what the dump token"):strings.Index(out, "== dump through airlock")]
	if !strings.Contains(targets, `"dump_app"`) || !strings.Contains(targets, "A pg_dump of the app database") {
		t.Errorf("target list lacks the service:\n%s", targets)
	}
	for _, secret := range []string{"db_dump", "5432", "restore_copy", `"sql"`, "PGSQL", "airlock-dev-db", "deploy"} {
		if strings.Contains(targets, secret) {
			t.Errorf("target list shows %q:\n%s", secret, targets)
		}
	}

	audit := cli(t, "audit", "tail", "--connection", "web-1", "--limit", "300", "--json")
	for _, w := range []string{`"service":"dump_app"`, `"service":"restore_copy"`, `"service":"sql"`, `"service":"pg"`} {
		if !strings.Contains(audit, w) {
			t.Errorf("audit lacks %s", w)
		}
	}
	if !regexp.MustCompile(`"exit_code":[1-9]`).MatchString(audit) {
		t.Errorf("audit lacks the failed restore's exit code:\n%.3000s", audit)
	}
}
