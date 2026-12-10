#!/usr/bin/env bash
# Run-time verification of the deployed hardening: proves the controls documented in deploy/README.md are in
# effect on a running stack, rather than only present in configuration. Used by the CI `container` job and on the
# staging host after every deployment.
#
#   docker compose -f deploy/docker-compose.yml up -d --build --wait && scripts/compose-smoke.sh
#
# Environment:
#   PAYCHECK_COMPOSE_FILES   extra compose files relative to the repo root, space-separated
#                            (e.g. deploy/docker-compose.staging.yml)
#   PAYCHECK_REQUIRE_NOEXEC  1 = a quarantine volume without noexec,nosuid,nodev is a failure (staging), else a warning
#   PAYCHECK_HTTPS_PORT      published port (default 8443)
set -Euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
compose=(docker compose -f "$ROOT/deploy/docker-compose.yml")
for extra in ${PAYCHECK_COMPOSE_FILES:-}; do compose+=(-f "$ROOT/$extra"); done
PORT="${PAYCHECK_HTTPS_PORT:-8443}"
BASE="https://localhost:$PORT"
CACERT="$ROOT/deploy/secrets/proxy_tls_cert"
CURL=(curl --silent --show-error --max-time 15 --cacert "$CACERT")

passed=0; failed=0; warned=0
pass() { printf '  PASS  %s\n' "$1"; passed=$((passed + 1)); }
fail() { printf '  FAIL  %s\n' "$1"; failed=$((failed + 1)); }
warn() { printf '  WARN  %s\n' "$1"; warned=$((warned + 1)); }
ok_if() { local name="$1"; shift; if "$@" >/dev/null 2>&1; then pass "$name"; else fail "$name"; fi; }
ok_unless() { local name="$1"; shift; if "$@" >/dev/null 2>&1; then fail "$name"; else pass "$name"; fi; }

in_svc() { local svc="$1"; shift; "${compose[@]}" exec -T "$svc" "$@"; }
py_in() { local svc="$1" code="$2"; shift 2; in_svc "$svc" python -I -c "$code" "$@"; }
http_code() { "${CURL[@]}" -o /dev/null -w '%{http_code}' "$@" 2>/dev/null || true; }
expect_code() {   # name, expected status, curl args...
  local name="$1" want="$2"; shift 2
  local got; got="$(http_code "$@")"
  if [[ "$got" == "$want" ]]; then pass "$name"; else fail "$name (got ${got:-no response})"; fi
}
inspect() { docker inspect --format "$2" "$1" 2>/dev/null; }
equals() { [[ "$1" == "$2" ]]; }
non_root() { [[ -n "$1" && "${1%%:*}" != 0 && "${1%%:*}" != root ]]; }
contains() { [[ "$1" == *"$2"* ]]; }

# Per-mount options of a mount point inside a container (field 6 of /proc/self/mountinfo).
MOUNT_OPTS='import sys
for line in open("/proc/self/mountinfo"):
    f = line.split()
    if f[4] == sys.argv[1]:
        print(f[5])'
has_flags() {   # service, mount point, flags...
  local svc="$1" mnt="$2"; shift 2
  local opts; opts="$(py_in "$svc" "$MOUNT_OPTS" "$mnt" 2>/dev/null | tail -n 1)"
  [[ -n "$opts" ]] || return 1
  local flag
  for flag in "$@"; do [[ ",$opts," == *",$flag,"* ]] || return 1; done
}

echo "== edge (nginx, TLS)"
expect_code "GET /api/health through the proxy" 200 "$BASE/api/health"
expect_code "GET /api/ready through the proxy (database + audit-chain head)" 200 "$BASE/api/ready"
headers="$("${CURL[@]}" -D - -o /dev/null "$BASE/api/health" 2>/dev/null | tr -d '\r')"
ok_if "HSTS header present" grep -qi '^strict-transport-security: max-age=' <<<"$headers"
ok_if "X-Request-ID present exactly once" equals "$(grep -ciE '^x-request-id: [0-9a-f]{16,64}$' <<<"$headers")" 1
ok_if "X-Content-Type-Options: nosniff" grep -qi '^x-content-type-options: nosniff' <<<"$headers"
ok_unless "Server header carries no version" grep -qiE '^server: .*[0-9]+\.[0-9]+' <<<"$headers"
tls13="$(openssl s_client -connect "localhost:$PORT" -servername localhost -tls1_3 -CAfile "$CACERT" \
         -verify_return_error </dev/null 2>/dev/null || true)"
ok_if "TLS 1.3 accepted with the pinned certificate" grep -q 'Verify return code: 0' <<<"$tls13"
tls11="$(openssl s_client -connect "localhost:$PORT" -tls1_1 </dev/null 2>/dev/null || true)"
ok_unless "TLS 1.1 refused" grep -qE 'Cipher is [A-Z]' <<<"$tls11"
expect_code "unknown Host header refused" 421 -H 'Host: evil.example' "$BASE/api/health"
expect_code "TRACE refused" 405 -X TRACE "$BASE/api/health"
expect_code "interactive API docs not exposed" 404 "$BASE/docs"
big="$(head -c 2097152 /dev/zero | tr '\0' 'a' | "${CURL[@]}" -X POST -H 'Content-Type: application/json' \
       --data-binary @- "$BASE/api/auth/session" 2>/dev/null || true)"
ok_if "2 MB body refused with the API error envelope (413)" contains "$big" PAYLOAD_TOO_LARGE
codes=""
for _ in $(seq 1 12); do
  codes+="$(http_code -X POST -H 'Content-Type: application/json' --data '{}' "$BASE/api/auth/login")"$'\n'
done
ok_if "login rate limit engages within 12 rapid attempts (429)" grep -q '^429$' <<<"$codes"
ok_if "security.txt served (RFC 9116)" contains "$("${CURL[@]}" "$BASE/.well-known/security.txt" 2>/dev/null)" "Contact:"

echo "== container posture (docker inspect)"
for svc in db api parser proxy; do
  cid="$("${compose[@]}" ps -q "$svc" 2>/dev/null)"
  if [[ -z "$cid" ]]; then fail "$svc is running"; continue; fi
  ok_if "$svc: read-only root filesystem" equals "$(inspect "$cid" '{{.HostConfig.ReadonlyRootfs}}')" true
  ok_if "$svc: all capabilities dropped" contains "$(inspect "$cid" '{{json .HostConfig.CapDrop}}')" ALL
  ok_if "$svc: no-new-privileges" contains "$(inspect "$cid" '{{json .HostConfig.SecurityOpt}}')" no-new-privileges:true
  ok_if "$svc: not privileged" equals "$(inspect "$cid" '{{.HostConfig.Privileged}}')" false
  ok_unless "$svc: no PID limit" equals "$(inspect "$cid" '{{.HostConfig.PidsLimit}}')" 0
  ok_unless "$svc: no memory limit" equals "$(inspect "$cid" '{{.HostConfig.Memory}}')" 0
  user="$(inspect "$cid" '{{.Config.User}}')"
  ok_if "$svc: non-root uid ($user)" non_root "$user"
  ok_unless "$svc: Docker socket mounted" contains "$(inspect "$cid" '{{json .Mounts}}')" docker.sock
done
pcid="$("${compose[@]}" ps -q parser 2>/dev/null)"
ok_if "parser: network_mode none" equals "$(inspect "$pcid" '{{.HostConfig.NetworkMode}}')" none

echo "== application zone (inside api)"
ok_if "api: effective capabilities are empty" in_svc api grep -q '^CapEff:[[:space:]]*0000000000000000' /proc/self/status
ok_if "api: uid 10001" equals "$(in_svc api id -u 2>/dev/null | tr -d '\r')" 10001
ok_unless "api: root filesystem writable" py_in api "open('/app/probe', 'w')"
ok_if "api: /tmp is noexec,nosuid,nodev" has_flags api /tmp noexec nosuid nodev
ok_if "api: parser socket dir is noexec,nosuid,nodev" has_flags api /run/paycheck-parser noexec nosuid nodev
if has_flags api /var/lib/paycheck/quarantine noexec nosuid nodev; then
  pass "api: quarantine volume is noexec,nosuid,nodev"
elif [[ "${PAYCHECK_REQUIRE_NOEXEC:-0}" == 1 ]]; then
  fail "api: quarantine volume is noexec,nosuid,nodev (use deploy/docker-compose.staging.yml)"
else
  warn "api: quarantine volume lacks noexec (expected with the base file alone; see deploy/README.md)"
fi
ok_unless "api: route to the Internet" py_in api "import socket; socket.create_connection(('1.1.1.1', 443), 3)"
ok_unless "api: external DNS resolution" py_in api "import socket; socket.getaddrinfo('example.com', 443)"
ok_if "api: database rejects a non-TLS connection" py_in api "
import psycopg, sys
try:
    psycopg.connect('host=db dbname=paycheck user=paycheck_app password=x sslmode=disable connect_timeout=5')
except psycopg.OperationalError as e:
    sys.exit(0 if 'no encryption' in str(e) else 1)
sys.exit(1)"
ok_if "api: database rejects the superuser over the network" py_in api "
import psycopg, sys
try:
    psycopg.connect('host=db dbname=postgres user=postgres password=x sslmode=require connect_timeout=5')
except psycopg.OperationalError as e:
    sys.exit(0 if 'pg_hba.conf rejects' in str(e) else 1)
sys.exit(1)"

echo "== sandbox zone (inside parser)"
ok_if "parser: uid 10002" equals "$(in_svc parser id -u 2>/dev/null | tr -d '\r')" 10002
ok_unless "parser: route to the Internet" py_in parser "import socket; socket.create_connection(('1.1.1.1', 53), 3)"
ok_unless "parser: database reachable" py_in parser "import socket; socket.create_connection(('db', 5432), 3)"
ok_unless "parser: Docker secrets mounted" py_in parser "import os, sys; sys.exit(0 if os.path.exists('/run/secrets') else 1)"
ok_unless "parser: PayCheck key or DSN in the environment" py_in parser \
  "import os, sys; sys.exit(0 if any(k.endswith(('_KEYS', '_KEYS_FILE', 'DATABASE_URL', 'DATABASE_URL_FILE')) for k in os.environ) else 1)"
ok_if "parser: socket owned by group paycheck-ipc, no world access" py_in parser "
import os, stat, sys
st = os.stat('/run/paycheck-parser/parser.sock')
sys.exit(0 if stat.S_ISSOCK(st.st_mode) and st.st_gid == 10003 and not st.st_mode & 0o007 else 1)"

echo
echo "summary: $passed passed, $failed failed, $warned warnings"
[[ "$failed" -eq 0 ]]
