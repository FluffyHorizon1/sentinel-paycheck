#!/usr/bin/env bash
# Restore test: prove a backup set is authentic, can be decrypted and restored, and that its audit chain still
# verifies. An untested backup is not a backup (NCSC "Offline backups in an online world"; ISO/IEC 27001:2022
# A.8.13).
#
# Runs on an isolated host holding the OFFLINE decryption key - ideally a dedicated restore cluster. Order matters
# (security review stream B, B5; round 3, B3-4/B3-5/B3-6):
#   1. The set's manifest and its detached signature are copied into a private work directory and the signature is
#      verified against the PINNED backup-signer certificate(s) (PAYCHECK_BACKUP_SIGNER_CERT, a PEM bundle that may
#      also hold retired signer certificates; certificates embedded in the message are ignored). Certificate
#      validity is judged at the backup's own time stamp (-attime), not at restore time, so a genuine backup stays
#      restorable after its signer certificate expires - keep retired signer certificates in the bundle for as long
#      as their backups are retained.
#   2. The manifest must name exactly one database archive and at most one files archive, all of this set's stamp,
#      and EVERY archive it names must be present: a set with an archive missing is refused, never "restored with a
#      note". Each archive is copied once into the work directory (regular files only, no symlinks or FIFOs) and
#      that copy is hashed and used - the bytes checked are the bytes restored.
#   3. Each archive is decrypted (AES-256-GCM: any modification fails) and its inner signature verified against the
#      same pinned certificate(s), again at the stamp's time - only then is the plaintext used at all.
#   4. The dump's table of contents is checked against an allow-list of object types (no extensions, event
#      triggers, languages, foreign servers, publications/subscriptions, large objects, ...).
#   5. It is restored into a scratch database OWNED BY an ephemeral login role that is a member of NO role, holds
#      no privilege outside that database, has statement (PAYCHECK_RESTORE_STATEMENT_TIMEOUT, default 15min)/lock/idle timeouts, a random password (client-side SCRAM
#      verifier; the password only in a 0600 PGPASSFILE) and a one-hour validity. pg_restore runs with
#      --no-owner --no-privileges, so every restored object belongs to that role. Even a malicious but validly
#      signed dump (a compromised production host holds the signing key) therefore cannot run programs, read
#      server files, or alter any other database or role on the cluster: it can only do what PUBLIC may do
#      elsewhere (which a dedicated restore cluster reduces to nothing). The superuser connection only creates and
#      drops the scratch database and the role - no backup content ever reaches it.
#   6. `paycheck audit verify` runs against the scratch database (hash chain, event MACs, signed checkpoints, and
#      the witness file from the same backup set).
# Never restore over the production database with this script.
#
# Prerequisites: the environment carries the key ring (PAYCHECK_ROOT_KEYS[_FILE], PAYCHECK_ACTIVE_KEY_ID,
# PAYCHECK_BLIND_INDEX_KEY_ID) so that checkpoint signatures and event MACs can be verified; it is only ever seen
# by the Python verifier, never by PostgreSQL. The PayCheck cluster roles are not needed on the restore cluster.
# Usage: PAYCHECK_RESTORE_ADMIN_DSN=postgresql://admin@host/postgres PAYCHECK_BACKUP_KEY=key.pem \
#        PAYCHECK_BACKUP_CERT=cert.pem PAYCHECK_BACKUP_SIGNER_CERT=backup-signer-certs.pem \
#        scripts/restore-test.sh /path/paycheck-db-<stamp>.dump.cms
set -euo pipefail
python="${PAYCHECK_PYTHON:-python3}"
shopt -s inherit_errexit  # command substitutions keep set -e, so a failing helper aborts with its own message
umask 077

: "${PAYCHECK_RESTORE_ADMIN_DSN:?admin DSN of the scratch PostgreSQL server (database 'postgres')}"
: "${PAYCHECK_BACKUP_KEY:?offline private key (PEM)}"
: "${PAYCHECK_BACKUP_CERT:?recipient certificate (PEM)}"
: "${PAYCHECK_BACKUP_SIGNER_CERT:?pinned backup-signer certificate bundle (PEM) - obtained out of band, not from the backup}"
archive="${1:?path to a paycheck-db-*.dump.cms archive}"

fail() { echo "restore-test: REFUSED: $*" >&2; exit 3; }

name="$(basename -- "$archive")"
[[ "$name" =~ ^paycheck-db-([0-9]{8}T[0-9]{6}Z)\.dump\.cms$ ]] || fail "not a paycheck-db-<stamp>.dump.cms file name"
stamp="${BASH_REMATCH[1]}"
dir="$(cd -- "$(dirname -- "$archive")" && pwd)"
signer="$PAYCHECK_BACKUP_SIGNER_CERT"
[[ -r "$signer" ]] || fail "pinned signer certificate bundle not readable"
# The set's own time: signer certificates are checked as of when the backup was taken (B3-5).
attime="$(date -u -d "${stamp:0:4}-${stamp:4:2}-${stamp:6:2} ${stamp:9:2}:${stamp:11:2}:${stamp:13:2}" +%s)" \
  || fail "unparseable stamp $stamp"

work="$(mktemp -d)"
mkdir "$work/set"
suffix="$(date -u +%Y%m%d%H%M%S)_$$"
scratch="paycheck_restore_$suffix"
restore_role="paycheck_restore_$suffix"
cleanup() {
  if [[ -n "${admin_dsn:-}" ]]; then
    psql "$admin_dsn" -qX -v ON_ERROR_STOP=0 -c "DROP DATABASE IF EXISTS $scratch WITH (FORCE)" \
      -c "DROP ROLE IF EXISTS $restore_role" >/dev/null 2>&1 || true
  fi
  rm -rf "$work"
}
trap cleanup EXIT

take() {  # $1 = file name inside $dir -> private copy in $work/set (regular file only); prints the copy's path
  local src="$dir/$1"
  [[ -f "$src" && ! -L "$src" ]] || fail "$1 is missing or not a regular file"
  cp --no-dereference --preserve=timestamps -- "$src" "$work/set/$1" || fail "cannot copy $1"
  [[ -f "$work/set/$1" && ! -L "$work/set/$1" ]] || fail "$1 did not copy as a regular file"
  printf '%s\n' "$work/set/$1"
}
cms_verify() {  # openssl cms -verify against the pinned bundle only, at the set's time; extra args passed through
  openssl cms -verify -binary -inform DER -nointern -certfile "$signer" -CAfile "$signer" -purpose any \
    -attime "$attime" "$@" 2>"$work/verify.err" || { cat "$work/verify.err" >&2; return 1; }
}

# 1. Signed manifest (private copies; then verify).
manifest="$(take "paycheck-$stamp.sha256" 2>/dev/null)" || fail "signed manifest paycheck-$stamp.sha256 missing - incomplete set"
manifest_sig="$(take "paycheck-$stamp.sha256.sig" 2>/dev/null)" || fail "signed manifest incomplete: signature paycheck-$stamp.sha256.sig missing - incomplete set"
cms_verify -in "$manifest_sig" -content "$manifest" -out /dev/null \
  || fail "manifest signature does not verify against the pinned signer(s) at $stamp"

# 2. The manifest's contents: exactly the db archive (+ optional files archive) of this stamp, each present.
db_name="paycheck-db-$stamp.dump.cms"
files_name="paycheck-files-$stamp.tar.cms"
listed="$(awk '{ f = $2; sub(/^\*/, "", f); print f }' "$manifest")"
[[ -n "$listed" ]] || fail "the signed manifest lists no archive"
while IFS= read -r entry; do
  [[ "$entry" == "$db_name" || "$entry" == "$files_name" ]] || fail "the signed manifest lists an unexpected file: $entry"
done <<< "$listed"
[[ "$(grep -cxF -- "$db_name" <<< "$listed")" == 1 ]] || fail "$db_name is not listed exactly once in the signed manifest"
files_listed="$(grep -cxF -- "$files_name" <<< "$listed" || true)"
[[ "$files_listed" == 0 || "$files_listed" == 1 ]] || fail "$files_name is listed more than once"
[[ "$name" == "$db_name" ]] || fail "argument does not name this set's database archive"
check_copy() {  # $1 = archive file name: copy it, hash the copy against its manifest line
  local copy line
  copy="$(take "$1")" || exit 3
  line="$(awk -v f="$1" '$2 == f || $2 == ("*" f)' "$manifest")"
  ( cd "$work/set" && printf '%s\n' "$line" | sha256sum --check --strict --quiet ) \
    || fail "$1 does not match the signed manifest"
  printf '%s\n' "$copy"
}
db_copy="$(check_copy "$db_name")" || exit 3
files_copy=""
if [[ "$files_listed" == 1 ]]; then
  files_copy="$(check_copy "$files_name")" || exit 3  # named by the signed manifest, so required (B3-6)
fi

# 3. Decrypt (GCM authenticates the ciphertext), then verify the inner signature: the plaintext is used only after.
openssl cms -decrypt -binary -inform DER -in "$db_copy" -recip "$PAYCHECK_BACKUP_CERT" -inkey "$PAYCHECK_BACKUP_KEY" \
  -out "$work/db.signed" || fail "decryption failed (wrong key or modified archive)"
cms_verify -in "$work/db.signed" -out "$work/db.dump" \
  || fail "database dump signature does not verify against the pinned signer(s) at $stamp"
rm -f "$work/db.signed" "$db_copy"

# 4. Table of contents: only object types a PayCheck schema dump contains.
pg_restore --list "$work/db.dump" > "$work/toc.txt" || fail "not a pg_dump custom-format archive"
allowed='^(SCHEMA|TABLE|TABLE DATA|SEQUENCE|SEQUENCE SET|SEQUENCE OWNED BY|DEFAULT|CONSTRAINT|CHECK CONSTRAINT|FK CONSTRAINT|INDEX|TRIGGER|FUNCTION|VIEW|RULE|COMMENT|ACL|DEFAULT ACL|TYPE|DOMAIN)$'
bad="$(sed -E '/^;/d; /^[[:space:]]*$/d; s/^[0-9]+; [0-9]+ [0-9]+ //' "$work/toc.txt" | awk '
  { t = $1; if ($2 == "DATA" || $2 == "CONSTRAINT" || $2 == "SET" || $2 == "ACL" || $2 == "OWNED") t = t " " $2
    if ($2 " " $3 == "OWNED BY") t = $1 " OWNED BY"; print t }' | grep -Ev "$allowed" | sort -u || true)"
[[ -z "$bad" ]] || fail "dump contains object types outside the allow-list: $(echo "$bad" | tr '\n' ',' )"

# Admin DSN: password moved to a private PGPASSFILE (read from the environment, never from argv).
export PGPASSFILE="$work/.pgpass"
admin_dsn="$(PAYCHECK_PGPASS_OUT="$PGPASSFILE" "$python" -I - <<'PY'
import os
from psycopg.conninfo import conninfo_to_dict, make_conninfo

params = conninfo_to_dict(os.environ["PAYCHECK_RESTORE_ADMIN_DSN"])
password = params.pop("password", None)
fd = os.open(os.environ["PAYCHECK_PGPASS_OUT"], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as handle:
    if password is not None:
        def field(value: object) -> str:
            return str(value).replace("\\", "\\\\").replace(":", "\\:") if value not in (None, "") else "*"
        handle.write(":".join(field(params.get(k)) for k in ("host", "port", "dbname", "user")) + ":" + field(password) + "\n")
print(make_conninfo(**params))
PY
)"

# 5. Scratch database owned by an ephemeral role that is a member of nothing (B3-4). The password never appears in
#    argv or SQL text: libpq computes the SCRAM-SHA-256 verifier client-side (PQencryptPasswordConn).
restore_dsn="$(ADMIN="$admin_dsn" DB="$scratch" ROLE="$restore_role" PAYCHECK_PGPASS_OUT="$PGPASSFILE" \
  STATEMENT_TIMEOUT="${PAYCHECK_RESTORE_STATEMENT_TIMEOUT:-15min}" "$python" -I - <<'PY'
import os
import secrets
from datetime import UTC, datetime, timedelta

import psycopg
from psycopg import sql
from psycopg.conninfo import conninfo_to_dict, make_conninfo

admin, db, role = os.environ["ADMIN"], os.environ["DB"], os.environ["ROLE"]
password = secrets.token_hex(32)
until = (datetime.now(UTC) + timedelta(hours=1)).strftime("%Y-%m-%d %H:%M:%S+00")
with psycopg.connect(admin, autocommit=True) as conn:
    verifier = conn.pgconn.encrypt_password(password.encode(), role.encode(), b"scram-sha-256").decode()
    ident_role, ident_db = sql.Identifier(role), sql.Identifier(db)
    conn.execute(sql.SQL("CREATE ROLE {} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT "
                         "CONNECTION LIMIT 2 PASSWORD {} VALID UNTIL {}").format(
        ident_role, sql.Literal(verifier), sql.Literal(until)))
    for setting, value in (("statement_timeout", os.environ["STATEMENT_TIMEOUT"]), ("lock_timeout", "1min"),
                           ("idle_in_transaction_session_timeout", "5min"), ("temp_file_limit", "4GB")):
        conn.execute(sql.SQL("ALTER ROLE {} SET {} = {}").format(ident_role, sql.Identifier(setting), sql.Literal(value)))
    conn.execute(sql.SQL("CREATE DATABASE {} OWNER {}").format(ident_db, ident_role))
    conn.execute(sql.SQL("REVOKE ALL ON DATABASE {} FROM PUBLIC").format(ident_db))
    # Belt and braces: never restore with a role that is privileged or a member of any role.
    row = conn.execute(
        "SELECT r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolbypassrls OR r.rolreplication "
        "OR EXISTS (SELECT 1 FROM pg_auth_members m WHERE m.member = r.oid) "
        "OR pg_has_role(r.oid, 'pg_execute_server_program', 'USAGE') OR pg_has_role(r.oid, 'pg_read_server_files', 'USAGE') "
        "OR pg_has_role(r.oid, 'pg_write_server_files', 'USAGE') FROM pg_roles r WHERE r.rolname = %s", (role,)).fetchone()
    if row is None or row[0]:
        raise SystemExit("restore-test: REFUSED: the ephemeral restore role is privileged or a member of a role")
params = conninfo_to_dict(admin)
params.pop("password", None)
params.update(dbname=db, user=role)
def field(value: object) -> str:
    return str(value).replace("\\", "\\\\").replace(":", "\\:") if value not in (None, "") else "*"
with open(os.environ["PAYCHECK_PGPASS_OUT"], "a", encoding="utf-8") as handle:
    handle.write(":".join(field(params.get(k)) for k in ("host", "port", "dbname", "user")) + ":" + password + "\n")
print(make_conninfo(**params))
PY
)" || fail "could not create the scratch database and ephemeral restore role"

pg_restore --exit-on-error --single-transaction --no-owner --no-privileges --dbname="$restore_dsn" "$work/db.dump"
rm -f "$work/db.dump"

# Witness file from the same set: authenticate, list safely, extract only checkpoints/witness.jsonl.
data_dir="$work/data"
mkdir -p "$data_dir/checkpoints"
if [[ -n "$files_copy" ]]; then
  openssl cms -decrypt -binary -inform DER -in "$files_copy" -recip "$PAYCHECK_BACKUP_CERT" \
    -inkey "$PAYCHECK_BACKUP_KEY" -out "$work/files.signed" || fail "files archive decryption failed"
  cms_verify -in "$work/files.signed" -out "$work/files.tar" \
    || fail "files archive signature does not verify against the pinned signer(s) at $stamp"
  rm -f "$work/files.signed" "$files_copy"
  # Reject absolute paths, '..' components and anything that is not a regular file, directory or symlink.
  tar --list --verbose --file="$work/files.tar" | awk '
    { type = substr($1, 1, 1); path = $6; for (i = 7; i <= NF; i++) path = path " " $i
      if (type !~ /^[-dl]$/ || path ~ /^\// || path ~ /(^|\/)\.\.(\/|$)/) { print "unsafe member: " $0; bad = 1 } }
    END { exit bad }' || fail "files archive contains unsafe members"
  if tar --list --file="$work/files.tar" checkpoints/witness.jsonl >/dev/null 2>&1; then
    tar --extract --file="$work/files.tar" --directory="$data_dir" --no-same-owner --no-same-permissions \
      checkpoints/witness.jsonl
    [[ -f "$data_dir/checkpoints/witness.jsonl" && ! -L "$data_dir/checkpoints/witness.jsonl" ]] \
      || fail "witness file in the files archive is not a regular file"
  else
    echo "restore-test: note: the files archive has no checkpoints/witness.jsonl (no checkpoint was ever signed)" >&2
  fi
  rm -f "$work/files.tar"
else
  echo "restore-test: note: the signed manifest names no files archive (the installation had no data directories)" >&2
fi

# 6. Audit verification (hash chain, MACs, signed checkpoints, witness) as the ephemeral role.
PAYCHECK_ADMIN_DSN="$restore_dsn" PAYCHECK_DATABASE_URL="$restore_dsn" PAYCHECK_DATA_DIR="$data_dir" \
  "$python" -m paycheck.cli audit verify
echo "restore-test: $name authenticated (pinned signer, at $stamp), decrypted, restored into $scratch by an isolated non-superuser role, and the audit chain verified"
