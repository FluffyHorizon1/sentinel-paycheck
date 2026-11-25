#!/usr/bin/env bash
# Restore test: prove a backup set is authentic, can be decrypted and restored, and that its audit chain still
# verifies. An untested backup is not a backup (NCSC "Offline backups in an online world"; ISO/IEC 27001:2022
# A.8.13).
#
# Runs on an isolated host holding the OFFLINE decryption key. Order matters (security review stream B, B5):
#   1. the set's manifest signature is verified against the PINNED backup-signer certificate (PAYCHECK_BACKUP_SIGNER_CERT;
#      certificates embedded in the message are ignored), then the archive's SHA-256 against the signed manifest;
#   2. the archive is decrypted (AES-256-GCM: any modification fails) and its inner signature verified against the
#      same pinned certificate - only then is the plaintext dump used at all;
#   3. the dump's table of contents is checked against an allow-list of object types (no extensions, event
#      triggers, languages, foreign servers, publications/subscriptions, large objects, ...);
#   4. it is restored into a scratch database by an EPHEMERAL, NON-SUPERUSER login role (member of paycheck_owner,
#      random password in a 0600 PGPASSFILE, valid for one hour). Even a malicious but validly signed dump (e.g. from
#      a compromised production host, which holds the signing key) therefore cannot run programs, read server files
#      or touch other databases: `COPY ... TO PROGRAM`, `pg_read_server_files` and untrusted languages all need
#      superuser or roles this role does not have. The superuser connection only creates/drops the scratch database
#      and the ephemeral role - no backup content ever reaches it;
#   5. `paycheck audit verify` runs against the scratch database (hash chain, event MACs, signed checkpoints, and the
#      witness file from the same backup set when its files archive is present).
# Never restore over the production database with this script.
#
# Prerequisites: the target cluster has the PayCheck roles (`paycheck db bootstrap-roles`), and the environment
# carries the key ring (PAYCHECK_ROOT_KEYS[_FILE], PAYCHECK_ACTIVE_KEY_ID, PAYCHECK_BLIND_INDEX_KEY_ID) so that
# checkpoint signatures and event MACs can be verified. The key ring is only ever seen by the Python verifier,
# never by PostgreSQL.
# Usage: PAYCHECK_RESTORE_ADMIN_DSN=postgresql://admin@host/postgres PAYCHECK_BACKUP_KEY=key.pem \
#        PAYCHECK_BACKUP_CERT=cert.pem PAYCHECK_BACKUP_SIGNER_CERT=backup-signing-cert.pem \
#        scripts/restore-test.sh /path/paycheck-db-<stamp>.dump.cms
set -euo pipefail
umask 077

: "${PAYCHECK_RESTORE_ADMIN_DSN:?admin DSN of the scratch PostgreSQL server (database 'postgres')}"
: "${PAYCHECK_BACKUP_KEY:?offline private key (PEM)}"
: "${PAYCHECK_BACKUP_CERT:?recipient certificate (PEM)}"
: "${PAYCHECK_BACKUP_SIGNER_CERT:?pinned backup-signer certificate (PEM) - obtained out of band, not from the backup}"
archive="${1:?path to a paycheck-db-*.dump.cms archive}"

fail() { echo "restore-test: REFUSED: $*" >&2; exit 3; }

name="$(basename -- "$archive")"
[[ "$name" =~ ^paycheck-db-([0-9]{8}T[0-9]{6}Z)\.dump\.cms$ ]] || fail "not a paycheck-db-<stamp>.dump.cms file name"
stamp="${BASH_REMATCH[1]}"
dir="$(cd -- "$(dirname -- "$archive")" && pwd)"
manifest="$dir/paycheck-$stamp.sha256"
files_archive="$dir/paycheck-files-$stamp.tar.cms"
signer="$PAYCHECK_BACKUP_SIGNER_CERT"
[[ -r "$signer" ]] || fail "pinned signer certificate not readable"

work="$(mktemp -d)"
scratch="paycheck_restore_$(date -u +%Y%m%d%H%M%S)_$$"
restore_role="paycheck_restore_$(date -u +%Y%m%d%H%M%S)_$$"
cleanup() {
  if [[ -n "${admin_dsn:-}" ]]; then
    psql "$admin_dsn" -qX -v ON_ERROR_STOP=0 -c "DROP DATABASE IF EXISTS $scratch WITH (FORCE)" \
      -c "DROP ROLE IF EXISTS $restore_role" >/dev/null 2>&1 || true
  fi
  rm -rf "$work"
}
trap cleanup EXIT

verify_signed() {  # $1 = CMS SignedData (DER, attached content) -> $2 = verified content; pinned signer only
  openssl cms -verify -binary -inform DER -in "$1" -nointern -certfile "$signer" -CAfile "$signer" -purpose any \
    -out "$2" 2>"$work/verify.err" || { cat "$work/verify.err" >&2; return 1; }
}

# 1. Signed manifest, then the archive digests it lists (exact file-name match, strict format).
[[ -f "$manifest" && -f "$manifest.sig" ]] || fail "signed manifest paycheck-$stamp.sha256(.sig) missing - incomplete set"
openssl cms -verify -binary -inform DER -in "$manifest.sig" -content "$manifest" -nointern -certfile "$signer" \
  -CAfile "$signer" -purpose any -out /dev/null 2>"$work/verify.err" \
  || { cat "$work/verify.err" >&2; fail "manifest signature does not verify against the pinned signer"; }
check_digest() {  # $1 = archive file name inside $dir
  local line
  line="$(awk -v f="$1" '$2 == f || $2 == ("*" f) { print; n++ } END { exit n == 1 ? 0 : 1 }' "$manifest")" \
    || fail "$1 is not listed exactly once in the signed manifest"
  ( cd "$dir" && printf '%s\n' "$line" | sha256sum --check --strict --quiet ) || fail "$1 does not match the signed manifest"
}
check_digest "$name"

# 2. Decrypt (GCM authenticates the ciphertext), then verify the inner signature: the plaintext is used only after.
openssl cms -decrypt -binary -inform DER -in "$archive" -recip "$PAYCHECK_BACKUP_CERT" -inkey "$PAYCHECK_BACKUP_KEY" \
  -out "$work/db.signed" || fail "decryption failed (wrong key or modified archive)"
verify_signed "$work/db.signed" "$work/db.dump" || fail "database dump signature does not verify against the pinned signer"
rm -f "$work/db.signed"

# 3. Table of contents: only object types a PayCheck schema dump contains.
pg_restore --list "$work/db.dump" > "$work/toc.txt" || fail "not a pg_dump custom-format archive"
allowed='^(SCHEMA|TABLE|TABLE DATA|SEQUENCE|SEQUENCE SET|SEQUENCE OWNED BY|DEFAULT|CONSTRAINT|CHECK CONSTRAINT|FK CONSTRAINT|INDEX|TRIGGER|FUNCTION|VIEW|RULE|COMMENT|ACL|DEFAULT ACL|TYPE|DOMAIN)$'
bad="$(sed -E '/^;/d; /^[[:space:]]*$/d; s/^[0-9]+; [0-9]+ [0-9]+ //' "$work/toc.txt" | awk '
  { t = $1; if ($2 == "DATA" || $2 == "CONSTRAINT" || $2 == "SET" || $2 == "ACL" || $2 == "OWNED") t = t " " $2
    if ($2 " " $3 == "OWNED BY") t = $1 " OWNED BY"; print t }' | grep -Ev "$allowed" | sort -u || true)"
[[ -z "$bad" ]] || fail "dump contains object types outside the allow-list: $(echo "$bad" | tr '\n' ',' )"

# Admin DSN: password moved to a private PGPASSFILE (read from the environment, never from argv).
export PGPASSFILE="$work/.pgpass"
admin_dsn="$(PAYCHECK_PGPASS_OUT="$PGPASSFILE" python3 -I - <<'PY'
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

# 4. Scratch database + ephemeral non-superuser restore role (random password, one hour, two connections). The
#    password never appears in argv or in SQL text: libpq computes the SCRAM-SHA-256 verifier client-side
#    (PQencryptPasswordConn) and only the verifier is sent; the password goes to the private PGPASSFILE.
restore_dsn="$(ADMIN="$admin_dsn" DB="$scratch" ROLE="$restore_role" PAYCHECK_PGPASS_OUT="$PGPASSFILE" python3 -I - <<'PY'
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
    conn.execute(sql.SQL("CREATE ROLE {} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS "
                         "CONNECTION LIMIT 2 PASSWORD {} VALID UNTIL {}").format(
        ident_role, sql.Literal(verifier), sql.Literal(until)))
    conn.execute(sql.SQL("GRANT paycheck_owner TO {} WITH INHERIT TRUE, SET TRUE").format(ident_role))
    conn.execute(sql.SQL("CREATE DATABASE {} OWNER paycheck_owner").format(ident_db))
    conn.execute(sql.SQL("REVOKE ALL ON DATABASE {} FROM PUBLIC").format(ident_db))
    conn.execute(sql.SQL("GRANT CONNECT, TEMPORARY ON DATABASE {} TO {}").format(ident_db, ident_role))
    # Belt and braces: never restore with a role that can run programs or touch server files.
    privileged = conn.execute(
        "SELECT r.rolsuper OR r.rolcreaterole OR r.rolbypassrls OR pg_has_role(r.oid, 'pg_execute_server_program', 'USAGE') "
        "OR pg_has_role(r.oid, 'pg_read_server_files', 'USAGE') OR pg_has_role(r.oid, 'pg_write_server_files', 'USAGE') "
        "FROM pg_roles r WHERE r.rolname = %s", (role,)).fetchone()
    if privileged is None or privileged[0]:
        raise SystemExit("restore-test: REFUSED: the ephemeral restore role is privileged")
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

pg_restore --exit-on-error --single-transaction --role=paycheck_owner --dbname="$restore_dsn" "$work/db.dump"
rm -f "$work/db.dump"

# Witness file from the same set (optional): authenticate, list safely, extract only checkpoints/witness.jsonl.
data_dir="$work/data"
mkdir -p "$data_dir/checkpoints"
if [[ -f "$files_archive" ]]; then
  check_digest "$(basename -- "$files_archive")"
  openssl cms -decrypt -binary -inform DER -in "$files_archive" -recip "$PAYCHECK_BACKUP_CERT" \
    -inkey "$PAYCHECK_BACKUP_KEY" -out "$work/files.signed" || fail "files archive decryption failed"
  verify_signed "$work/files.signed" "$work/files.tar" || fail "files archive signature does not verify against the pinned signer"
  rm -f "$work/files.signed"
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
    echo "restore-test: note: the files archive has no checkpoints/witness.jsonl; witness cross-check skipped" >&2
  fi
  rm -f "$work/files.tar"
else
  echo "restore-test: note: no files archive for stamp $stamp; witness cross-check skipped" >&2
fi

# 5. Audit verification (hash chain, MACs, signed checkpoints, witness) as the ephemeral role.
PAYCHECK_ADMIN_DSN="$restore_dsn" PAYCHECK_DATABASE_URL="$restore_dsn" PAYCHECK_DATA_DIR="$data_dir" \
  python3 -m paycheck.cli audit verify
echo "restore-test: $name authenticated (pinned signer), decrypted, restored into $scratch by a non-superuser role, and the audit chain verified"
