#!/usr/bin/env bash
# Restore test: prove a backup can be decrypted, restored and that its audit chain still verifies.
# An untested backup is not a backup (NCSC "Offline backups in an online world"; ISO/IEC 27001:2022 A.8.13).
#
# Runs on an isolated host with the OFFLINE private key. Restores into a scratch database, then runs
# `paycheck audit verify` against it (hash chain + signed checkpoints; needs the root key ring for the
# checkpoint public keys). Never restore over the production database with this script.
#
# Prerequisites: the target cluster has the PayCheck roles (`paycheck db bootstrap-roles`), and the environment
# carries the key ring (PAYCHECK_ROOT_KEYS[_FILE], PAYCHECK_ACTIVE_KEY_ID, PAYCHECK_BLIND_INDEX_KEY_ID) so that
# checkpoint signatures and event MACs can be verified.
# Usage: PAYCHECK_RESTORE_ADMIN_DSN=postgresql://admin@host/postgres PAYCHECK_BACKUP_KEY=key.pem \
#        PAYCHECK_BACKUP_CERT=cert.pem scripts/restore-test.sh /path/paycheck-db-<stamp>.dump.cms
set -euo pipefail
umask 077

: "${PAYCHECK_RESTORE_ADMIN_DSN:?admin DSN of the scratch PostgreSQL server (database 'postgres')}"
: "${PAYCHECK_BACKUP_KEY:?offline private key (PEM)}"
: "${PAYCHECK_BACKUP_CERT:?recipient certificate (PEM)}"
archive="${1:?path to a paycheck-db-*.dump.cms archive}"

manifest="$(dirname "$archive")/$(basename "$archive" | sed -E 's/^paycheck-db-([0-9TZ]+)\.dump\.cms$/paycheck-\1.sha256/')"
if [[ -f "$manifest" ]]; then
  ( cd "$(dirname "$archive")" && grep -F "$(basename "$archive")" "$(basename "$manifest")" | sha256sum --check --quiet )
fi

work="$(mktemp -d)"
scratch="paycheck_restore_$(date -u +%Y%m%d%H%M%S)"
trap 'rm -rf "$work"; psql "$PAYCHECK_RESTORE_ADMIN_DSN" -qc "DROP DATABASE IF EXISTS $scratch WITH (FORCE)" >/dev/null 2>&1 || true' EXIT

# GCM authentication fails (non-zero exit) on any modification of the archive.
openssl cms -decrypt -binary -inform DER -in "$archive" -recip "$PAYCHECK_BACKUP_CERT" -inkey "$PAYCHECK_BACKUP_KEY" \
  -out "$work/db.dump"

psql "$PAYCHECK_RESTORE_ADMIN_DSN" -qc "CREATE DATABASE $scratch OWNER paycheck_owner"
restore_dsn="$(python3 -c 'import sys; from psycopg.conninfo import conninfo_to_dict, make_conninfo; d = conninfo_to_dict(sys.argv[1]); d["dbname"] = sys.argv[2]; print(make_conninfo(**d))' "$PAYCHECK_RESTORE_ADMIN_DSN" "$scratch")"
pg_restore --exit-on-error --dbname="$restore_dsn" "$work/db.dump"

PAYCHECK_ADMIN_DSN="$restore_dsn" PAYCHECK_DATABASE_URL="$restore_dsn" python3 -m paycheck.cli audit verify
echo "restore-test: $archive decrypted, restored into $scratch and the audit chain verified"
