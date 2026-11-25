#!/usr/bin/env bash
# Encrypted backup of PayCheck (database + quarantine/previews/exports/checkpoint witness).
#
# Design (docs/OPERATIONS.md "Backups"):
#   * Public-key encryption: CMS authEnvelopedData with AES-256-GCM (RFC 5083) to a recipient certificate. The
#     host that takes backups holds only the certificate; the private key that can decrypt them is kept offline
#     (break-glass). A compromised application host therefore cannot read old backups.
#   * Integrity: GCM authenticates each archive; a SHA-256 manifest is written alongside for transfer checks.
#   * 3-2-1: this script produces the local copy; the schedule must copy the output to two further locations,
#     one off-site/immutable (e.g. object storage with Object Lock). Keys are NEVER in a backup: the root key
#     ring and the model-signing key are escrowed separately.
#   * Retention: archives older than PAYCHECK_BACKUP_RETENTION_DAYS (default 35) are deleted locally. Archives under
#     legal hold must be copied out of OUT_DIR first (this script does not know about holds).
#   * Cluster roles (paycheck_owner/app/auditor) are not in a schema dump: a restore target must first run
#     `paycheck db bootstrap-roles`.
#
# Usage: PAYCHECK_ADMIN_DSN=... PAYCHECK_BACKUP_CERT=/etc/paycheck/backup-recipient.pem \
#        PAYCHECK_DATA_DIR=/var/lib/paycheck scripts/backup.sh [OUT_DIR]
set -euo pipefail
umask 077

: "${PAYCHECK_ADMIN_DSN:?set PAYCHECK_ADMIN_DSN (owner-capable DSN)}"
: "${PAYCHECK_BACKUP_CERT:?set PAYCHECK_BACKUP_CERT (recipient certificate, PEM)}"
data_dir="${PAYCHECK_DATA_DIR:-var}"
out_dir="${1:-/var/backups/paycheck}"
retention_days="${PAYCHECK_BACKUP_RETENTION_DAYS:-35}"

[[ -r "$PAYCHECK_BACKUP_CERT" ]] || { echo "backup: certificate not readable" >&2; exit 2; }
openssl x509 -in "$PAYCHECK_BACKUP_CERT" -noout -checkend 0 >/dev/null \
  || { echo "backup: recipient certificate has expired" >&2; exit 2; }
mkdir -p "$out_dir"
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

encrypt() {  # stdin -> CMS(AES-256-GCM) DER file
  openssl cms -encrypt -binary -aes-256-gcm -recip "$PAYCHECK_BACKUP_CERT" -outform DER -out "$1"
}

# 1. Database: custom-format logical dump of the paycheck schema (includes the audit chain and checkpoints).
pg_dump --format=custom --schema=paycheck --dbname="$PAYCHECK_ADMIN_DSN" | encrypt "$work/paycheck-db-$stamp.dump.cms"

# 2. Files: quarantined originals, sandbox previews, encrypted exports and the checkpoint witness log. Only
#    directories that exist are archived; any tar error (unreadable file, I/O error) fails the backup.
dirs=()
for d in quarantine pages exports checkpoints; do [[ -d "$data_dir/$d" ]] && dirs+=("$d"); done
if ((${#dirs[@]})); then
  tar --create --file=- --directory="$data_dir" "${dirs[@]}" | encrypt "$work/paycheck-files-$stamp.tar.cms"
fi

# 3. Manifest, then move into place atomically.
( cd "$work" && sha256sum ./*.cms > "paycheck-$stamp.sha256" )
mv "$work"/* "$out_dir"/

# 4. Local retention.
find "$out_dir" -maxdepth 1 -type f -name 'paycheck-*' -mtime +"$retention_days" -delete

echo "backup: wrote $(ls "$out_dir"/paycheck-*"$stamp"* | wc -l) files to $out_dir (stamp $stamp)"
