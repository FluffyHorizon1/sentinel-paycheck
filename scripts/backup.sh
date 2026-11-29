#!/usr/bin/env bash
# Signed and encrypted backup of PayCheck (database + quarantine/previews/exports/checkpoint witness).
#
# Design (docs/OPERATIONS.md §8; security review stream B, finding B5):
#   * Sign, then encrypt. Every archive is first signed - CMS SignedData (RFC 5652), ECDSA P-384 with SHA-384,
#     content attached - with the backup host's signing key, and then encrypted - CMS AuthEnvelopedData with
#     AES-256-GCM (RFC 5083) - to the recipient certificate. Encryption alone authenticates nothing about the
#     sender: the recipient certificate is public, so anyone holding it could encrypt a forged archive that
#     decrypts with a valid GCM tag. scripts/restore-test.sh verifies the inner signature against a *pinned*
#     signer certificate before a single byte reaches PostgreSQL.
#   * The manifest (SHA-256 of every encrypted archive of the set) carries a detached CMS signature by the same
#     key, so archives cannot be renamed, swapped between sets, dropped or added without detection.
#   * Confidentiality: this host holds only the recipient certificate; the decryption key is offline
#     (break-glass), so a compromised application host cannot read old backups. It does hold the signing key
#     (it must sign unattended), so a compromised host could sign a malicious dump - which is why the restore
#     side additionally restores as a non-superuser role that cannot run programs or read server files.
#   * No secrets in argv: a password in PAYCHECK_ADMIN_DSN is moved into a temporary 0600 PGPASSFILE, and the
#     DSN is read from the environment, never passed on a command line (visible in ps / /proc/*/cmdline).
#   * Atomic publication: the set is written into a hidden staging directory inside OUT_DIR (same file system),
#     the archives are renamed into place first and the signed manifest last. A set without a valid signed
#     manifest is incomplete and must not be used.
#   * 3-2-1: this script produces the local copy; the schedule must copy the output to two further locations,
#     one off-site/immutable (e.g. object storage with Object Lock). Keys are NEVER in a backup: the root key
#     ring and the model-signing key are escrowed separately.
#   * Retention: sets older than PAYCHECK_BACKUP_RETENTION_DAYS (default 35) are deleted locally. Sets under legal
#     hold must be copied out of OUT_DIR first (this script does not know about holds).
#   * Cluster roles (paycheck_owner/app/auditor) are not in a schema dump: a restore target must first run
#     `paycheck db bootstrap-roles`.
#   * Size: OpenSSL streams both CMS layers (-stream, indefinite-length BER), so memory use does not grow with
#     the size of the database.
#
# Usage: PAYCHECK_ADMIN_DSN=... PAYCHECK_BACKUP_CERT=/etc/paycheck/backup-recipient.pem \
#        PAYCHECK_BACKUP_SIGNING_KEY=/etc/paycheck/backup-signing-key.pem \
#        PAYCHECK_BACKUP_SIGNING_CERT=/etc/paycheck/backup-signing-cert.pem \
#        PAYCHECK_DATA_DIR=/var/lib/paycheck scripts/backup.sh [OUT_DIR]
set -euo pipefail
umask 077
python="${PAYCHECK_PYTHON:-python3}"

: "${PAYCHECK_ADMIN_DSN:?set PAYCHECK_ADMIN_DSN (owner-capable DSN)}"
: "${PAYCHECK_BACKUP_CERT:?set PAYCHECK_BACKUP_CERT (recipient certificate, PEM)}"
: "${PAYCHECK_BACKUP_SIGNING_KEY:?set PAYCHECK_BACKUP_SIGNING_KEY (backup signing private key, PEM, mode 0600)}"
: "${PAYCHECK_BACKUP_SIGNING_CERT:?set PAYCHECK_BACKUP_SIGNING_CERT (backup signing certificate, PEM)}"
data_dir="${PAYCHECK_DATA_DIR:-var}"
out_dir="${1:-/var/backups/paycheck}"
retention_days="${PAYCHECK_BACKUP_RETENTION_DAYS:-35}"
[[ "$retention_days" =~ ^[0-9]+$ ]] || { echo "backup: PAYCHECK_BACKUP_RETENTION_DAYS must be a number" >&2; exit 2; }

fail() { echo "backup: $*" >&2; exit 2; }

for cert in "$PAYCHECK_BACKUP_CERT" "$PAYCHECK_BACKUP_SIGNING_CERT"; do
  [[ -r "$cert" ]] || fail "certificate not readable: $cert"
  openssl x509 -in "$cert" -noout -checkend 0 >/dev/null || fail "certificate has expired: $cert"
done
key="$PAYCHECK_BACKUP_SIGNING_KEY"
[[ -r "$key" && ! -L "$key" ]] || fail "signing key not readable (or a symlink): $key"
key_mode="$(stat -c '%a' "$key")"
[[ "$(stat -c '%u' "$key")" == "$(id -u)" ]] || fail "signing key must be owned by the backup user"
(( (8#$key_mode & 8#077) == 0 )) || fail "signing key is accessible to group/others (mode $key_mode); chmod 600 it"
# The key must belong to the certificate the restore side pins (compare the public keys).
cert_pub="$(openssl x509 -in "$PAYCHECK_BACKUP_SIGNING_CERT" -noout -pubkey)"
key_pub="$(openssl pkey -in "$key" -pubout)"
[[ "$cert_pub" == "$key_pub" ]] || fail "signing key does not match PAYCHECK_BACKUP_SIGNING_CERT"

mkdir -p "$out_dir"
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
work="$(mktemp -d "$out_dir/.incoming-$stamp.XXXXXX")"  # same file system as OUT_DIR: renames are atomic
trap 'rm -rf "$work"' EXIT

# Password out of argv: libpq reads it from a private PGPASSFILE; pg_dump gets a password-free DSN.
export PGPASSFILE="$work/.pgpass"
dsn="$(PAYCHECK_PGPASS_OUT="$PGPASSFILE" "$python" -I - <<'PY'
import os
from psycopg.conninfo import conninfo_to_dict, make_conninfo

params = conninfo_to_dict(os.environ["PAYCHECK_ADMIN_DSN"])
password = params.pop("password", None)
if password is not None:
    def field(value: object) -> str:
        return str(value).replace("\\", "\\\\").replace(":", "\\:") if value not in (None, "") else "*"
    entry = ":".join(field(params.get(k)) for k in ("host", "port", "dbname", "user")) + ":" + field(password)
    fd = os.open(os.environ["PAYCHECK_PGPASS_OUT"], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(entry + "\n")
print(make_conninfo(**params))
PY
)"

seal() {  # stdin -> sign (CMS SignedData, P-384/SHA-384) -> encrypt (CMS AuthEnvelopedData, AES-256-GCM) -> $1
  openssl cms -sign -binary -nodetach -stream -md sha384 -signer "$PAYCHECK_BACKUP_SIGNING_CERT" -inkey "$key" \
      -outform DER \
    | openssl cms -encrypt -binary -stream -aes-256-gcm -recip "$PAYCHECK_BACKUP_CERT" -outform DER -out "$1"
}

# 1. Database: custom-format logical dump of the paycheck schema (includes the audit chain and checkpoints).
pg_dump --format=custom --schema=paycheck --dbname="$dsn" | seal "$work/paycheck-db-$stamp.dump.cms"

# 2. Files: quarantined originals, sandbox previews, encrypted exports and the checkpoint witness log. Only
#    directories that exist are archived; any tar error (unreadable file, I/O error) fails the backup. Symlinks
#    are archived as links, never followed.
dirs=()
for d in quarantine pages exports checkpoints; do [[ -d "$data_dir/$d" ]] && dirs+=("$d"); done
if ((${#dirs[@]})); then
  tar --create --file=- --directory="$data_dir" "${dirs[@]}" | seal "$work/paycheck-files-$stamp.tar.cms"
fi

# 3. Signed manifest over the encrypted archives (names bind the stamp and the archive kind).
manifest="paycheck-$stamp.sha256"
( cd "$work" && sha256sum -- paycheck-*-"$stamp".*.cms > "$manifest" )
openssl cms -sign -binary -md sha384 -signer "$PAYCHECK_BACKUP_SIGNING_CERT" -inkey "$key" -outform DER \
  -in "$work/$manifest" -out "$work/$manifest.sig"

# 4. Publish: archives first, the signed manifest last (each rename is atomic on the same file system).
for f in "$work"/paycheck-*-"$stamp".*.cms; do mv -- "$f" "$out_dir/"; done
mv -- "$work/$manifest" "$out_dir/"
mv -- "$work/$manifest.sig" "$out_dir/"

# 5. Local retention (whole sets: archives, manifest and signature share the stamp and age together).
find "$out_dir" -maxdepth 1 -type f -name 'paycheck-*' -mtime +"$retention_days" -delete
# Staging directories left behind by a killed run (never published, so never part of a set).
find "$out_dir" -maxdepth 1 -type d -name '.incoming-*' -mmin +1440 -exec rm -rf -- {} +

echo "backup: wrote $(find "$out_dir" -maxdepth 1 -type f -name "paycheck-*$stamp*" | wc -l) files to $out_dir (stamp $stamp)"
