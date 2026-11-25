#!/usr/bin/env bash
# Development secrets for the isolated staging stack (deploy/docker-compose.yml) - never for production.
#
#   scripts/gen-dev-secrets.sh [--force] [--out DIR]       (default DIR: deploy/secrets, git-ignored)
#
# Base secrets (generated once; kept on re-runs unless --force):
#   root_keys                    key ring in `paycheck keys generate-root` format: k1:<base64 of 32 random bytes>
#   db_superuser_password        PostgreSQL superuser (init and break-glass administration only)
#   db_app_password              paycheck_app       (the API)
#   db_auditor_password          paycheck_auditor   (read-only assessor access)
#   db_migrator_password         paycheck_migrator  (the one-shot migrate job)
#   model_signing_private_key    Ed25519 seed, base64 (32 bytes) + model_signing_private_key.pem (PKCS#8).
#                                Used only by `make train` on a developer/CI host to sign model bundles; it is NEVER
#                                mounted into a container (threat model TB6: the signing key stays outside runtime).
# Derived (rebuilt from the base secrets on every run, so they cannot drift):
#   db_app_url, db_migrator_url  libpq URIs: TLS with server-certificate pinning (sslmode=verify-full against
#                                db_tls_cert) and SCRAM channel binding (channel_binding=require: the client refuses
#                                any server that cannot prove it holds the certificate, and refuses non-SCRAM auth)
#   model_signing_public_key     base64 raw Ed25519 public key for PAYCHECK_MODEL_PUBLIC_KEY_FILE
#
# --force regenerates the base secrets. Existing data is then unusable: a new root key cannot decrypt old field
# ciphertext, and the database volume keeps the old role passwords. Recreate with `docker compose down -v`.
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$ROOT/deploy/secrets"
FORCE=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --force) FORCE=1; shift ;;
    --out) OUT="$2"; shift 2 ;;
    -h|--help) sed -n '2,25p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
command -v openssl >/dev/null 2>&1 || { echo "error: openssl not found" >&2; exit 1; }

umask 077
mkdir -p "$OUT"
chmod 0700 "$OUT"   # host-side access control: other host users cannot traverse into the directory

# Files mounted into containers are 0644: each service runs as its own non-root uid and Compose file secrets are
# bind mounts that keep the host mode. Inside a container only the secrets listed for that service exist.
publish() { chmod 0644 "$1"; }

base_secret() {   # name, generator command...
  local name="$1"; shift
  local path="$OUT/$name"
  if [[ -s "$path" && "$FORCE" != 1 ]]; then
    echo "keep     $name"
    return
  fi
  "$@" > "$path.tmp"
  mv -f "$path.tmp" "$path"
  publish "$path"
  echo "created  $name"
}

hex32() { openssl rand -hex 32; }                    # 256-bit; URL-safe, so it needs no escaping in a libpq URI
root_key() { printf 'k1:%s\n' "$(openssl rand -base64 32)"; }

base_secret root_keys root_key
base_secret db_superuser_password hex32
base_secret db_app_password hex32
base_secret db_auditor_password hex32
base_secret db_migrator_password hex32

# Ed25519 model-signing key pair. The PEM is the source of truth; the raw forms are extracted from DER
# (PKCS#8: fixed 16-byte prefix + 32-byte seed; SubjectPublicKeyInfo: fixed 12-byte prefix + 32-byte key).
pem="$OUT/model_signing_private_key.pem"
if [[ ! -s "$pem" || "$FORCE" == 1 ]]; then
  openssl genpkey -algorithm ed25519 -out "$pem.tmp" 2>/dev/null
  mv -f "$pem.tmp" "$pem"
  chmod 0600 "$pem"
  echo "created  model_signing_private_key.pem"
else
  echo "keep     model_signing_private_key.pem"
fi
openssl pkey -in "$pem" -outform DER 2>/dev/null | tail -c 32 | openssl base64 -A > "$OUT/model_signing_private_key"
printf '\n' >> "$OUT/model_signing_private_key"
chmod 0600 "$OUT/model_signing_private_key"
openssl pkey -in "$pem" -pubout -outform DER 2>/dev/null | tail -c 32 | openssl base64 -A > "$OUT/model_signing_public_key"
printf '\n' >> "$OUT/model_signing_public_key"
publish "$OUT/model_signing_public_key"

dsn() {   # role, password file, application_name
  printf 'postgresql://%s:%s@db:5432/paycheck?sslmode=verify-full&sslrootcert=/run/secrets/db_tls_cert&channel_binding=require&connect_timeout=5&application_name=%s\n' \
    "$1" "$(tr -d '\n' < "$OUT/$2")" "$3"
}
dsn paycheck_app db_app_password paycheck-api > "$OUT/db_app_url"
dsn paycheck_migrator db_migrator_password paycheck-migrate > "$OUT/db_migrator_url"
publish "$OUT/db_app_url"
publish "$OUT/db_migrator_url"
echo "derived  db_app_url, db_migrator_url, model_signing_public_key, model_signing_private_key"

if [[ ! -s "$OUT/db_tls_cert" ]]; then
  echo "next: scripts/gen-dev-cert.sh (TLS certificates for the proxy and the database)"
fi
echo "Secrets are in $OUT (git-ignored, excluded from every Docker build context). Values are never printed."
