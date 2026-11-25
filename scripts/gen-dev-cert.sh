#!/usr/bin/env bash
# Development TLS certificates for the isolated staging stack - never for production.
#
#   scripts/gen-dev-cert.sh [--force] [--out DIR]          (default DIR: deploy/secrets)
#
# Creates self-signed ECDSA P-256 / SHA-256 certificates valid for 397 days (the CA/Browser Forum ceiling is 398;
# browsers reject longer-lived server certificates):
#   proxy_tls_cert, proxy_tls_key   CN=localhost   SAN DNS:localhost, IP:127.0.0.1, IP:::1      (nginx, TB1)
#   db_tls_cert,    db_tls_key      CN=db          SAN DNS:db                                   (PostgreSQL, TB4)
# Clients pin each certificate directly (libpq sslmode=verify-full sslrootcert=db_tls_cert; curl --cacert).
# Self-signed leaves rather than a development CA: trusting one of these trusts one host name, whereas a trusted
# dev CA whose key leaked could mint a certificate for any site. Separate keys per service, so a compromise of the
# internet-facing proxy does not let an attacker impersonate the database.
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$ROOT/deploy/secrets"
FORCE=0
DAYS=397
while [[ $# -gt 0 ]]; do
  case "$1" in
    --force) FORCE=1; shift ;;
    --out) OUT="$2"; shift 2 ;;
    -h|--help) sed -n '2,13p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
command -v openssl >/dev/null 2>&1 || { echo "error: openssl not found" >&2; exit 1; }

umask 077
mkdir -p "$OUT"
chmod 0700 "$OUT"

generate() {
  local name="$1" cn="$2" san="$3"
  local key="$OUT/${name}_tls_key" cert="$OUT/${name}_tls_cert"
  if [[ -e "$cert" && "$FORCE" != 1 ]]; then
    echo "keep     $cert (exists; --force to replace)"
    return
  fi
  openssl req -x509 -new -sha256 -days "$DAYS" -nodes \
    -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
    -subj "/O=Team Sentinel PayCheck (development only)/CN=$cn" \
    -addext "subjectAltName=$san" \
    -addext "basicConstraints=critical,CA:FALSE" \
    -addext "keyUsage=critical,digitalSignature" \
    -addext "extendedKeyUsage=serverAuth" \
    -keyout "$key" -out "$cert" 2>/dev/null
  # Readable inside the containers (each runs as its own non-root uid and Compose bind-mounts the file with its
  # host mode); the 0700 directory keeps other host users out. PostgreSQL's stricter key-file rule is satisfied
  # by deploy/postgres/entrypoint.sh, which copies its key to a private tmpfs.
  chmod 0644 "$key" "$cert"
  printf 'created  %s  sha256 fingerprint %s\n' "$cert" \
    "$(openssl x509 -in "$cert" -noout -fingerprint -sha256 | cut -d= -f2)"
}

generate proxy localhost "DNS:localhost,IP:127.0.0.1,IP:::1"
generate db db "DNS:db"

cat <<EOF
Development certificates are in $OUT (git-ignored). To browse https://localhost:8443 without a warning, trust
proxy_tls_cert for this host only, or use: curl --cacert $OUT/proxy_tls_cert https://localhost:8443/api/health
EOF
