#!/bin/sh
# Wrapper around the official image's docker-entrypoint.sh (run as uid 999, the image's postgres user).
#
# Compose file-based secrets are bind mounts that keep the host file's owner and mode, but PostgreSQL only accepts
# a private key owned by its own uid (or root) with mode 0600 or tighter. Copy the TLS material to a tmpfs that this
# uid owns; nothing is written to the (read-only) root filesystem or to the data volume.
set -eu
umask 077
# The file is bind-mounted at this path by deploy/docker-compose.yml. shellcheck cannot follow it.
# shellcheck disable=SC1091
. /opt/paycheck/check-pg-major.sh
image_major=$(pg_image_major)
if [ -z "$image_major" ]; then
  echo "paycheck: could not read this image's PostgreSQL major from postgres -V" >&2
  exit 1
fi
check_pg_data_major "${PGDATA:-/var/lib/postgresql/data}" "$image_major"
for f in /run/secrets/db_tls_key /run/secrets/db_tls_cert; do
  if [ ! -r "$f" ]; then
    echo "paycheck: missing $f - run scripts/gen-dev-cert.sh" >&2
    exit 1
  fi
done
install -m 0600 /run/secrets/db_tls_key /run/paycheck-db/server.key
install -m 0644 /run/secrets/db_tls_cert /run/paycheck-db/server.crt
exec docker-entrypoint.sh "$@"
