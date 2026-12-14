#!/bin/sh
# Refuse a data directory created by a newer PostgreSQL major than this image.
#
# PostgreSQL will not start a cluster initialised by a newer major. Changing the
# image tag does not migrate it: take a pg_dump from a server of that major and
# restore into a fresh volume (deploy/README.md, "Major-version moves").
# An absent PG_VERSION is a new volume; initdb creates it. An older on-disk major
# is left to the server, which refuses it itself.

set -eu

pg_image_major() {
  postgres -V | sed -n 's/.* \([0-9][0-9]*\)\..*/\1/p'
}

check_pg_data_major() {
  data_dir=$1
  image_major=$2
  version_file=$data_dir/PG_VERSION
  if [ ! -f "$version_file" ]; then
    return 0
  fi
  on_disk=$(tr -d '[:space:]' < "$version_file")
  case $on_disk in
    ''|*[!0-9]*)
      echo "paycheck: $version_file is not a PostgreSQL major version" >&2
      return 1
      ;;
  esac
  if [ "$on_disk" -gt "$image_major" ]; then
    echo "paycheck: data directory was initialised by PostgreSQL $on_disk; this image is $image_major." >&2
    echo "paycheck: a major-version move needs pg_dump from the newer server and restore into a fresh volume, not an image tag change." >&2
    return 1
  fi
  return 0
}
