#!/usr/bin/env bash
# One-time host preparation for the staging stack: a dedicated ext4 filesystem for PayCheck's evidence volumes,
# mounted noexec,nosuid,nodev (threat model D2), used by deploy/docker-compose.staging.yml. Requires root; idempotent.
#
#   sudo scripts/provision-staging-storage.sh [--size 4G] [--image FILE] [--mount DIR]
#
# A loop-mounted image keeps the example self-contained; on a real host prefer a dedicated LVM logical volume or
# partition with the same mount options. Either way, add the printed line to /etc/fstab so it survives reboots.
set -Eeuo pipefail

SIZE="4G"
IMAGE="/srv/paycheck-staging.img"
MOUNT="${PAYCHECK_STAGING_STORE:-/srv/paycheck-staging}"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --size) SIZE="$2"; shift 2 ;;
    --image) IMAGE="$2"; shift 2 ;;
    --mount) MOUNT="$2"; shift 2 ;;
    -h|--help) sed -n '2,8p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
die() { echo "error: $*" >&2; exit 1; }
[[ "$(id -u)" -eq 0 ]] || die "must run as root (it creates and mounts a filesystem)"
for tool in mkfs.ext4 mount findmnt install; do command -v "$tool" >/dev/null 2>&1 || die "$tool not found"; done

if findmnt -rn --target "$MOUNT" --mountpoint "$MOUNT" >/dev/null 2>&1; then
  echo "already mounted: $MOUNT"
else
  if [[ ! -f "$IMAGE" ]]; then
    install -d -m 0700 "$(dirname "$IMAGE")"
    fallocate -l "$SIZE" "$IMAGE" 2>/dev/null || truncate -s "$SIZE" "$IMAGE"
    chmod 0600 "$IMAGE"
    mkfs.ext4 -q -L paycheck-stg "$IMAGE"
    echo "created filesystem image $IMAGE ($SIZE)"
  fi
  install -d -m 0755 "$MOUNT"
  mount -o loop,noexec,nosuid,nodev "$IMAGE" "$MOUNT"
  echo "mounted $IMAGE on $MOUNT"
fi

options="$(findmnt -rno OPTIONS --mountpoint "$MOUNT")"
for flag in noexec nosuid nodev; do
  [[ ",$options," == *",$flag,"* ]] || die "$MOUNT is mounted without $flag ($options)"
done
# The API runs as uid/gid 10001; nobody else needs access.
install -d -o 10001 -g 10001 -m 0700 "$MOUNT/quarantine" "$MOUNT/appdata"
echo "ok: $MOUNT ($options); quarantine/ and appdata/ owned by 10001:10001, mode 0700"
echo "fstab: $IMAGE $MOUNT ext4 loop,noexec,nosuid,nodev 0 2"
