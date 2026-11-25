#!/usr/bin/env bash
# Regenerate the hash-pinned lock files in requirements/ with pip-compile (pip-tools).
#
#   scripts/lock.sh                         re-resolve, keeping existing pins where still valid
#   scripts/lock.sh --upgrade               upgrade every pin to the newest allowed version
#   scripts/lock.sh --upgrade-package NAME  upgrade one package (repeatable)
#
# Why hash pinning (threat model T37 / C50, NIST SP 800-218 PW.4 and PS.3): every artefact pip downloads is
# compared with a SHA-256 recorded at review time, so a compromised index, mirror or proxy, or a re-uploaded
# release, cannot change what we install without failing the build. Images install with
#   pip install --require-hashes --no-deps --only-binary=:all:   (scripts/pip-install-locked.sh)
# --no-deps means nothing outside the reviewed lock can be pulled in transitively.
#
# The locks are resolved with the same Python minor version as the runtime images (python:3.12-slim-bookworm):
# environment markers and wheel tags depend on it. Hashes cover every published file of each pinned version,
# so one lock serves linux/amd64 and linux/arm64 alike.
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

PYTHON="${PYTHON:-python3.12}"
TOOLS_VENV="${LOCK_TOOLS_VENV:-$ROOT/.venv-lock}"
BOOTSTRAP_PIP_TOOLS="pip-tools==7.7.0"   # used only if requirements/lock-tools.txt does not exist yet
# Dependency order matters: parser.in is constrained by api.txt, dev.in by api.txt and parser.txt.
LOCKS=(build api parser dev semgrep lock-tools)

upgrade_args=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --upgrade) upgrade_args+=(--upgrade); shift ;;
    --upgrade-package) [[ $# -ge 2 ]] || { echo "--upgrade-package needs a name" >&2; exit 2; }
                       upgrade_args+=(--upgrade-package "$2"); shift 2 ;;
    -h|--help) sed -n '2,7p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

command -v "$PYTHON" >/dev/null 2>&1 || { echo "error: $PYTHON not found (set PYTHON=...)" >&2; exit 1; }
pyver="$("$PYTHON" -c 'import sys; print(f"{sys.version_info[0]}.{sys.version_info[1]}")')"
if [[ "$pyver" != "3.12" ]]; then
  echo "error: locks must be compiled with Python 3.12 to match the runtime images (got $pyver)" >&2
  exit 1
fi

if [[ ! -x "$TOOLS_VENV/bin/pip-compile" ]]; then
  echo "==> creating lock-tool environment in $TOOLS_VENV"
  "$PYTHON" -m venv "$TOOLS_VENV"
  if [[ -f requirements/lock-tools.txt ]]; then
    "$TOOLS_VENV/bin/python" -m pip install --quiet --require-hashes --no-deps -r requirements/lock-tools.txt
  else
    echo "warning: requirements/lock-tools.txt missing - bootstrapping $BOOTSTRAP_PIP_TOOLS without hashes" >&2
    "$TOOLS_VENV/bin/python" -m pip install --quiet "$BOOTSTRAP_PIP_TOOLS"
  fi
fi

export PIP_DISABLE_PIP_VERSION_CHECK=1
for name in "${LOCKS[@]}"; do
  echo "==> requirements/$name.txt"
  # Relative paths keep the generated header portable; Dependabot reads the flags from that header.
  "$TOOLS_VENV/bin/pip-compile" --quiet \
    --generate-hashes --allow-unsafe --strip-extras \
    --no-emit-index-url --no-emit-trusted-host \
    ${upgrade_args[@]+"${upgrade_args[@]}"} \
    --output-file="requirements/$name.txt" "requirements/$name.in"
done

echo "==> consistency check"
"$PYTHON" -I scripts/check_locks.py
echo "Lock files regenerated. Review the diff, then commit requirements/*.in and requirements/*.txt together."
