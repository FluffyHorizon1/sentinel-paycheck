#!/usr/bin/env bash
# Install hash-pinned lock files into a Python environment with one fixed set of supply-chain flags.
# Used by deploy/Dockerfile.api, deploy/Dockerfile.parser, `make install` and CI, so every environment installs
# the same way.
#
#   scripts/pip-install-locked.sh --target /opt/venv/bin/python [--build-venv DIR] [--wheelhouse DIR] LOCK...
#
# What is enforced (threat model T37/C50; NIST SP 800-218 PS.3; SLSA "hermetic, verified inputs"):
#   --require-hashes          every downloaded file must match a SHA-256 in the reviewed lock
#   --no-deps                 nothing outside the lock is installed transitively
#   --only-binary=:all:       no sdist builds (an sdist runs arbitrary build code at install time) ...
#   --no-binary=<allow-list>  ... except the reviewed names in requirements/sdist-allowlist.txt, whose sdist is
#                             still hash-verified and which build with
#   --no-build-isolation      against the hash-pinned back end in requirements/build.txt. (Build isolation would
#                             download setuptools *without* hash checking, even under --require-hashes.)
#   pip check                 the installed set is dependency-consistent (because --no-deps skips that check).
# The target environment never receives pip, setuptools or wheel: the build tooling lives in a separate venv, so
# runtime images contain no package manager (CIS Docker Benchmark: "unnecessary packages are not installed").
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET=""
BUILD_VENV="${PAYCHECK_BUILD_VENV:-}"
WHEELHOUSE=""
LOCKS=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --target) TARGET="$2"; shift 2 ;;
    --build-venv) BUILD_VENV="$2"; shift 2 ;;
    --wheelhouse) WHEELHOUSE="$2"; shift 2 ;;
    -h|--help) sed -n '2,8p' "$0"; exit 0 ;;
    -*) echo "unknown option: $1" >&2; exit 2 ;;
    *) LOCKS+=("$1"); shift ;;
  esac
done
[[ -n "$TARGET" && ${#LOCKS[@]} -gt 0 ]] || { echo "usage: $0 --target PYTHON LOCK..." >&2; exit 2; }
[[ -x "$TARGET" ]] || { echo "error: target interpreter $TARGET is not executable" >&2; exit 1; }

cleanup=()
remove_temporaries() {
  local path
  for path in ${cleanup[@]+"${cleanup[@]}"}; do rm -rf -- "$path"; done
}
trap remove_temporaries EXIT
if [[ -z "$BUILD_VENV" ]]; then
  BUILD_VENV="$(mktemp -d "${TMPDIR:-/tmp}/paycheck-build-venv.XXXXXX")"
  cleanup+=("$BUILD_VENV")
fi
if [[ -z "$WHEELHOUSE" ]]; then
  WHEELHOUSE="$(mktemp -d "${TMPDIR:-/tmp}/paycheck-wheels.XXXXXX")"
  cleanup+=("$WHEELHOUSE")
fi

# Build tooling: same interpreter as the target (wheel tags and ABI must match), separate environment.
if [[ ! -x "$BUILD_VENV/bin/pip" ]]; then
  "$TARGET" -c 'import sys; sys.exit(0)'
  base_python="$("$TARGET" -c 'import sys; print(getattr(sys, "_base_executable", sys.executable))')"
  "$base_python" -m venv "$BUILD_VENV"
fi
BPIP=("$BUILD_VENV/bin/python" -m pip --disable-pip-version-check --no-input)
"${BPIP[@]}" install --quiet --require-hashes --no-deps --only-binary=:all: -r "$ROOT/requirements/build.txt"

allow="$(sed -e 's/#.*//' -e 's/[[:space:]]//g' "$ROOT/requirements/sdist-allowlist.txt" | grep -v '^$' | paste -sd, - || true)"
no_binary="${allow:-:none:}"

lock_args=()
for lock in "${LOCKS[@]}"; do lock_args+=(-r "$lock"); done

echo "==> downloading and verifying ${LOCKS[*]} (source builds allowed only for: ${allow:-none})"
"${BPIP[@]}" wheel --quiet --require-hashes --no-deps \
  --only-binary=:all: --no-binary="$no_binary" --no-build-isolation \
  --wheel-dir "$WHEELHOUSE" "${lock_args[@]}"

echo "==> installing into $TARGET"
shopt -s nullglob
wheels=("$WHEELHOUSE"/*.whl)
[[ ${#wheels[@]} -gt 0 ]] || { echo "error: no wheels produced" >&2; exit 1; }
# --no-index: the install step cannot reach any index; it consumes only the verified wheelhouse.
"${BPIP[@]}" --python "$TARGET" install --quiet --no-index --no-deps "${wheels[@]}"
# Semgrep 1.189/1.190 still require mcp==1.29.0 and wcmatch~=8.3. requirements/semgrep.txt
# overrides those to the patched releases (mcp 1.30.0, wcmatch 13.x) and installs with --no-deps.
# pip check reports only those two mismatches; any other broken requirement still fails.
check_out=""
if ! check_out="$("${BPIP[@]}" --python "$TARGET" check 2>&1)"; then
  unexpected=0
  while IFS= read -r line; do
    [[ -z "$line" || "$line" == "No broken requirements found." ]] && continue
    if [[ "$line" =~ ^semgrep\ .*\ has\ requirement\ mcp==1\.29\.0,\ but\ you\ have\ mcp\ 1\.(3[0-9]|[4-9][0-9])\. ]] \
      || [[ "$line" =~ ^semgrep\ .*\ has\ requirement\ wcmatch~=8\.3,\ but\ you\ have\ wcmatch\ 13\. ]]; then
      continue
    fi
    echo "$line" >&2
    unexpected=1
  done <<< "$check_out"
  if [[ "$unexpected" -ne 0 ]]; then
    exit 1
  fi
fi
