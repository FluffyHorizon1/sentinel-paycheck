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
compile_lock() {
  local name="$1"
  local input="$2"
  "$TOOLS_VENV/bin/pip-compile" --quiet \
    --generate-hashes --allow-unsafe --strip-extras \
    --no-emit-index-url --no-emit-trusted-host \
    ${upgrade_args[@]+"${upgrade_args[@]}"} \
    --output-file="requirements/$name.txt" "$input"
}

# Semgrep still declares mcp==1.29.0 and wcmatch~=8.3. requirements/semgrep.in overrides those
# to the patched releases; pip-compile cannot resolve the conflict, so the Semgrep closure is
# compiled without the override lines and the three affected pins are rewritten from a second
# compile that carries the hashes. Installs use --no-deps, so the rewritten pins are what run.
rewrite_semgrep_overrides() {
  local tmp
  tmp="$(mktemp -d)"
  grep -Ev '^(mcp|wcmatch)([<>=!~]|$)' requirements/semgrep.in > "$tmp/semgrep.in"
  compile_lock semgrep "$tmp/semgrep.in"
  # pip-compile records the temporary input path in "via" comments; restore the real .in path.
  "$PYTHON" - "$tmp/semgrep.in" requirements/semgrep.txt <<'PY'
import sys
from pathlib import Path
src, lock = sys.argv[1], Path(sys.argv[2])
text = lock.read_text(encoding="utf-8").replace(src, "requirements/semgrep.in")
lock.write_text(text, encoding="utf-8")
PY
  cat > "$tmp/overrides.in" <<'EOF'
mcp==1.30.0
wcmatch==13.0.2
bracex==3.4
EOF
  "$TOOLS_VENV/bin/pip-compile" --quiet \
    --generate-hashes --allow-unsafe --strip-extras \
    --no-emit-index-url --no-emit-trusted-host \
    --output-file="$tmp/overrides.txt" "$tmp/overrides.in"
  "$PYTHON" - "$tmp/overrides.txt" requirements/semgrep.txt <<'PY'
import re
import sys
from pathlib import Path

overrides_path, lock_path = Path(sys.argv[1]), Path(sys.argv[2])
wanted = {"mcp", "wcmatch", "bracex"}

def blocks(text: str) -> dict[str, str]:
    found: dict[str, str] = {}
    current_name = ""
    current: list[str] = []
    for line in text.splitlines(keepends=True):
        match = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==", line)
        if match:
            if current_name:
                found[current_name] = "".join(current)
            current_name = match.group(1).lower().replace("_", "-")
            current = [line]
        elif current_name:
            current.append(line)
            if not line.rstrip().endswith("\\") and not line.startswith(" ") and not line.startswith("#"):
                found[current_name] = "".join(current)
                current_name = ""
                current = []
    if current_name:
        found[current_name] = "".join(current)
    return found

override_blocks = blocks(overrides_path.read_text(encoding="utf-8"))
lock_text = lock_path.read_text(encoding="utf-8")
lock_blocks = blocks(lock_text)
for name in wanted:
    if name not in override_blocks or name not in lock_blocks:
        raise SystemExit(f"cannot rewrite {name} in {lock_path}")
    replacement = override_blocks[name]
    # Keep the lock's "via" comments: the package is still required by Semgrep, and mcp/wcmatch
    # are also named in requirements/semgrep.in.
    via = "".join(line for line in lock_blocks[name].splitlines(keepends=True) if line.lstrip().startswith("#"))
    body = "".join(line for line in replacement.splitlines(keepends=True) if not line.lstrip().startswith("#"))
    if name in {"mcp", "wcmatch"}:
        via = "    # via\n    #   -r requirements/semgrep.in\n    #   semgrep\n"
    lock_text = lock_text.replace(lock_blocks[name], body + via, 1)
# Keep the portable pip-compile header even though the Semgrep closure was compiled from a
# temporary .in file with the override lines removed.
header = (
    "#\n"
    "# This file is autogenerated by pip-compile with Python 3.12\n"
    "# by the following command:\n"
    "#\n"
    "#    pip-compile --allow-unsafe --generate-hashes --no-emit-index-url --no-emit-trusted-host --output-file=requirements/semgrep.txt --strip-extras requirements/semgrep.in\n"
    "#\n"
)
body = lock_text.split("\n", 6)[-1] if lock_text.startswith("#\n# This file is autogenerated") else lock_text
if not body.startswith("annotated-types==") and "\nannotated-types==" in lock_text:
    body = lock_text[lock_text.index("annotated-types==") :]
lock_path.write_text(header + body, encoding="utf-8")
PY
  rm -rf "$tmp"
}

for name in "${LOCKS[@]}"; do
  echo "==> requirements/$name.txt"
  # Relative paths keep the generated header portable; Dependabot reads the flags from that header.
  if [[ "$name" == semgrep ]]; then
    rewrite_semgrep_overrides
  else
    compile_lock "$name" "requirements/$name.in"
  fi
done

echo "==> consistency check"
"$PYTHON" -I scripts/check_locks.py
echo "Lock files regenerated. Review the diff, then commit requirements/*.in and requirements/*.txt together."
