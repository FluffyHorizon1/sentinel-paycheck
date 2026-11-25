#!/usr/bin/env bash
# Known-vulnerability audit of every hash-pinned lock with pip-audit (CI supply-chain job, `make audit-deps`).
#
#   scripts/audit-locks.sh [LOCK_NAME...]          (default: every requirements/*.txt lock)
#
# pip-audit runs with --require-hashes --disable-pip --strict: it audits exactly the pinned versions, without
# resolving anything, and fails if any entry cannot be audited. Reviewed exceptions come from
# requirements/audit-exceptions.txt, apply to one lock each, and turn into failures after their review-by date.
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PIP_AUDIT="${PIP_AUDIT:-$ROOT/.venv/bin/pip-audit}"
EXCEPTIONS="${PAYCHECK_AUDIT_EXCEPTIONS:-$ROOT/requirements/audit-exceptions.txt}"
[[ -x "$PIP_AUDIT" ]] || { echo "error: $PIP_AUDIT not found (run make install or set PIP_AUDIT)" >&2; exit 2; }

locks=("$@")
if [[ ${#locks[@]} -eq 0 ]]; then
  for path in "$ROOT"/requirements/*.txt; do
    name="$(basename "$path" .txt)"
    [[ "$name" == sdist-allowlist || "$name" == audit-exceptions ]] && continue
    locks+=("$name")
  done
fi

today="$(date -u +%F)"
status=0
for lock in "${locks[@]}"; do
  ignore=()
  accepted=0
  while read -r file vuln review _justification; do
    [[ -z "${file:-}" || "$file" == \#* || "$file" != "$lock.txt" ]] && continue
    if [[ "$review" < "$today" ]]; then
      echo "error: exception $vuln for $file expired on $review - re-review it or fix the dependency" >&2
      status=1
      continue
    fi
    ignore+=(--ignore-vuln "$vuln")
    accepted=$((accepted + 1))
  done < "$EXCEPTIONS"
  echo "== requirements/$lock.txt ($accepted reviewed exceptions)"
  "$PIP_AUDIT" --strict --require-hashes --disable-pip --progress-spinner off --desc \
    ${ignore[@]+"${ignore[@]}"} -r "$ROOT/requirements/$lock.txt" || status=1
done
exit "$status"
