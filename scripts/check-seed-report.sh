#!/usr/bin/env bash
# Checks the e2e seed's stdout report for credential markers without printing any of it (#115).
# Usage: check-seed-report.sh <report> <destination>
# Clean report: it is moved to <destination> (the uploaded test-results folder) and "pass" is printed.
# Any marker: the report is deleted, only the number of matching lines is printed, and the script exits 1.
set -euo pipefail

report="${1:?usage: check-seed-report.sh <report> <destination>}"
destination="${2:?usage: check-seed-report.sh <report> <destination>}"
pattern='password|totp_secret|BEGIN '

if [[ ! -f "$report" ]]; then
  echo "seed report guard: fail (report missing)" >&2
  exit 1
fi

if grep -E -i -q -- "$pattern" "$report"; then
  count="$(grep -E -i -c -- "$pattern" "$report" || true)"
  rm -f -- "$report"
  echo "seed report guard: fail ($count line(s) matched a credential marker; content not shown, report removed)" >&2
  exit 1
fi

mv -- "$report" "$destination"
echo "seed report guard: pass"
