#!/usr/bin/env python3
"""Fail the build when Python coverage drops under the recorded floors (#29).

``coverage report``'s ``fail_under`` compares one total. With branch measurement
on, that total mixes statements and branches, so a branch drop can hide a line
drop and the other way around. This check uses the two percentages coverage.py
writes into ``coverage json``:

* statements at or above 91 (the line floor; the suite was at 91.68 when the
  floor was added);
* branches at or above ``BRANCH_FLOOR``, a few points under the first measured
  branch total.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

LINE_FLOOR = 91.0
# First measured branch total on this suite was 83.99 (statement total 92.93). The floor sits
# a few points under that, so a small movement does not fail the build and a real drop does.
BRANCH_FLOOR = 80.0


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: check_coverage_floor.py coverage.json", file=sys.stderr)
        return 2
    totals = json.loads(Path(argv[1]).read_text(encoding="utf-8"))["totals"]
    line = float(totals["percent_statements_covered"])
    branch = float(totals["percent_branches_covered"])
    print(f"line coverage {line:.2f}% (floor {LINE_FLOOR:.0f})")
    print(f"branch coverage {branch:.2f}% (floor {BRANCH_FLOOR:.0f})")
    failed = False
    if line < LINE_FLOOR:
        print(f"line coverage {line:.2f}% is below {LINE_FLOOR:.0f}", file=sys.stderr)
        failed = True
    if branch < BRANCH_FLOOR:
        print(f"branch coverage {branch:.2f}% is below {BRANCH_FLOOR:.0f}", file=sys.stderr)
        failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
