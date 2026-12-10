"""Root-key retirement (issue #45): ``paycheck rekey plan|run|check``.

See :mod:`paycheck.rekey.service` for the design and docs/OPERATIONS.md section 3.3 for the runbook.
"""

from paycheck.rekey.service import (
    CheckReport,
    CleanupReport,
    Inventory,
    RekeyRefused,
    RunReport,
    check,
    cleanup,
    inventory,
    retirement_ring,
    run,
)

__all__ = [
    "CheckReport", "CleanupReport", "Inventory", "RekeyRefused", "RunReport",
    "check", "cleanup", "inventory", "retirement_ring", "run",
]
