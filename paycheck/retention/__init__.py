"""Retention schedule: :func:`~paycheck.retention.service.run_retention` (application role) and
:func:`~paycheck.retention.service.purge_rejected_mandates` (owner role); CLI in :mod:`paycheck.retention.cli`."""

from paycheck.retention.service import RetentionReport, purge_rejected_mandates, run_retention

__all__ = ["RetentionReport", "purge_rejected_mandates", "run_retention"]
