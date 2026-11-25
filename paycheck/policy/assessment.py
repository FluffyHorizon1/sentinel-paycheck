"""Persisting risk assessments (each analysis or re-analysis creates a new one; the invoice points at the current).

What is stored, and why:

* ``risk_assessment`` - score, band, calibrated probability, the engine's exact integer ``ml_score`` and the hold
  threshold it applied (0003), anomaly score/flag, rule floor, hold decision, model id + manifest SHA-256, scorer
  and the feature-schema hash (a model can never be re-evaluated against a differently ordered vector);
* ``assessment_feature`` - every feature value and its Saabas contribution (the explanation shown to operators
  and the training/analytics data - docs/handoff/ml.md: datasets are read from here);
* ``assessment_reason`` / ``assessment_rule_hit`` - the PII-free reasons and fired hard rules;
* ``assessment_acknowledgement`` (0003) - exactly the codes the stage-2 approver must acknowledge (DB-10).

The approval statement binds ``assessment_id`` and the score, and ``approval_guard`` requires approvals to
reference the *current* assessment, so a re-scored invoice can never carry a sign-off given for an older score.
"""

from __future__ import annotations

import math
from datetime import datetime
from typing import Any

import psycopg

from paycheck.contracts import FEATURE_NAMES, FeatureVector, ReasonCode, RiskAssessment
from paycheck.db.repositories import execute, fetch_all, fetch_one
from paycheck.errors import IntegrityFailure

MAX_DETAIL = 500


def _finite(value: float | None) -> float | None:
    if value is None:
        return None
    number = float(value)
    return number if math.isfinite(number) else None


def persist_assessment(
    conn: psycopg.Connection[Any],
    *,
    invoice_id: int,
    features: FeatureVector,
    assessment: RiskAssessment,
    assessed_at: datetime,
) -> int:
    """Insert the assessment and all its child rows; returns ``assessment_id``."""
    row = fetch_one(
        conn,
        "INSERT INTO risk_assessment (invoice_id, score, band, ml_probability, anomaly_score, anomaly_flag, rule_floor, "
        "hold_required, model_id, model_sha256, scorer, feature_schema_hash, assessed_at, ml_score, "
        "hold_threshold_applied) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) "
        "RETURNING assessment_id",
        (invoice_id, assessment.score, assessment.band.value, assessment.ml_probability,
         _finite(assessment.anomaly_score), assessment.anomaly_flag, assessment.rule_floor, assessment.hold_required,
         assessment.model_id, assessment.model_sha256, assessment.scorer, features.schema_hash, assessed_at,
         assessment.ml_score, assessment.hold_threshold_applied),
    )
    if row is None:  # pragma: no cover
        raise IntegrityFailure(detail="risk assessment insert returned no row")
    assessment_id = int(row["assessment_id"])
    contributions = assessment.contributions
    with conn.cursor() as cur:
        cur.executemany(
            "INSERT INTO assessment_feature (assessment_id, feature_name, value, contribution) VALUES (%s, %s, %s, %s)",
            [(assessment_id, name, float(value), _finite(contributions.get(name)))
             for name, value in zip(FEATURE_NAMES, features.values, strict=True)],
        )
        seen: set[tuple[str, str]] = set()
        reason_rows: list[tuple[int, str, str, float, int, str | None]] = []
        for detail in assessment.reasons:
            key = (detail.code.value, detail.source)
            if key in seen:
                continue
            seen.add(key)
            reason_rows.append((assessment_id, detail.code.value, detail.source, _finite(detail.contribution) or 0.0,
                                len(reason_rows) + 1, (detail.detail or "")[:MAX_DETAIL] or None))
        if reason_rows:
            cur.executemany(
                "INSERT INTO assessment_reason (assessment_id, reason_code, source, contribution, rank, detail) "
                "VALUES (%s, %s, %s, %s, %s, %s)",
                reason_rows,
            )
        hits = {hit.rule_id: hit for hit in assessment.rule_hits}
        if hits:
            cur.executemany(
                "INSERT INTO assessment_rule_hit (assessment_id, rule_id, reason_code, floor, hold, "
                "acknowledgement_required) VALUES (%s, %s, %s, %s, %s, %s)",
                [(assessment_id, h.rule_id, h.reason.value, h.floor, h.hold, h.acknowledgement_required)
                 for h in hits.values()],
            )
        acknowledgements = sorted({code.value for code in assessment.acknowledgements_required})
        if acknowledgements:
            cur.executemany(
                "INSERT INTO assessment_acknowledgement (assessment_id, reason_code) VALUES (%s, %s)",
                [(assessment_id, code) for code in acknowledgements],
            )
    return assessment_id


def supersede_assessment(conn: psycopg.Connection[Any], assessment_id: int | None, *, at: datetime) -> None:
    if assessment_id is not None:
        execute(conn, "UPDATE risk_assessment SET superseded_at = %s WHERE assessment_id = %s AND superseded_at IS NULL",
                (at, assessment_id))


def required_acknowledgements(conn: psycopg.Connection[Any], assessment_id: int | None) -> list[ReasonCode]:
    if assessment_id is None:
        return []
    rows = fetch_all(conn, "SELECT reason_code FROM assessment_acknowledgement WHERE assessment_id = %s ORDER BY reason_code",
                     (assessment_id,))
    known = {code.value: code for code in ReasonCode}
    return [known[r["reason_code"]] for r in rows if r["reason_code"] in known]


def assessment_reason_codes(conn: psycopg.Connection[Any], assessment_id: int | None) -> set[str]:
    if assessment_id is None:
        return set()
    rows = fetch_all(conn, "SELECT DISTINCT reason_code FROM assessment_reason WHERE assessment_id = %s", (assessment_id,))
    return {str(r["reason_code"]) for r in rows}
