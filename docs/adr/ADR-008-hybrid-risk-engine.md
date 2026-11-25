# ADR-008: Hybrid risk engine — monotone rule floors combined with a calibrated model

* **Status:** Accepted
* **Date recorded:** 2026-11-25
* **Deciders:** Team Sentinel (CITY2165; CITY2161)
* **Related:** ADR-007, ADR-009; threats T01–T03, T09, T40, T42; controls C02, C04, C07, C53, C54, C56; results in
  [`reports/EVALUATION.md`](../../reports/EVALUATION.md)

## Context

Mandate fraud has a few signatures that are known, explainable and must never be missed (a changed bank account, a
lookalike domain, DMARC failure for a known supplier, an account already used by another supplier), and a long tail of
weaker behavioural signals (unusual amounts, timing, document anomalies) that no hand-written rule captures well. The
adversary is adaptive (ADV9) and knows the features. Training data is synthetic (the corpus in `data/corpus`), so the
model's estimates are less trustworthy than the rules. A finance team needs reasons it can act on, and false holds
cost time (target < 5 %).

## Decision

`paycheck/risk/engine.py:assess` is a pure function of the feature vector (schema `fs-2`, 49 features) and the
verified model:

* **Hard rules** R1–R13 (`paycheck/risk/rules.py`), each with a floor, a hold flag and an acknowledgement flag:
  R1 bank details changed (60, hold, ack), R2 no mandate on file (50, hold), R3 DMARC fail from a known sender (85,
  hold, ack), R4 lookalike domain (90, hold, ack), R5 active PDF content (70, hold), R6 IBAN inconsistent with the sort
  code (85, hold, ack), R7 account used by another supplier (95, hold, ack), R8 duplicate (70, hold, ack), R9 low
  extraction confidence (40, ack only), R10 supplier unmatched (80, hold), R11 VAT number invalid (60, hold), R12 bank
  details invalid (70, hold, ack), R13 text layer differs from the rendered page (85, hold, ack).
* **Calibrated model:** a tree ensemble selected by supplier-grouped cross-validation on PR-AUC, calibrated by
  isotonic regression on out-of-fold scores, with its hold threshold chosen on out-of-fold data as the smallest `t`
  with recall ≥ 0.95 and false-positive rate ≤ 0.05 and recorded in the signed manifest (`paycheck/ml/train.py`);
  `ml_score = round(100 × p)`.
* **Anomaly detector:** an Isolation Forest fitted on benign rows only; an outlier adds a floor of 40 and a reason but
  never holds by itself.
* **Combination:** `score = max(rule floors, ml_score, anomaly floor)`; `hold = any(rule.hold) or ml_score ≥
  threshold`; acknowledgement is required for every acknowledgement rule hit and for `ML_HIGH_RISK` when
  `ml_score ≥ 85`. Bands: LOW 0–29, MEDIUM 30–59, HIGH 60–84, CRITICAL 85–100. Independently of the score, an invoice
  whose payee is a new (PROPOSED) mandate is always held (policy P-1, ADR-009).
* **Explanations:** rule reasons first (highest floor first), then model reasons from per-feature path contributions
  (Saabas), then the anomaly reason; the assessment stores `ml_score` and the threshold applied so an auditor can
  re-derive the hold from the stored row.
* **Without a verified model** the engine runs rules-only, explicitly (`scorer = "rules-only"`).

## Consequences

* Positive — **monotone safety (C53):** the model can raise a score but never lower a rule floor or cancel a rule
  hold, so evading the model does not evade the rules, and the mandatory call-back does not depend on either.
* Positive: every hold has at least one human-readable reason; the checker must acknowledge the serious ones (C56).
* Positive: a corrupted or rejected model degrades detection of the long tail, not the known signatures.
* Negative: rule floors cause holds that the model would not (for example every legitimate bank change); this is
  accepted, because those are exactly the payments that must be verified, and it bounds how far the false-hold rate
  can fall.
* Negative: an attack that triggers no rule and stays below the model's threshold is missed (T40 residual Low–Med);
  the evasion study and the detection figures are in [`reports/EVALUATION.md`](../../reports/EVALUATION.md).
* Negative: the model's estimates rest on synthetic data; re-training and re-evaluation on real, de-identified data
  are required before production use ([`THREAT_MODEL.md`](../THREAT_MODEL.md) §8).

## Alternatives considered

| Option | Why not |
|---|---|
| Rules only | transparent and robust, but blind to new patterns and to combinations of weak signals; kept as the fallback mode |
| Model only | learns combinations, but an adaptive adversary can steer it and its reasons are weaker; with synthetic training data it would also be the least trustworthy component deciding alone |
| Weighted sum of rule and model scores | not monotone: a low model probability could pull a rule-triggered invoice under the threshold, so an attacker who games the model would also defeat the rules |
| Model with the rules as input features | the same monotonicity problem, hidden inside the model |
| Human review of every invoice | maximal recall in theory, but alert fatigue and rubber-stamping (T42) are the documented failure mode of exactly this control |
