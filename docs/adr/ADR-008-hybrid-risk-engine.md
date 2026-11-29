# ADR-008: Hybrid risk engine — monotone rule floors combined with a calibrated model

* **Status:** Accepted (amended 2026-11-25 after the first and the second security review and 2026-11-26 after round 3; see the amendments at the end)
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

## Amendment 2026-11-25: security review F1–F9 (commit `fb6a7a9`)

* **Policy floor P-2 (F3).** Independently of the score, an invoice whose payee is an ACTIVE mandate that has never
  been paid is held too, with reason `UNPROVEN_MANDATE`, which the checker must acknowledge
  (`paycheck/ingest/analysis.py`). It catches mandates activated on the supplier page and ghost suppliers at their
  first payment; P-1 and P-2 holds need two independent call-backs (F4). What counts as "paid before" was
  tightened by the second review (next amendment).
* **Only a verified mandate counts (F1).** An ACTIVE mandate whose signed activation does not verify is treated as no
  mandate before scoring, so R2 and R1 fire instead of a silent match.
* **E-mail scope (F9).** Reason `DOCUMENT_NOT_IN_EMAIL` is added when an e-mail does not carry the uploaded document
  (ADR-010 amendment). The reason catalogue then had 46 codes (47 since the second review, below).
* The evaluation of the deployed engine on two synthetic corpora is reported in `README.md` (§Evaluation) and
  `reports/`.

## Amendment 2026-11-25: security review round 2 and stream B

* **"Paid before" only from provable payments (variant A, C71).** P-2 decided "never paid" from invoice states and
  batch rows the application role can fabricate. `paycheck/ledger/repository.py:mandate_paid_before` now accepts only
  a BATCHED historical import (owner-only, DB-9) or an item listed in a payment-batch manifest whose export-key
  signature verifies; at most `PAID_PROOF_CANDIDATES` (100) items are examined, beyond that the mandate is unproven
  (the fail-safe direction: more call-backs, never fewer).
* **A new reason, `DMARC_TEMPERROR`** (stream B, ADR-010 amendment): a transient `_dmarc` lookup failure is MEDIUM,
  at the time with no hold floor (superseded: round 3 holds a known sender, amendment of 2026-11-26 below). The
  catalogue had 47 codes after the second review (`paycheck/contracts.py:REASON_CATALOG`); round 3 added
  `CALLBACK_NUMBER_RECENTLY_CHANGED` (48).
* **Rules-only only on purpose (B7, C86).** "Without a verified model the engine runs rules-only" now holds only for
  deployments without a rollback allow-list outside production, or under the explicit break-glass setting; a strict
  deployment refuses to start (ADR-007 amendment). The rule floors and holds are unchanged either way (C53).
* **The engine's holds feed stricter call-back rules** (N3, N5; ADR-011): a P-1 or P-2 hold now needs two confirmers
  who are independent of the uploader, the supplier's creator, the number dialled and the payee's proposer, through a
  number someone else verified (two others since round 3); a DENIED call-back rejects a never-paid payee; and the first payment to a never-paid
  mandate waits `new_payee_cooling_off_hours` (24) at export (C85).

## Amendment 2026-11-26: security review round 3 — three policy floors beside the model

Round 3 added three holds. All three are **policy floors** in `paycheck/ingest/analysis.py:assess_invoice`, like P-1
and P-2: they are applied after the engine has scored, they can only add a hold or an acknowledgement, and they are
not model features — feature schema `fs-2`, its hash and the trained bundles are unchanged, so the model's own
metrics cannot move. Whether the floors change the hold counts on the evaluation corpora is settled by the
integrator's confirmation run (`README.md`, Evaluation), not asserted here. The reason catalogue has 48 codes.

* **`CALLBACK_NUMBER_RECENTLY_CHANGED`** (R3-1; ADR-011). A payee-changing invoice (P-1 or P-2) uploaded within
  `callback_number_change_window_days` (30) of any proposal, verification or retirement of the supplier's call-back
  numbers carries this critical reason, which the checker must acknowledge. It is re-derived at stage 2 and at
  export, so it does not depend on what the assessment stored.
* **DMARC temporary error from a known sender** (stream B, INFO). Rule R3 holds "DMARC fail + known sender", but the
  frozen feature `dmarc_fail` means "result == fail": a spoof from a supplier (sub)domain whose policy lookup failed
  was unauthenticated and not held. Such an invoice is now held for a call-back (`DMARC_TEMPERROR`). The earlier
  objection — a hold on every temperror holds every invoice during a resolver outage — is accepted as the price, and
  narrowed: only e-mailed invoices from senders the provenance match knows are held.
* **DMARC permanent error** (found at integration). A second mailbox added to a spoofed From makes DMARC end in
  `permerror`; provenance reports `DMARC_FAIL`, the feature does not, and R3 was stepped around. Such an invoice is
  held and `DMARC_FAIL` must be acknowledged.

Why floors and not features: a feature would need a new schema, new bundles and a new evaluation, and the model could
weigh it away; a floor cannot be lowered by the model (C53) and is tested as a rule
(`tests/workflow/test_review_round3.py`). **Not held by any hard rule, by decision:** mail from a supplier domain
that publishes no DMARC record (the result is `none`; DMARC cannot fail without a policy), and mail from an unknown
or unauthenticated sender that does not change who is paid — genuine suppliers send from third-party invoicing
domains, so a rule would hold ordinary traffic. Both are scored by the model, and a payee change is held regardless.
