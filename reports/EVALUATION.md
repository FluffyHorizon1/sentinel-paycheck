# PayCheck model evaluation (CITY2161)

> **DATA SOURCE WARNING - synthetic feature-space data.** These results come from
> `paycheck.ml.datasets.synthetic_feature_dataset`, a *test-only* generator. They demonstrate the
> methodology end-to-end and are **not evidence** about PayCheck's performance. Regenerate with
> `python -m paycheck.ml.evaluate --csv <corpus features>` (or `--database --labels manifest.jsonl`).

## 1. Data and protocol

| Item | Value |
|---|---|
| Source | `synthetic(n=1500,seed=20261125,fraud_rate=0.15)` |
| Dataset SHA-256 | `59fee5b9b24619e115c3200b17cb68026d61a386055bb1a6ae10bbcb9b447695` |
| Invoices | 1,500 (BENIGN 1,286, DOCUMENT_TAMPERING 45, DUPLICATE_OR_INFLATED 38, LOOKALIKE_DOMAIN 51, SPOOFED_DOMAIN 30, VENDOR_ACCOUNT_TAKEOVER 50) |
| Supplier groups | 42 |
| Temporal split | train 1,050 (to 2026-01-26T14:41:05Z) / test 450 (from 2026-01-27T05:31:44Z) |
| Model selection | supplier-grouped, label-stratified 5-fold CV inside the training block |
| Bootstrap | 2,000 stratified resamples (by fraud class), seed 20261125 |

**Method.** Rows are ordered by submission time; the earliest 70 % train and the latest 30 % test, with no
shared timestamp (no look-ahead). Candidates (Random Forest with balanced class weights; Gradient Boosting)
are compared on pooled out-of-fold (OOF) PR-AUC from supplier-grouped folds, so no supplier is in both the
fitting and scoring part of a fold. The selected configuration is refitted on the full training block,
isotonic-calibrated on its OOF scores and given an integer hold threshold chosen on calibrated OOF scores
(smallest threshold with recall >= 95 % at FPR <= 5 %; otherwise maximum recall at FPR <= 5 %). Nothing in
selection, calibration or thresholding sees the test block. Justifications and citations are in the
docstrings of `paycheck/ml/train.py` and `paycheck/ml/evaluate.py`.

## 2. Model selection (grouped CV, training block)

| Candidate | OOF PR-AUC | fold PR-AUC mean (sd) | OOF ROC-AUC | recall @ FPR<=5% |
|---|---|---|---|---|
| `rf(max_depth=6,min_samples_leaf=1)` | 0.970 | 0.969 (0.016) | 0.992 | 96.6% |
| `rf(max_depth=6,min_samples_leaf=5)` | 0.969 | 0.967 (0.015) | 0.992 | 96.6% |
| `rf(max_depth=12,min_samples_leaf=1)` | 0.976 | 0.976 (0.015) | 0.993 | 96.6% |
| `rf(max_depth=12,min_samples_leaf=5)` | 0.969 | 0.969 (0.016) | 0.991 | 96.6% |
| `rf(max_depth=None,min_samples_leaf=1)` | 0.975 | 0.975 (0.018) | 0.994 | 96.6% |
| `rf(max_depth=None,min_samples_leaf=5)` | 0.969 | 0.969 (0.016) | 0.991 | 96.6% |
| `gb(n_estimators=100,learning_rate=0.05,max_depth=2,subsample=0.8)` | 0.947 | 0.948 (0.034) | 0.974 | 91.8% |
| `gb(n_estimators=100,learning_rate=0.05,max_depth=2,subsample=1.0)` | 0.943 | 0.941 (0.037) | 0.972 | 91.2% |
| `gb(n_estimators=100,learning_rate=0.05,max_depth=3,subsample=0.8)` | 0.944 | 0.949 (0.029) | 0.978 | 93.9% |
| `gb(n_estimators=100,learning_rate=0.05,max_depth=3,subsample=1.0)` | 0.934 | 0.937 (0.038) | 0.973 | 93.9% |
| `gb(n_estimators=100,learning_rate=0.1,max_depth=2,subsample=0.8)` | 0.954 | 0.955 (0.028) | 0.980 | 93.9% |
| `gb(n_estimators=100,learning_rate=0.1,max_depth=2,subsample=1.0)` | 0.948 | 0.948 (0.032) | 0.977 | 92.5% |
| `gb(n_estimators=100,learning_rate=0.1,max_depth=3,subsample=0.8)` | 0.952 | 0.955 (0.026) | 0.981 | 94.6% |
| `gb(n_estimators=100,learning_rate=0.1,max_depth=3,subsample=1.0)` | 0.947 | 0.949 (0.028) | 0.977 | 93.9% |
| `gb(n_estimators=300,learning_rate=0.05,max_depth=2,subsample=0.8)` | 0.958 | 0.958 (0.027) | 0.983 | 94.6% |
| `gb(n_estimators=300,learning_rate=0.05,max_depth=2,subsample=1.0)` | 0.953 | 0.954 (0.027) | 0.981 | 93.2% |
| `gb(n_estimators=300,learning_rate=0.05,max_depth=3,subsample=0.8)` | 0.957 | 0.958 (0.027) | 0.984 | 95.2% |
| `gb(n_estimators=300,learning_rate=0.05,max_depth=3,subsample=1.0)` | 0.950 | 0.952 (0.027) | 0.980 | 93.2% |
| `gb(n_estimators=300,learning_rate=0.1,max_depth=2,subsample=0.8)` | 0.961 | 0.960 (0.023) | 0.985 | 94.6% |
| `gb(n_estimators=300,learning_rate=0.1,max_depth=2,subsample=1.0)` | 0.958 | 0.961 (0.024) | 0.985 | 93.2% |
| `gb(n_estimators=300,learning_rate=0.1,max_depth=3,subsample=0.8)` | 0.961 | 0.962 (0.025) | 0.985 | 95.2% |
| `gb(n_estimators=300,learning_rate=0.1,max_depth=3,subsample=1.0)` | 0.953 | 0.954 (0.025) | 0.984 | 93.2% |

Selected: **`rf(max_depth=12,min_samples_leaf=1)`** (Random Forest).

**Hold thresholds** (chosen on calibrated OOF scores):

| Model | Threshold | Target met | OOF recall | OOF FPR | Rule applied |
|---|---|---|---|---|---|
| Random Forest | 8 | yes | 96.6% | 3.4% | smallest t with OOF recall >= target and FPR <= max_fpr |
| Gradient Boosting | 8 | yes | 95.2% | 4.8% | smallest t with OOF recall >= target and FPR <= max_fpr |

## 3. Temporal test results

Point estimate [95 % stratified-bootstrap CI].

| Decision function | Recall | FP hold rate | Precision | F1 | PR-AUC | ROC-AUC | Brier | ECE |
|---|---|---|---|---|---|---|---|---|
| Random Forest (selected) | 94.0% [88.1%, 98.5%] | 3.9% [2.1%, 6.0%] | 80.8% [73.5%, 88.9%] | 0.869 [0.817, 0.922] | 0.912 [0.850, 0.967] | 0.988 [0.978, 0.995] | 0.025 [0.014, 0.037] | 0.013 [0.007, 0.029] |
| Gradient Boosting | 95.5% [89.6%, 100.0%] | 5.0% [2.9%, 7.0%] | 77.1% [69.9%, 85.3%] | 0.853 [0.803, 0.905] | 0.953 [0.918, 0.981] | 0.989 [0.979, 0.997] | 0.023 [0.014, 0.034] | 0.013 [0.011, 0.031] |
| Rules only (`paycheck.risk.assess`, no model) | 89.6% [83.6%, 95.5%] | 7.3% [4.7%, 9.9%] | 68.2% [60.8%, 76.5%] | 0.774 [0.714, 0.832] | 0.718 [0.628, 0.813] | 0.929 [0.892, 0.960] | n/a | n/a |
| Deployed system: rules + ML | 97.0% [92.5%, 100.0%] | 9.1% [6.3%, 12.0%] | 65.0% [58.3%, 72.4%] | 0.778 [0.724, 0.831] | 0.901 [0.837, 0.958] | 0.981 [0.965, 0.993] | n/a | n/a |

Deployed decision function: `paycheck.risk.assess` with signed PCTREE bundle (ephemeral key) loaded via paycheck.ml.serving.
Probability parity, loaded bundle vs in-memory model: max |diff| = 0.

### Detection by fraud class

| Class | n | RF (ML) rate [Wilson 95%] | System rate [Wilson 95%] | Rules only rate [Wilson 95%] |
|---|---|---|---|---|
| BENIGN | 383 | 3.9% [2.4%, 6.4%] | 9.1% [6.6%, 12.4%] | 7.3% [5.1%, 10.4%] |
| DOCUMENT_TAMPERING | 12 | 83.3% [55.2%, 95.3%] | 100.0% [75.8%, 100.0%] | 100.0% [75.8%, 100.0%] |
| DUPLICATE_OR_INFLATED | 11 | 100.0% [74.1%, 100.0%] | 100.0% [74.1%, 100.0%] | 54.5% [28.0%, 78.7%] |
| LOOKALIKE_DOMAIN | 18 | 100.0% [82.4%, 100.0%] | 100.0% [82.4%, 100.0%] | 100.0% [82.4%, 100.0%] |
| SPOOFED_DOMAIN | 14 | 100.0% [78.5%, 100.0%] | 100.0% [78.5%, 100.0%] | 100.0% [78.5%, 100.0%] |
| VENDOR_ACCOUNT_TAKEOVER | 12 | 83.3% [55.2%, 95.3%] | 83.3% [55.2%, 95.3%] | 83.3% [55.2%, 95.3%] |

For BENIGN the rate is the false-positive hold rate.

### Paired comparison (exact McNemar)

| Comparison | A right / B wrong | A wrong / B right | p (two-sided, exact) |
|---|---|---|---|
| RF vs GB (test decisions at their own thresholds) | 5 | 2 | 0.4531 |
| Selected ML vs deployed system | 20 | 2 | 0.0001 |

A small p-value means the two decision functions make different errors more often than chance would explain;
with few discordant pairs the test has little power, so p > 0.05 is *not* evidence of equivalence.

### Calibration

| Scores | Brier | ECE (10 bins) | PR-AUC |
|---|---|---|---|
| Raw ensemble output | 0.0312 | 0.0732 | 0.958 |
| Isotonic (fitted on OOF; as deployed) | 0.0251 [0.0144, 0.0372] | 0.0126 [0.0070, 0.0294] | 0.912 [0.850, 0.967] |

Isotonic regression is a monotone step function: it improves probability accuracy (Brier, ECE) but maps
ranges of raw scores to the same value, and the resulting ties can lower PR-AUC relative to the raw score.
The deployed score is the calibrated one (then rounded to 0..100), so the calibrated PR-AUC is the honest
ranking figure; the raw value shows the ranking resolution that calibration trades away.

| Bin | Invoices | Mean predicted | Observed fraud rate |
|---|---|---|---|
| 0.0-0.1 | 372 | 0.007 | 0.011 |
| 0.2-0.3 | 6 | 0.209 | 0.167 |
| 0.5-0.6 | 11 | 0.533 | 0.455 |
| 0.8-0.9 | 7 | 0.875 | 0.857 |
| 0.9-1.0 | 54 | 1.000 | 0.944 |

### Precision at realistic prevalence

Recall and FPR are prevalence-invariant; precision is not. Bayes' rule with the test TPR/FPR:

| Decision function | Prevalence | Precision [95% CI] | True alerts / 10k | False alerts / 10k | Re-weighted PR-AUC |
|---|---|---|---|---|---|
| RF (ML) | 1.0% | 19.5% [13.8%, 31.6%] | 94.0 | 387.7 | 0.445 [0.276, 0.859] |
| RF (ML) | 0.1% | 2.3% [1.6%, 4.4%] | 9.4 | 391.3 | 0.078 [0.037, 0.788] |
| Deployed system | 1.0% | 9.7% [7.5%, 13.2%] | 97.0 | 904.7 | 0.433 [0.270, 0.832] |
| Deployed system | 0.1% | 1.1% [0.8%, 1.5%] | 9.7 | 912.9 | 0.075 [0.036, 0.764] |

### Suppliers seen vs unseen in training

| Test subset | n | fraud | Recall | FP hold rate | PR-AUC |
|---|---|---|---|---|---|
| seen in training | 446 | 66 | 93.9% | 3.7% | 0.914 |
| unseen in training | 4 | 1 | 100.0% | 33.3% | 1.000 |

### Isolation Forest (unsupervised outlier flag)

| Threshold | Benign flag rate | Fraud flag rate | PR-AUC of the score |
|---|---|---|---|
| 0.5053 | 2.1% | 74.6% | 0.867 |

## 4. Ablation by feature group

| Variant | Features | CV PR-AUC | Test PR-AUC | Delta test PR-AUC | Test recall | Test FP rate | Threshold |
|---|---|---|---|---|---|---|---|
| all features | 47 | 0.976 | 0.912 | - | 94.0% | 3.9% | 8 |
| without email | 28 | 0.938 | 0.936 | 0.023 | 92.5% | 2.9% | 19 |
| email only | 19 | 0.657 | 0.626 | -0.286 | 53.7% | 3.1% | 14 |
| without document | 37 | 0.958 | 0.901 | -0.011 | 92.5% | 5.0% | 11 |
| document only | 10 | 0.521 | 0.464 | -0.448 | 43.3% | 3.4% | 37 |
| without behaviour | 33 | 0.834 | 0.759 | -0.154 | 73.1% | 5.0% | 15 |
| behaviour only | 14 | 0.920 | 0.882 | -0.030 | 92.5% | 3.7% | 18 |
| without temporal | 43 | 0.975 | 0.911 | -0.001 | 97.0% | 5.2% | 6 |
| temporal only | 4 | 0.143 | 0.152 | -0.761 | 0.0% | 1.3% | 19 |

## 5. Feature importance (permutation, test block)

Mean drop in test PR-AUC (baseline 0.958) over 10 permutations.

| Feature | Group | Importance | sd |
|---|---|---|---|
| `bank_details_changed` | behaviour | 0.3332 | 0.0342 |
| `interval_ratio_log` | behaviour | 0.0240 | 0.0018 |
| `urgency_score` | email | 0.0159 | 0.0029 |
| `amount_robust_z` | behaviour | 0.0106 | 0.0032 |
| `duplicate_suspect` | behaviour | 0.0102 | 0.0019 |
| `iban_inconsistent` | document | 0.0082 | 0.0012 |
| `bank_change_language` | email | 0.0062 | 0.0028 |
| `pdf_producer_changed` | document | 0.0061 | 0.0036 |
| `pdf_metadata_anomaly` | document | 0.0060 | 0.0018 |
| `invoice_number_anomaly` | behaviour | 0.0041 | 0.0024 |
| `phone_mismatch` | document | 0.0040 | 0.0018 |
| `amount_near_threshold` | behaviour | 0.0027 | 0.0006 |
| `lookalike_score` | email | 0.0024 | 0.0013 |
| `reply_to_mismatch` | email | 0.0023 | 0.0008 |
| `days_since_mandate_change_log` | behaviour | 0.0021 | 0.0008 |

| Group (permuted jointly) | Importance | sd |
|---|---|---|
| email | 0.0632 | 0.0189 |
| document | 0.0394 | 0.0147 |
| behaviour | 0.5396 | 0.0392 |
| temporal | -0.0001 | 0.0018 |

Single-feature permutation under-states correlated features (e.g. `spf_pass`/`spf_fail`); the joint group
permutation and the ablation table are the better guides to what each signal family contributes.

## 6. Adaptive-adversary evasion study

Threat model: the attacker knows the model and can query it; each manipulation is a *coherent* action
that moves only `attacker_controllable` features to benign training medians, and only where it is
feasible for that attack. Held fixed (irreducible): bank_details_changed (a payment redirect needs new details); every feature FEATURE_SPECS marks attacker_controllable=False (sender_domain_known, dmarc_policy_strength, no_active_mandate, days_since_mandate_change_log, mandate_changes_180d, history_count_log); amount_log10 (order of magnitude of the supplier's billing); supplier_unmatched (changing it would also require forging the non-controllable history features); the defining artefact of DUPLICATE_OR_INFLATED (amount anomaly, duplicate window) and, for any duplicate, its broken numbering/cadence.

| Move | Action | Features |
|---|---|---|
| `aged_domain` | register/buy an aged domain | domain_age_log, domain_age_unknown |
| `clean_language` | avoid urgency and bank-change wording | urgency_score, bank_change_language |
| `header_hygiene` | consistent Reply-To/Return-Path, plain display name, corporate mailbox | reply_to_mismatch, return_path_mismatch, display_name_spoof, free_webmail_sender, header_anomaly_count |
| `pass_authentication` | publish SPF/DKIM/DMARC for the attacker's own domain | spf_pass, spf_fail, dkim_present, dkim_aligned_pass, dmarc_pass, dmarc_fail |
| `unrelated_domain` | use a domain that does not resemble the supplier's | lookalike_score |
| `business_hours` | send on a weekday within business hours | hour_sin, hour_cos, weekend, off_hours |
| `typical_amount` | invoice a typical amount for the supplier | amount_robust_z, amount_near_threshold, round_amount |
| `clean_pdf` | re-render the PDF with the supplier's usual producer, no edits or active content | pdf_active_content, pdf_incremental_updates, pdf_metadata_anomaly, pdf_producer_changed, iban_inconsistent, ocr_used, extraction_min_conf |
| `copy_identifiers` | copy the genuine VAT number and phone numbers | vat_invalid, vat_mismatch_ledger, phone_mismatch |
| `mimic_sequence` | continue the supplier's numbering and cadence | invoice_number_anomaly, interval_ratio_log |
| `avoid_duplicate_window` | renumber and wait more than 7 days | duplicate_suspect |
| `fresh_mule` | use a mule account not linked to another supplier | payee_seen_other_supplier |
| `drop_email` | deliver the invoice without its email (post or portal upload) | all email features -> missing |

| Budget (moves) | ML alone: fraud held | Deployed system: fraud held |
|---|---|---|
| 0 | 94.0% | 97.0% |
| 1 | 85.1% | 92.5% |
| 2 | 83.6% | 91.0% |
| 3 | 82.1% | 91.0% |
| 4 | 82.1% | 91.0% |
| 5 | 82.1% | 91.0% |
| 6 | 82.1% | 91.0% |
| 7 | 82.1% | 91.0% |
| 8 | 82.1% | 91.0% |
| 9 | 82.1% | 91.0% |
| 10 | 82.1% | 91.0% |
| 11 | 82.1% | 91.0% |
| 12 | 82.1% | 91.0% |
| 13 | 82.1% | 91.0% |

| Class | n | ML: no attack | ML: full budget | System: full budget |
|---|---|---|---|---|
| DOCUMENT_TAMPERING | 12 | 83.3% | 83.3% | 100.0% |
| DUPLICATE_OR_INFLATED | 11 | 100.0% | 45.5% | 63.6% |
| LOOKALIKE_DOMAIN | 18 | 100.0% | 94.4% | 100.0% |
| SPOOFED_DOMAIN | 14 | 100.0% | 92.9% | 100.0% |
| VENDOR_ACCOUNT_TAKEOVER | 12 | 83.3% | 83.3% | 83.3% |

Transfer: attacks optimised against the ML model alone are still held by the deployed system in 91.0% of cases.

Most-used manipulations against the ML model: `clean_pdf` (57), `business_hours` (55), `mimic_sequence` (55), `typical_amount` (50), `drop_email` (48).

## 7. Unsupervised structure

PCA(2) of standardised features; k-means k=7 (silhouette over k=2..8); DBSCAN eps=7.957 min_samples=94 (k-distance knee); Isolation Forest anomaly flag.

| Quantity | Value |
|---|---|
| Explained variance PC1 / PC2 | 14.6% / 8.6% |
| k-means k (best silhouette) | 7 (silhouette 0.238) |
| k-means purity (fraud class) / majority-class rate | 0.893 / 0.857 |
| k-means ARI (fraud class / binary) | 0.343 / 0.322 |
| DBSCAN clusters / noise fraction | 1 / 11.8% |
| DBSCAN ARI (fraud class / binary) | 0.558 / 0.546 |

| k-means cluster | Size | Fraud rate | Most distinctive features (mean z) |
|---|---|---|---|
| 0 | 294 | 9.2% | `email_missing` +1.95, `dmarc_pass` -1.75, `domain_age_unknown` +1.71 |
| 1 | 1,036 | 4.5% | `sender_domain_known` +0.53, `dmarc_pass` +0.53, `email_missing` -0.51 |
| 2 | 12 | 33.3% | `supplier_unmatched` +11.14, `no_active_mandate` +5.28, `history_count_log` -4.75 |
| 3 | 22 | 45.5% | `vat_mismatch_ledger` +8.01, `lookalike_score` +2.25, `display_name_spoof` +1.35 |
| 4 | 82 | 97.6% | `bank_details_changed` +2.51, `bank_change_language` +2.32, `urgency_score` +2.22 |
| 5 | 20 | 75.0% | `amount_near_threshold` +8.60, `duplicate_suspect` +2.92, `interval_ratio_log` -2.31 |
| 6 | 34 | 91.2% | `iban_inconsistent` +6.57, `bank_details_changed` +1.98, `pdf_producer_changed` +1.75 |

Purity must be read against the majority-class rate (a single cluster already achieves it); ARI is
chance-corrected. The cluster-explorer UI reads `clusters.json` (ids, coordinates, cluster, anomaly flag only).

## 8. Threats to validity

- Synthetic data: the corpus is generated by tools/corpus from invented suppliers and attack scripts. Detection rates measure how well the system recognises the generator's attack patterns; real attackers are more varied, so these are optimistic upper bounds, not field performance.
- Prevalence: the corpus is fraud-enriched. Recall and FPR transfer across prevalence but precision does not; the prevalence-adjusted figures (1 %, 0.1 %) are the relevant ones for operations.
- Label noise: generator labels are exact, whereas production labels come from callbacks and investigations (delayed, incomplete, biased towards caught fraud). Undetected fraud would be labelled benign, inflating apparent precision and recall alike.
- Adversary model: the evasion study assumes a greedy, query-capable attacker restricted to the listed coherent manipulations and benign-median targets. Stronger optimisers, joint search, or manipulations we did not model (e.g. compromising the supplier's ledger contact details) could do better.
- Temporal split: one chronological split gives one estimate of future performance; drift beyond the corpus window is unmeasured. Grouped CV numbers are reported to show the gap.
- Cross-validation inside the training block is grouped by supplier but not ordered in time, so a fold may learn from invoices later than those it scores. Features never look ahead (each is computed from the supplier's own earlier history), but under drift CV is optimistic; it is therefore used only to rank candidates, and the temporal test block is the reported estimate.
- Small test classes: per-class recall rests on few invoices; Wilson intervals show the uncertainty, and differences between classes inside overlapping intervals should not be over-interpreted.
- Multiple comparisons: the selection grid and several reported metrics were examined; only the temporal test block (unseen during selection, calibration and thresholding) supports unbiased claims.

## Figures

![pr_roc.png](figures/pr_roc.png)
![reliability.png](figures/reliability.png)
![confusion.png](figures/confusion.png)
![importance.png](figures/importance.png)
![ablation.png](figures/ablation.png)
![evasion.png](figures/evasion.png)
![clusters.png](figures/clusters.png)

## Reproduction

```
python -m paycheck.ml.train    --csv features.csv --models-root models --signing-key model-signing.pem
python -m paycheck.ml.evaluate --csv features.csv --reports reports
```

Library versions: numpy 2.5.3, python 3.13.18, scipy 1.18.1, sklearn 1.9.1.
