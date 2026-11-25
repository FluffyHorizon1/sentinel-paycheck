# PayCheck model evaluation (CITY2161)

## 1. Data and protocol

| Item | Value |
|---|---|
| Source | `csv:features.csv` |
| Dataset SHA-256 | `44815d1efaf7f762cab53eb1a32886a0935e9fba3c810eb9bf56dfd49ab1686d` |
| Invoices | 1,000 (BENIGN 850, DOCUMENT_TAMPERING 30, DUPLICATE_OR_INFLATED 30, LOOKALIKE_DOMAIN 30, SPOOFED_DOMAIN 30, VENDOR_ACCOUNT_TAKEOVER 30) |
| Supplier groups | 42 |
| Temporal split | train 700 (to 2026-04-28T13:54:13Z) / test 300 (from 2026-04-29T11:05:13Z) |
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
| `rf(max_depth=6,min_samples_leaf=1)` | 0.977 | 0.975 (0.018) | 0.994 | 95.9% |
| `rf(max_depth=6,min_samples_leaf=5)` | 0.971 | 0.971 (0.022) | 0.992 | 94.9% |
| `rf(max_depth=12,min_samples_leaf=1)` | 0.979 | 0.981 (0.016) | 0.995 | 95.9% |
| `rf(max_depth=12,min_samples_leaf=5)` | 0.972 | 0.973 (0.022) | 0.993 | 95.9% |
| `rf(max_depth=None,min_samples_leaf=1)` | 0.979 | 0.981 (0.016) | 0.995 | 95.9% |
| `rf(max_depth=None,min_samples_leaf=5)` | 0.972 | 0.973 (0.022) | 0.993 | 95.9% |
| `gb(n_estimators=100,learning_rate=0.05,max_depth=2,subsample=0.8)` | 0.966 | 0.975 (0.032) | 0.995 | 98.0% |
| `gb(n_estimators=100,learning_rate=0.05,max_depth=2,subsample=1.0)` | 0.968 | 0.975 (0.032) | 0.995 | 96.9% |
| `gb(n_estimators=100,learning_rate=0.05,max_depth=3,subsample=0.8)` | 0.960 | 0.964 (0.054) | 0.994 | 98.0% |
| `gb(n_estimators=100,learning_rate=0.05,max_depth=3,subsample=1.0)` | 0.971 | 0.978 (0.026) | 0.995 | 99.0% |
| `gb(n_estimators=100,learning_rate=0.1,max_depth=2,subsample=0.8)` | 0.966 | 0.976 (0.028) | 0.995 | 98.0% |
| `gb(n_estimators=100,learning_rate=0.1,max_depth=2,subsample=1.0)` | 0.966 | 0.973 (0.032) | 0.994 | 98.0% |
| `gb(n_estimators=100,learning_rate=0.1,max_depth=3,subsample=0.8)` | 0.967 | 0.979 (0.030) | 0.995 | 98.0% |
| `gb(n_estimators=100,learning_rate=0.1,max_depth=3,subsample=1.0)` | 0.970 | 0.978 (0.034) | 0.995 | 99.0% |
| `gb(n_estimators=300,learning_rate=0.05,max_depth=2,subsample=0.8)` | 0.967 | 0.976 (0.023) | 0.994 | 98.0% |
| `gb(n_estimators=300,learning_rate=0.05,max_depth=2,subsample=1.0)` | 0.965 | 0.973 (0.031) | 0.994 | 98.0% |
| `gb(n_estimators=300,learning_rate=0.05,max_depth=3,subsample=0.8)` | 0.967 | 0.977 (0.029) | 0.995 | 98.0% |
| `gb(n_estimators=300,learning_rate=0.05,max_depth=3,subsample=1.0)` | 0.966 | 0.977 (0.035) | 0.994 | 99.0% |
| `gb(n_estimators=300,learning_rate=0.1,max_depth=2,subsample=0.8)` | 0.959 | 0.969 (0.024) | 0.993 | 98.0% |
| `gb(n_estimators=300,learning_rate=0.1,max_depth=2,subsample=1.0)` | 0.960 | 0.968 (0.029) | 0.993 | 98.0% |
| `gb(n_estimators=300,learning_rate=0.1,max_depth=3,subsample=0.8)` | 0.966 | 0.975 (0.021) | 0.994 | 98.0% |
| `gb(n_estimators=300,learning_rate=0.1,max_depth=3,subsample=1.0)` | 0.961 | 0.978 (0.035) | 0.994 | 99.0% |

Selected: **`rf(max_depth=6,min_samples_leaf=1)`** (Random Forest).

**Hold thresholds** (chosen on calibrated OOF scores):

| Model | Threshold | Target met | OOF recall | OOF FPR | Rule applied |
|---|---|---|---|---|---|
| Random Forest | 7 | yes | 95.9% | 2.8% | smallest t with OOF recall >= target and FPR <= max_fpr |
| Gradient Boosting | 4 | yes | 99.0% | 3.8% | smallest t with OOF recall >= target and FPR <= max_fpr |

## 3. Temporal test results

Point estimate [95 % stratified-bootstrap CI].

| Decision function | Recall | FP hold rate | Precision | F1 | PR-AUC | ROC-AUC | Brier | ECE |
|---|---|---|---|---|---|---|---|---|
| Random Forest (selected) | 92.3% [86.5%, 98.1%] | 1.6% [0.4%, 3.2%] | 92.3% [85.5%, 98.0%] | 0.923 [0.876, 0.970] | 0.970 [0.947, 0.989] | 0.993 [0.987, 0.998] | 0.023 [0.013, 0.034] | 0.024 [0.014, 0.036] |
| Gradient Boosting | 96.2% [90.4%, 100.0%] | 3.2% [1.2%, 5.6%] | 86.2% [78.5%, 94.3%] | 0.909 [0.855, 0.954] | 0.969 [0.931, 0.996] | 0.988 [0.966, 0.999] | 0.023 [0.012, 0.037] | 0.012 [0.004, 0.031] |
| Rules only (`paycheck.risk.assess`, no model) | 84.6% [80.8%, 90.4%] | 2.4% [0.8%, 4.4%] | 88.0% [80.0%, 95.7%] | 0.863 [0.816, 0.911] | 0.859 [0.823, 0.904] | 0.920 [0.899, 0.949] | n/a | n/a |
| Deployed system: rules + ML | 92.3% [86.5%, 98.1%] | 2.4% [0.8%, 4.4%] | 88.9% [81.0%, 96.1%] | 0.906 [0.852, 0.952] | 0.966 [0.943, 0.985] | 0.992 [0.986, 0.997] | n/a | n/a |

Deployed decision function: `paycheck.risk.assess` with signed PCTREE bundle (ephemeral key) loaded via paycheck.ml.serving.
Probability parity, loaded bundle vs in-memory model: max |diff| = 0.

### Detection by fraud class

| Class | n | RF (ML) rate [Wilson 95%] | System rate [Wilson 95%] | Rules only rate [Wilson 95%] |
|---|---|---|---|---|
| BENIGN | 248 | 1.6% [0.6%, 4.1%] | 2.4% [1.1%, 5.2%] | 2.4% [1.1%, 5.2%] |
| DOCUMENT_TAMPERING | 10 | 100.0% [72.2%, 100.0%] | 100.0% [72.2%, 100.0%] | 100.0% [72.2%, 100.0%] |
| DUPLICATE_OR_INFLATED | 10 | 60.0% [31.3%, 83.2%] | 60.0% [31.3%, 83.2%] | 20.0% [5.7%, 51.0%] |
| LOOKALIKE_DOMAIN | 10 | 100.0% [72.2%, 100.0%] | 100.0% [72.2%, 100.0%] | 100.0% [72.2%, 100.0%] |
| SPOOFED_DOMAIN | 14 | 100.0% [78.5%, 100.0%] | 100.0% [78.5%, 100.0%] | 100.0% [78.5%, 100.0%] |
| VENDOR_ACCOUNT_TAKEOVER | 8 | 100.0% [67.6%, 100.0%] | 100.0% [67.6%, 100.0%] | 100.0% [67.6%, 100.0%] |

For BENIGN the rate is the false-positive hold rate.

### Paired comparison (exact McNemar)

| Comparison | A right / B wrong | A wrong / B right | p (two-sided, exact) |
|---|---|---|---|
| RF vs GB (test decisions at their own thresholds) | 5 | 3 | 0.7266 |
| Selected ML vs deployed system | 2 | 0 | 0.5000 |

A small p-value means the two decision functions make different errors more often than chance would explain;
with few discordant pairs the test has little power, so p > 0.05 is *not* evidence of equivalence.

### Calibration

| Scores | Brier | ECE (10 bins) | PR-AUC |
|---|---|---|---|
| Raw ensemble output | 0.0266 | 0.0737 | 0.979 |
| Isotonic (fitted on OOF; as deployed) | 0.0232 [0.0131, 0.0337] | 0.0239 [0.0138, 0.0362] | 0.970 [0.947, 0.989] |

Isotonic regression is a monotone step function: it improves probability accuracy (Brier, ECE) but maps
ranges of raw scores to the same value, and the resulting ties can lower PR-AUC relative to the raw score.
The deployed score is the calibrated one (then rounded to 0..100), so the calibrated PR-AUC is the honest
ranking figure; the raw value shows the ranking resolution that calibration trades away.

| Bin | Invoices | Mean predicted | Observed fraud rate |
|---|---|---|---|
| 0.0-0.1 | 248 | 0.005 | 0.016 |
| 0.2-0.3 | 4 | 0.200 | 0.500 |
| 0.4-0.5 | 1 | 0.429 | 1.000 |
| 0.5-0.6 | 1 | 0.500 | 1.000 |
| 0.6-0.7 | 1 | 0.667 | 1.000 |
| 0.7-0.8 | 2 | 0.751 | 0.000 |
| 0.8-0.9 | 2 | 0.864 | 1.000 |
| 0.9-1.0 | 41 | 1.000 | 1.000 |

### Precision at realistic prevalence

Recall and FPR are prevalence-invariant; precision is not. Bayes' rule with the test TPR/FPR:

| Decision function | Prevalence | Precision [95% CI] | True alerts / 10k | False alerts / 10k | Re-weighted PR-AUC |
|---|---|---|---|---|---|
| RF (ML) | 1.0% | 36.6% [22.1%, 70.7%] | 92.3 | 159.7 | 0.879 [0.827, 0.947] |
| RF (ML) | 0.1% | 5.4% [2.7%, 19.3%] | 9.2 | 161.1 | 0.835 [0.778, 0.927] |
| Deployed system | 1.0% | 27.8% [17.1%, 54.1%] | 92.3 | 239.5 | 0.866 [0.815, 0.926] |
| Deployed system | 0.1% | 3.7% [2.0%, 10.5%] | 9.2 | 241.7 | 0.832 [0.775, 0.895] |

### Suppliers seen vs unseen in training

| Test subset | n | fraud | Recall | FP hold rate | PR-AUC |
|---|---|---|---|---|---|
| seen in training | 300 | 52 | 92.3% | 1.6% | 0.970 |

### Isolation Forest (unsupervised outlier flag)

| Threshold | Benign flag rate | Fraud flag rate | PR-AUC of the score |
|---|---|---|---|
| 0.6132 | 0.4% | 59.6% | 0.891 |

## 4. Ablation by feature group

| Variant | Features | CV PR-AUC | Test PR-AUC | Delta test PR-AUC | Test recall | Test FP rate | Threshold |
|---|---|---|---|---|---|---|---|
| all features | 49 | 0.977 | 0.970 | - | 92.3% | 1.6% | 7 |
| without email | 30 | 0.966 | 0.967 | -0.003 | 94.2% | 3.2% | 18 |
| email only | 19 | 0.767 | 0.726 | -0.244 | 59.6% | 0.0% | 22 |
| without document | 37 | 0.959 | 0.946 | -0.024 | 94.2% | 2.4% | 8 |
| document only | 12 | 0.744 | 0.715 | -0.254 | 67.3% | 0.8% | 6 |
| without behaviour | 35 | 0.897 | 0.868 | -0.102 | 82.7% | 2.8% | 6 |
| behaviour only | 14 | 0.937 | 0.950 | -0.019 | 94.2% | 2.4% | 12 |
| without temporal | 45 | 0.977 | 0.951 | -0.018 | 94.2% | 2.0% | 9 |
| temporal only | 4 | 0.289 | 0.283 | -0.687 | 15.4% | 2.8% | 21 |

## 5. Feature importance (permutation, test block)

Mean drop in test PR-AUC (baseline 0.979) over 10 permutations.

| Feature | Group | Importance | sd |
|---|---|---|---|
| `bank_details_changed` | behaviour | 0.0357 | 0.0144 |
| `duplicate_suspect` | behaviour | 0.0241 | 0.0055 |
| `amount_robust_z` | behaviour | 0.0159 | 0.0010 |
| `pdf_producer_changed` | document | 0.0142 | 0.0088 |
| `urgency_score` | email | 0.0112 | 0.0030 |
| `interval_ratio_log` | behaviour | 0.0068 | 0.0016 |
| `amount_log10` | behaviour | 0.0057 | 0.0008 |
| `history_count_log` | behaviour | 0.0032 | 0.0015 |
| `invoice_number_anomaly` | behaviour | 0.0031 | 0.0021 |
| `round_amount` | behaviour | 0.0024 | 0.0001 |
| `hour_cos` | temporal | 0.0023 | 0.0018 |
| `bank_change_language` | email | 0.0015 | 0.0035 |
| `pdf_incremental_updates` | document | 0.0015 | 0.0008 |
| `pdf_visual_mismatch` | document | 0.0012 | 0.0007 |
| `reply_to_mismatch` | email | 0.0009 | 0.0003 |

| Group (permuted jointly) | Importance | sd |
|---|---|---|
| email | 0.0608 | 0.0105 |
| document | 0.0377 | 0.0082 |
| behaviour | 0.4183 | 0.0591 |
| temporal | 0.0019 | 0.0037 |

Single-feature permutation under-states correlated features (e.g. `spf_pass`/`spf_fail`); the joint group
permutation and the ablation table are the better guides to what each signal family contributes.

## 6. Adaptive-adversary evasion study

Threat model: the attacker knows the model and can query it; each manipulation is a *coherent* action
that moves only `attacker_controllable` features to benign training medians, and only where it is
feasible for that attack. Held fixed (irreducible): bank_details_changed (a payment redirect needs new details; printing valid details to clear bank_details_invalid makes a redirect show as a bank change); every feature FEATURE_SPECS marks attacker_controllable=False (dmarc_policy_strength, sender_domain_known, no_active_mandate, days_since_mandate_change_log, mandate_changes_180d, history_count_log); amount_log10 (order of magnitude of the supplier's billing); supplier_unmatched (changing it would also require forging the non-controllable history features); the defining artefact of DUPLICATE_OR_INFLATED (amount anomaly, duplicate window) and, for any duplicate, its broken numbering/cadence; the direction of risk: a move never pushes a feature in the risk-increasing direction of its FeatureSpec.risk_polarity (targets are benign medians, snapped to 0/1 for binary features).

| Move | Action | Features |
|---|---|---|
| `aged_domain` | register/buy an aged domain | domain_age_log, domain_age_unknown |
| `clean_language` | avoid urgency and bank-change wording | urgency_score, bank_change_language |
| `header_hygiene` | consistent Reply-To/Return-Path, plain display name, corporate mailbox | reply_to_mismatch, return_path_mismatch, display_name_spoof, free_webmail_sender, header_anomaly_count |
| `pass_authentication` | publish SPF/DKIM/DMARC for the attacker's own domain | spf_pass, spf_fail, dkim_present, dkim_aligned_pass, dmarc_pass, dmarc_fail |
| `unrelated_domain` | use a domain that does not resemble the supplier's | lookalike_score |
| `business_hours` | send on a weekday within business hours | hour_sin, hour_cos, weekend, off_hours |
| `typical_amount` | invoice a typical amount for the supplier | amount_robust_z, amount_near_threshold, round_amount |
| `clean_pdf` | re-render the PDF with the supplier's usual producer: no edits, active content or hidden text | pdf_active_content, pdf_incremental_updates, pdf_metadata_anomaly, pdf_producer_changed, iban_inconsistent, ocr_used, extraction_min_conf, pdf_visual_mismatch |
| `copy_identifiers` | copy the genuine VAT number and phone numbers | vat_invalid, vat_mismatch_ledger, phone_mismatch |
| `mimic_sequence` | continue the supplier's numbering and cadence | invoice_number_anomaly, interval_ratio_log |
| `avoid_duplicate_window` | renumber and resubmit outside the duplicate window | duplicate_suspect |
| `fresh_mule` | use a mule account not linked to another supplier | payee_seen_other_supplier |
| `drop_email` | deliver the invoice without its email (post or portal upload) | all email features -> missing |
| `valid_bank_details` | print valid bank details (for a redirect the new account then shows as a bank change) | bank_details_invalid |

| Budget (moves) | ML alone: fraud held | Deployed system: fraud held |
|---|---|---|
| 0 | 92.3% | 92.3% |
| 1 | 78.8% | 90.4% |
| 2 | 67.3% | 88.5% |
| 3 | 50.0% | 88.5% |
| 4 | 28.8% | 88.5% |
| 5 | 19.2% | 88.5% |
| 6 | 15.4% | 88.5% |
| 7 | 15.4% | 88.5% |
| 8 | 15.4% | 88.5% |
| 9 | 15.4% | 88.5% |
| 10 | 15.4% | 88.5% |
| 11 | 15.4% | 88.5% |
| 12 | 15.4% | 88.5% |
| 13 | 15.4% | 88.5% |
| 14 | 15.4% | 88.5% |

| Class | n | ML: no attack | ML: full budget | System: full budget |
|---|---|---|---|---|
| DOCUMENT_TAMPERING | 10 | 100.0% | 10.0% | 100.0% |
| DUPLICATE_OR_INFLATED | 10 | 60.0% | 40.0% | 40.0% |
| LOOKALIKE_DOMAIN | 10 | 100.0% | 20.0% | 100.0% |
| SPOOFED_DOMAIN | 14 | 100.0% | 7.1% | 100.0% |
| VENDOR_ACCOUNT_TAKEOVER | 8 | 100.0% | 0.0% | 100.0% |

Transfer: attacks optimised against the ML model alone are still held by the deployed system in 88.5% of cases.

Most-used manipulations against the ML model: `clean_pdf` (34), `mimic_sequence` (33), `drop_email` (32), `business_hours` (21), `avoid_duplicate_window` (20).

## 7. Unsupervised structure

PCA(2) of standardised features; k-means k=6 (silhouette over k=2..8); DBSCAN eps=10.613 min_samples=98 (k-distance knee); Isolation Forest anomaly flag.

| Quantity | Value |
|---|---|
| Explained variance PC1 / PC2 | 16.5% / 12.1% |
| k-means k (best silhouette) | 6 (silhouette 0.483) |
| k-means purity (fraud class) / majority-class rate | 0.929 / 0.850 |
| k-means ARI (fraud class / binary) | 0.580 / 0.536 |
| DBSCAN clusters / noise fraction | 1 / 5.8% |
| DBSCAN ARI (fraud class / binary) | 0.431 / 0.406 |

| k-means cluster | Size | Fraud rate | Most distinctive features (mean z) |
|---|---|---|---|
| 0 | 26 | 100.0% | `lookalike_score` +5.66, `display_name_spoof` +5.56, `bank_change_language` +2.86 |
| 1 | 827 | 5.1% | `sender_domain_known` +0.35, `domain_age_log` +0.33, `dkim_present` +0.32 |
| 2 | 80 | 18.8% | `domain_age_unknown` +3.39, `email_missing` +3.39, `dkim_present` -3.09 |
| 3 | 35 | 100.0% | `pdf_visual_mismatch` +3.84, `pdf_incremental_updates` +3.71, `pdf_producer_changed` +2.63 |
| 4 | 7 | 100.0% | `vat_mismatch_ledger` +11.91, `vat_invalid` +11.91, `lookalike_score` +3.26 |
| 5 | 25 | 100.0% | `dmarc_fail` +5.59, `reply_to_mismatch` +5.43, `spf_fail` +3.64 |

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
