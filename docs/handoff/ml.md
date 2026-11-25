# Handoff: feature engineering, model training and evaluation (CITY2161)

Owner scope: `paycheck/features/**`, `paycheck/ml/{datasets,train,evaluate,unsupervised,report}.py`,
`tests/features/**`, `tests/ml/**`, `reports/**`. Everything here builds on the shared contracts
(`paycheck/contracts.py`, `paycheck/banking.py`, `paycheck/interfaces.py`) without modifying them, and on
the serving owner's `paycheck/ml/export.py`, `paycheck/ml/serving.py` and `paycheck/risk/` (used read-only).

## 1. Public API

| Symbol | Purpose |
|---|---|
| `paycheck.features.build_features(*, provenance, extraction, history, context) -> FeatureVector` | Implements `interfaces.BuildFeatures`. Pure and deterministic: no wall clock, I/O or randomness; every value finite. Raises `ValueError` if `context.submitted_at` is naive. |
| `paycheck.features.feature_dict(...) -> dict[str, float]` | Same values as a name-to-value mapping in `FEATURE_NAMES` order. |
| `paycheck.features.describe_feature(name, value) -> str` | Operator-facing, PII-free sentence. It sees only the name and value, gives amounts as order-of-magnitude bands, clamps out-of-range input. `KeyError` for an unknown name, `ValueError` for a non-finite value. |
| `paycheck.features.history` | Pure helpers: `robust_scale`, `amount_robust_z`, `interval_ratio_log`, `invoice_number_shape`, `invoice_number_anomaly`, `duplicate_suspect`, `normalise_producer`, `producer_changed`, `as_utc`. |
| `paycheck.ml.datasets.FeatureDataset` | Validated, read-only dataset: `X` float64 `[n, 47]`, `y` int8, `fraud_class`, `groups` (supplier), `timestamps` (UTC `datetime64[us]`), `ids`, `meta`. Includes `to_csv` / `from_csv` (bit-exact round trip), `from_records`, `from_database(conn, labels)`, `subset`, `time_order`, and `sha256()` (content hash that ignores row order). |
| `paycheck.ml.datasets.DatasetRecord`, `labels_from_manifest(path)` | Replay-tool input; `manifest.jsonl` mapped to `{document_sha256: FraudClass}`, with validation. |
| `paycheck.ml.datasets.synthetic_feature_dataset(n, seed)` | **Test-only** feature-space generator. Its output is never evidence about fraud. |
| `paycheck.ml.train.train_pipeline(ds, TrainConfig()) -> TrainingResult` | Runs the whole protocol (section 3). `TrainConfig.quick()` gives the tiny grids used in tests. |
| `paycheck.ml.train.export_model_bundle(result, models_root, *, signing_key, model_id=None)` | The only call to `paycheck.ml.export.export_bundle` (signature as fixed by the serving owner). |
| `paycheck.ml.train.load_signing_key(path)` | Delegates to the exporter's hardened loader. The passphrase comes from env `PAYCHECK_MODEL_KEY_PASSPHRASE`, never from argv. |
| `paycheck.ml.evaluate.ml_score(p)` | Probability to integer 0..100, **identical to the risk engine's `round(100*p)` (half to even)**. Holds iff `ml_score(p) >= hold_threshold`. |
| `paycheck.ml.evaluate.evaluate_pipeline(ds, TrainConfig(), EvaluationConfig())` | Trains, then runs every analysis in section 3. Returns an `Evaluation` (report dict, curves, results). |
| `paycheck.ml.unsupervised.run_unsupervised(ds, seed=, anomaly=)` | Standardise, PCA(2), k-means (silhouette) and DBSCAN (k-distance knee), then purity/ARI and explorer points. |
| `paycheck.ml.report.write_reports(evaluation, out_dir)` | Writes `evaluation.json`, `EVALUATION.md`, `training.json`, `clusters.json`, `feature_importance.json` and `figures/*.png`. |

## 2. Feature definitions (schema `fs-1`, order fixed by `FEATURE_SPECS`)

The normative text is the docstring table in `paycheck/features/builder.py`. Amounts are integer pence and
`priors = history.prior_invoices`. Every "with < 3 priors" rule counts priors that carry the relevant
field.

**Email.** If `provenance is None`, then `email_missing = 1`, `domain_age_unknown = 1`, and every other email
feature is 0.

| Feature | Definition |
|---|---|
| spf_pass / spf_fail | `spf.result == pass` / `spf.result in {fail, softfail}` |
| dkim_present | `len(dkim) > 0` |
| dkim_aligned_pass | `dmarc.dkim_aligned` |
| dmarc_pass / dmarc_fail | `dmarc.result == pass` / `== fail` |
| dmarc_policy_strength | `w(policy) * clamp(pct,0,100)/100`, where w: none or missing = 0, quarantine = 0.5, reject = 1. `record_found=False` counts as missing. |
| sender_domain_known | `matched_supplier_id is not None and == history.supplier_id` |
| lookalike_score | `lookalike.score`, else 0 |
| domain_age_log / domain_age_unknown | `log1p(clamp(age_days, 0, 36500))`, else 0 / unknown flag. A negative age counts as 0 (brand new). |
| reply_to_mismatch, return_path_mismatch, free_webmail_sender, bank_change_language | header flags |
| display_name_spoof | `display_name_spoof or display_name_contains_address` |
| header_anomaly_count | `clamp(anomaly_count, 0, 5)` |
| urgency_score | `headers.urgency_score` (0..1) |

**Document.**

| Feature | Definition |
|---|---|
| pdf_active_content | `triage.active_content`. Raster images have no triage and score 0. |
| pdf_incremental_updates | `clamp(incremental_updates, 0, 5)` |
| pdf_producer_changed | Producer present, `known_pdf_producers` non-empty, and the producer *family* is not known. `normalise_producer` strips the (R)/(C)/TM signs before NFKC, then applies NFKC and case-fold, drops zero-width characters, bracketed notes and URLs, drops every token containing a digit (versions, years, `m116`), drops release and legal-entity words, then sorts the unique tokens. So `LibreOffice 7.5` and `7.6` are the same family, while Word and Excel are not. |
| pdf_metadata_anomaly | `Mod - Creation > 1 day` or `Mod < Creation` or `Creation > submitted + 1 day` or **`Mod > submitted + 1 day`**. The last clause is my extension, which matches the "or in the future" wording in FEATURE_SPECS. Offset-less PDF dates are read as UTC. |
| ocr_used | `extraction.ocr_used` |
| extraction_min_conf | min confidence over the SORT_CODE/ACCOUNT_NUMBER/IBAN fields present; 0 if none |
| iban_inconsistent / vat_invalid | `iban_consistent is False` / `vat_checksum_valid is False` |
| vat_mismatch_ledger | Invoice VAT and ledger VAT are both present and differ after `normalise_vat_number` (branch suffix dropped). |
| phone_mismatch | Printed numbers (`phone_numbers` plus the PHONE field) and ledger numbers are both non-empty, and none match after E.164 normalisation. |

**Behaviour.**

| Feature | Definition |
|---|---|
| bank_details_changed | The payee is non-empty, an active mandate with a usable account key exists, and `not payee.same_account_as(mandate)`. A GB IBAN equals its embedded sort code and account. |
| no_active_mandate | No mandate, or a mandate without a usable account key. These two features are mutually exclusive. |
| days_since_mandate_change_log | `log1p(clamp(days since active_mandate_since, 0, 36500))`, else `log1p(3650)` |
| mandate_changes_180d | `clamp(n, 0, 5)` |
| payee_seen_other_supplier | ledger flag |
| amount_robust_z | `(amount - median)/max(1.4826*MAD, 5%*abs(median), 100p)` clipped to ±10; 0 with < 3 priors or no amount. The floor applies whenever it exceeds the MAD term, so MAD = 0 is handled. |
| amount_log10 | `log10(pounds + 1)`; 0 if no amount. The amount is read only from `[0-9]{1,15}`. |
| amount_near_threshold | `0.9 T <= amount < T` (integer arithmetic); 0 if `T <= 0` |
| round_amount | `amount > 0 and amount % 10000 == 0` |
| interval_ratio_log | `log((days since latest prior + 1)/(median gap between sorted priors + 1))`; 0 with < 3 priors |
| invoice_number_anomaly | Needs ≥ 3 numbered priors. *Skeleton*: canonical number with each ASCII digit run replaced by `#`. *Key*: tuple of the digit-run integers. Flags if the skeleton is not one of the most frequent prior skeletons, or the key is ≤ the largest prior key of that skeleton (repeat or regression), or (leading runs equal) the last run jumps by more than `max(100, 20 × median step)`. A change in a leading run restarts the series, so a year rollover is not flagged. Leading zeros are irrelevant. Non-ASCII digits change the skeleton and are flagged. |
| duplicate_suspect | The same canonical number (NFKC, no format characters or whitespace, case-folded) is among the priors, **or** a prior has the same amount with `0 <= submitted - prior.submitted <= 7 days` |
| history_count_log | `log1p(len(priors))` |
| supplier_unmatched | `history.supplier_id is None` |

**Temporal.** Times use `ZoneInfo(context.local_timezone)` with `h = hour + minute/60`. Features:
`hour_sin = sin(2πh/24)`, `hour_cos = cos(2πh/24)`, `weekend` (Saturday or Sunday), and `off_hours = not (7 <= h < 19)`.

## 3. Methodology (justification and citations are in the module docstrings)

1. **Temporal hold-out.** The earliest 70 % by `submitted_at` trains and the latest 30 % tests. Rows sharing the boundary instant go to the test side, so `max(train) < min(test)` holds strictly.
2. **Selection by supplier-grouped CV inside the training block.** This is a `StratifiedGroupKFold`, i.e. a GroupKFold that also balances the fraud rate across folds. All candidates use the same folds (a paired comparison), and pooled out-of-fold PR-AUC is the criterion (Saito & Rehmsmeier 2015; Forman & Scholz 2010). Ties within 0.005 go to recall at FPR ≤ 5 %, then to the simpler model. CV only ranks candidates: folds are not time-ordered, so the temporal block is the reported estimate.
3. **Candidates.** RF (balanced class weights; `max_depth` ∈ {6, 12, None} × `min_samples_leaf` ∈ {1, 5}; 300 trees) and GB (`n_estimators` ∈ {100, 300} × `lr` ∈ {0.05, 0.1} × `depth` ∈ {2, 3} × `subsample` ∈ {0.8, 1.0}).
4. **Calibration.** Isotonic regression on the pooled out-of-fold scores of the chosen configuration, applied to the model refitted on the whole training block (Niculescu-Mizil & Caruana 2005). The breakpoints are exported as PCTREE `cal` lines and applied with `numpy.interp` semantics.
5. **Hold threshold.** The smallest integer `t` whose calibrated OOF recall is ≥ 0.95 at FPR ≤ 0.05. If none exists, the trade-off table is logged and stored, and the max-recall `t` with FPR ≤ 0.05 is used.
6. **Isolation Forest.** Fitted on benign training rows only. Its threshold is the 99th percentile of OOF benign anomaly scores (each row is scored by a forest that never saw its supplier).
7. **Evaluation**, on the temporal block, of RF, GB, rules-only and the **deployed `paycheck.risk.assess` with the real signed bundle**:
   - recall overall and per class (Wilson and stratified-bootstrap CIs), FP hold rate, precision, F1, PR-AUC, ROC-AUC, Brier, ECE with a reliability diagram, and confusion matrices;
   - 2,000 bootstrap resamples, stratified by fraud class;
   - exact McNemar tests (RF vs GB; ML vs system);
   - ablation without each feature group and with each group alone;
   - permutation importance, per feature and per jointly-permuted group;
   - precision and alerts per 10k at 1 % and 0.1 % prevalence, plus benign-reweighted PR-AUC;
   - seen vs unseen suppliers;
   - the adaptive-adversary study (below);
   - the unsupervised analysis.
8. **Adversary model** (Biggio & Roli 2018). The attacker has query access. Thirteen coherent moves each set only `attacker_controllable` features to benign training medians, and only where feasible:
   - authentication can be passed only for the attacker's own domain;
   - email moves need an email, and `drop_email` turns the invoice into a paper or portal submission;
   - `bank_details_changed`, all non-controllable features, `amount_log10` and `supplier_unmatched` are irreducible;
   - DUPLICATE_OR_INFLATED cannot clean its amount or duplicate signature;
   - a duplicate cannot mimic a normal sequence.

   The attack is greedy, and adaptive against each decision function separately. A transfer figure (attacks optimised against the ML model, replayed against the system) is also reported. `_validate_moves` makes illegal moves a hard error.
9. **Determinism.** Every estimator, splitter and bootstrap is seeded, and RF uses `n_jobs=1`. `training` in the manifest records the dataset SHA-256, the library versions and the protocol configuration. Identical seeds give identical reports, which is tested.

## 4. How to run

```bash
pytest tests/features tests/ml                       # 364 tests, 30-90 s on 2 shared CPUs (DB test needs PostgreSQL)
python -m paycheck.ml.export keygen --out model-signing.pem        # serving owner's tool (mode 0600)
python -m paycheck.ml.train    --csv features.csv --models-root models --signing-key model-signing.pem
python -m paycheck.ml.evaluate --csv features.csv --reports reports          # add --quick for small grids
PAYCHECK_DATABASE_URL=... python -m paycheck.ml.evaluate --database --labels data/corpus/manifest.jsonl
python -m paycheck.ml.evaluate --synthetic 1500 --reports /tmp/demo          # TEST-ONLY data
```

**CSV interchange.** For the replay tool, the header is `id,submitted_at,supplier,label,fraud_class,<47 FEATURE_NAMES>`:
- `submitted_at` is ISO 8601 with an offset;
- `label` is 0/1 and must agree with `fraud_class`;
- values are finite.

The easiest producer is `FeatureDataset.from_records([DatasetRecord(id, submitted_at, supplier_key, fraud_class, build_features(...)), ...]).to_csv(path)`, with `SupplierHistory` built strictly before `submitted_at`.

**Database mode.** It reads `invoice.current_assessment_id -> assessment_feature` and joins labels on `stored_file.sha256`. The DSN comes only from the env variable named by `--dsn-env`, never from argv.

**Outputs for other owners:**
- `reports/feature_importance.json` holds `{feature, group, importance}` for `ModelCardView.feature_importances`.
- `reports/clusters.json` holds `{method, explained_variance, points: [{id, x, y, cluster, dbscan_cluster, anomaly}], ...}` for `ClusterExplorerView`. The API adds `band` by joining `id` (the invoice `public_id` in DB mode) to `invoice.risk_band`.
- Manifest `metrics` (16 entries) and `training` (about 28 entries) are printable `str -> str` and pass `serving.validate_metadata`.

## 5. Smoke-test results (this checkout, 2026-11-25)

- `pytest tests/features tests/ml`: **364 passed**. This includes the PostgreSQL integration test of `from_database` against the real schema and triggers (a superseded assessment is correctly ignored) and the export → signed bundle → `load_model_bundle` round trip.
- `ruff check`, `bandit -q -r` and `mypy` are clean on every file I own.
- Reports are byte-for-byte reproducible: two runs with the same data and seed produced 12 identical files (JSON, Markdown, PNG). No wall-clock timestamps are written.
- Property tests (Hypothesis) check finiteness, documented ranges, determinism and invariance to prior order.
- The CLI demo `python -m paycheck.ml.evaluate --synthetic 1500` (full grids, 2,000 resamples, about 5 minutes) wrote `reports/`. The **numbers are synthetic, and EVALUATION.md is bannered as such**:
  - the loaded bundle's probabilities equal the in-memory calibrated model exactly (max |Δ| = 0);
  - the real `paycheck.risk.assess` was evaluated, rules-only and rules + ML;
  - the remaining figures are in `reports/EVALUATION.md` (summary below).

Demo-run summary. The data is synthetic: 1,500 invoices, temporal test block of 450 with 67 frauds.

| Item | Result |
|---|---|
| Selected model | `rf(max_depth=12, min_samples_leaf=1)`; hold threshold **8**, target met (OOF recall 96.6 % at FPR 3.4 %) |
| RF on the test block | Recall 94.0 % [88.1, 98.5], FP hold rate 3.9 % [2.1, 6.0], PR-AUC 0.912 [0.850, 0.967], ROC-AUC 0.988, Brier 0.025, ECE 0.013 (raw: ECE 0.073, PR-AUC 0.958; see the isotonic-ties note) |
| RF vs GB | GB PR-AUC 0.953. Exact McNemar on decisions: 5 vs 2 discordant, p = 0.45, so no evidence of a difference. |
| Deployed `assess` (real engine, real signed bundle) | Rules only: recall 89.6 %, FP 7.3 %. Rules + ML: recall **97.0 %** [92.5, 100], FP hold rate **9.1 %** [6.3, 12.0]. McNemar ML vs system: the system is wrong on 20 invoices the ML gets right (mostly benign invoices held by rules) and right on 2 that the ML misses; p = 0.0001. |
| At 1 % prevalence | ML precision 19.5 % (388 false holds per 10k invoices); system 9.7 % (905 per 10k). Most rule-driven benign holds are policy-mandated callbacks (genuine bank changes, no mandate, duplicates) rather than model errors. |
| Adaptive attacker, full budget | ML alone 94.0 % → 82.1 % held; system 97.0 % → **91.0 %**; ML-optimised attacks replayed on the system: 91.0 % held. |
| Ablation | Behaviour features dominate: without them test PR-AUC is 0.759, behaviour alone 0.882, and joint permutation importance is 0.54. Temporal features add ~0. |
| Isolation Forest | Flags 2.1 % of benign and 74.6 % of fraud. |
| Unsupervised | k-means k = 7 (purity 0.89 vs a 0.86 majority rate; ARI 0.34). DBSCAN finds one dense benign core plus 11.8 % noise (ARI 0.56): fraud lives in low-density regions. |

## 6. Limitations and threats to validity

- **Synthetic data.** All current numbers come from the test-only generator. Regenerate on the corpus at integration. Even corpus numbers measure recognition of the generator's attack scripts, so they are upper bounds.
- **Prevalence.** The corpus is fraud-enriched, so precision must be read at 1 % or 0.1 % (reported).
- **Label noise.** Real labels come late, are incomplete, and are biased towards caught fraud.
- **Adversary model.** The attacker is greedy and limited to median targets and the listed moves. Stronger optimisers or unmodelled actions (e.g. compromising ledger contacts) could do better.
- **One temporal split.** Grouped CV is not time-ordered. The test classes are small (see the Wilson intervals).
- **Isotonic calibration** lowers PR-AUC through ties. Raw and calibrated PR-AUC are both reported, and the calibrated figure is the honest number for the deployed score. Isotonic needs plenty of calibration data (about 1,000 OOF rows here).
- **Weekly fixed-fee suppliers.** Same amount every 7 days triggers `duplicate_suspect` by definition, and R8 holds on it (section 7, item 2).

## 7. Requested contract changes and integration notes

1. **Security: an unusable payee evades R1.** Printed bank details that fail normalisation (e.g. a 5-digit sort code) make the payee empty, so `bank_details_changed = 0` by definition and R1 cannot fire (`test_unparseable_payee_is_not_reported_as_changed` documents this). Request one of:
   - an fs-2 feature `payee_unusable` (bank fields present but no canonical account key) with a hold rule; or
   - a workflow-level hold when `extraction.bank_details().is_empty()` and a mandate exists.
2. **R8 false positives (serving owner).** A weekly supplier billing a fixed fee is held every week. Suggest either holding only on invoice-number duplicates, or (fs-2) bounding the amount window by `min(7 days, 0.5 × median interval)`.
3. **`contracts.ExtractionResult.amount_pence()` robustness.** `str.isdigit()` accepts characters such as superscript two, for which `int()` raises `ValueError`. Suggest `re.fullmatch(r"[0-9]{1,15}", value)`. The feature builder already uses its own strict parser.
4. **`InvoiceContext.submitted_at`.** Add a validator requiring a timezone-aware value. The builder raises on naive values, because a naive value would be read in the host's zone.
5. **`DmarcOutcome.policy`.** Please confirm it is the *effective* policy for the From domain (`sp=` for subdomains). The feature uses it verbatim.
6. **Score mapping.** `ml_score` mirrors `paycheck.risk.engine` (`round`, half to even). Isotonic outputs such as 0.125 hit exact halves, so any change to the engine's expression must change `ml_score` too. `tests/ml/test_ml_evaluate.py::test_ml_score_agrees_with_the_deployed_engine` guards this.
7. **FEATURE_SPECS wording (optional).**
   - `pdf_metadata_anomaly`: mention the future-ModDate clause.
   - `vat_mismatch_ledger`: "both present and different".
   - `days_since_mandate_change_log`: "3650 days if unknown".
8. **Repository hygiene.** Hypothesis writes a `.hypothesis/` cache in the working directory, like `.pytest_cache`. Suggest adding it to `.gitignore`.
9. **Corpus replay owner.** Build `SupplierHistory` strictly before `submitted_at`. Store raw producer strings in `known_pdf_producers`, because normalisation happens in the builder. Export with `FeatureDataset.to_csv`.
