# Handoff: model serving, native scorer and risk engine

Owner: serving workstream. Scope: the signed PCTREE/1 format, the scikit-learn exporter, the pure-Python
scorer, the header-only C++17 scorer (CITY2160 hot path), bundle loading, explanations and the risk engine
(hard rules + ML). Normative format spec: `docs/specs/MODEL_FORMAT.md`, which now includes the stricter rules,
the loading order and the full C ABI. This document records what was built, what was verified
empirically, and what other owners need to change.

**Update for contract batch fs-2.** The schema now has 49 features, including `pdf_visual_mismatch` and
`bank_details_invalid`. Changes in my files:
* `explain.py` derives `POLARITY` and `BINARY_FEATURES` from `FeatureSpec.risk_polarity` and `.binary`.
* New rules R12_BANK_DETAILS_INVALID and R13_PDF_VISUAL_MISMATCH.
* `RiskAssessment.ml_score` and `.hold_threshold_applied` are populated.
* Rollback protection: `load_current_model` refuses manifests outside `settings.model_allowed_sha256`.
* `settings.prefer_native_scorer` is honoured, and `PAYCHECK_NATIVE_LIB` is documented.
* `MODEL_FORMAT.md` is now normative.

The native corpus uses its own three-feature schema, so it is independent of the feature count; it was
regenerated anyway and is unchanged. Both native builds were rebuilt and re-tested, and the benchmark was
re-run on 49-feature bundles.

## 0. Status at a glance

| Item | State |
|---|---|
| Python tests (`tests/ml_serving`, `tests/native`, `tests/risk`) | 322 pass (`python -m pytest tests/ml_serving tests/risk tests/native -q`, ~45 s on 2 shared vCPUs) |
| C++ tests (ctest: unit, unit with strtod fallback, C ABI, fuzz replay) | 4/4 pass with GCC 13, with GCC 13 + ASan/UBSan, and with clang 18 |
| Shared malformed corpus | 117 malformed + 11 valid inputs, rejected/accepted identically by both parsers |
| Differential parser fuzzing (Python vs C++) | 6,000 mutants: 553 accepted, 5,447 rejected, **0 disagreements**, accepted ones bit-identical |
| Fuzz replay under ASan/UBSan (+ float-cast-overflow, float-divide-by-zero) | 512,128 executions, no finding |
| sklearn ↔ Python ↔ native parity | RF and GB **bit-exact**; IsolationForest ≤ 1.1e-16 (one ulp; cause in §3); Python ↔ native bit-exact everywhere |
| Static analysis | `ruff check`, `bandit -q -r`, `mypy` clean on all owned Python; C++ warning-free under `-Werror` (GCC and clang) |
| Integration | `paycheck.ml.train.export_model_bundle` / `evaluate.build_system_scorers` export and load real bundles through this code: parity 0.0 vs. their in-memory model, re-checked under fs-2 |

Run tests with `python -m pytest ...` (the package is not installed and `pyproject.toml` sets no
`pythonpath`, so bare `pytest` cannot import `paycheck`; see §10).

## 1. Modules and API

### Python (`paycheck/ml`, `paycheck/risk`)

| Module | Public API |
|---|---|
| `model_format` | `Tree`, `TreeModel` (kind, feature_names, trees, base_score, max_samples, calibration, aggregation; `.validate()`, `.same_as()`), `write_pctree(model) -> str`, `parse_pctree(text_or_bytes, *, expected_features: Sequence[str] \| int) -> TreeModel`, `ModelFormatError`, `average_path_length(n)`, limits (`MAX_*`) |
| `export` | `export_bundle(models_root, *, classifier, calibration, anomaly, anomaly_threshold, hold_threshold, metrics, training, signing_key, model_id=None, created_at=None, make_current=True) -> Path` (exact agreed signature); `write_bundle(...)` (same, from `TreeModel`s); `export_random_forest`, `export_gradient_boosting`, `export_isolation_forest`, `export_classifier`; `calibration_from_isotonic(iso)`, `with_calibration(model, (xs, ys))`; `verify_export_parity(estimator, model, x=None)`; keys: `generate_model_signing_key()`, `save_signing_key(key, path, *, passphrase=None)` (0600, never overwrites), `load_signing_key(path, *, passphrase=None)`, `public_key_b64(key)`; CLI `python -m paycheck.ml.export keygen --out KEY` / `pubkey --key KEY` (prints `PAYCHECK_MODEL_PUBLIC_KEY=...`) |
| `pyscorer` | `PyScorer(model)`: `.predict(x) -> (raw, final)`, `.contributions(x) -> (contrib[n], bias)`, `.predict_batch(X)`, `.raw_batch(X)`; helpers `round_to_float32`, `sigmoid`, `interp_breakpoints`, `float32_neighbours`, `adversarial_values`, `adversarial_probes(model, ...)` |
| `native` | `load_library(path=None) -> NativeLibrary \| None` (`$PAYCHECK_NATIVE_LIB` or `native/build/libpaycheck_scorer.so`), `NativeLibrary.load_model(bytes, *, feature_names=... \| n_features=...) -> NativeModel` (same methods as `PyScorer`, plus `close()`), `NativeError` |
| `serving` | `load_model_bundle(bundle_dir, *, public_key, prefer_native=True, allowed_sha256=()) -> BundleModel`, `load_current_model(settings) -> BundleModel \| None` (honours `model_allowed_sha256` and `prefer_native_scorer`), `normalise_allowed_sha256(entries)`; `BundleModel` implements `LoadedModel` (`model_id`, `sha256`, `hold_threshold`, `anomaly_threshold`, `scorer_kind`, `predict(FeatureVector) -> ModelOutput`) and adds `predict_batch(X)`, `manifest` (validated `Manifest`: metrics, training, created_at, ...), `classifier_model`, `anomaly_model`; `parse_manifest`, `read_current_model_id` |
| `explain` | `model_reasons(contributions, features, *, top_k=5, exclude=()) -> tuple[ReasonDetail, ...]`; `POLARITY` and `BINARY_FEATURES`, derived from `FeatureSpec.risk_polarity` and `.binary`; `format_value` |
| `bench` | `python -m paycheck.ml.bench --bundle DIR [--public-key B64] [--reps 30] [--json]`; `run_benchmark`, `bootstrap_median_ci` |
| `paycheck.risk` | `assess(features, model, *, default_hold_threshold) -> RiskAssessment`; `HARD_RULES`, `HardRule`, `evaluate_rules`; constants `ANOMALY_FLOOR`, `ML_ACKNOWLEDGEMENT_SCORE`, `MODEL_REASON_TOP_K` |

`ModelOutput.contributions` is keyed by `FEATURE_NAMES` in schema order (an immutable mapping).
`load_current_model` returns `None` when there is no `CURRENT` (nothing deployed); a deployed bundle with no
configured public key is a `ConfigurationError`; every verification failure is an `IntegrityFailure` whose
`detail` (server-side only) names the failed check. It deliberately never degrades silently to rules-only:
a tampered bundle is a security event and the caller must decide (alert, refuse to start, or run
rules-only explicitly).

### Native (`native/`)

* `include/paycheck/pctree.hpp`: header-only parser (`try_parse`, never throws), `Model` (`predict`,
  `contributions`, `predict_batch`, all `noexcept` and allocation-free), numerics (`round_to_float32`,
  `sigmoid`, `average_path_length`, `interp_breakpoints`).
* `include/paycheck/pctree_capi.h` + `src/capi.cpp`: the C ABI. The specified functions
  (`pc_model_load`, `pc_model_free`, `pc_model_predict`, `pc_model_contributions`,
  `pc_model_predict_batch`, `pc_version`) plus three additions: `pc_model_load_with_schema` (so the C++
  parser enforces the feature *names*, which the count-only `pc_model_load` cannot),
  `pc_model_num_features` and `pc_model_kind` (the binding cross-checks the C parser's view). Status
  codes: `PC_OK 0`, `PC_ERR_NULL_ARGUMENT -1`, `PC_ERR_BAD_HANDLE -2`, `PC_ERR_DIMENSION -3` (n mismatch
  or `rows*n` overflow), `PC_ERR_NON_FINITE -4`, `PC_ERR_INTERNAL -5`. Handles carry a magic word (catches
  NULL/foreign pointers). `src/exports.map` exports exactly `pc_*`.
* `tests/` (harness, `test_pctree.cpp`, `test_capi.cpp`, `corpus/`), `fuzz/pctree_fuzz.cpp` (libFuzzer
  entry point plus a standalone replay/mutation driver used by ctest).

## 2. Format and bundle decisions (now normative in MODEL_FORMAT.md)

Both parsers implement exactly the same language; everything below is enforced by Python, C++ and the
writer. It is summarised here; `docs/specs/MODEL_FORMAT.md` is authoritative.

**Lexical.** ASCII only; every record ends in `\n` and nothing follows `end\n`; no `\r`, tabs, empty
records, or leading, trailing or repeated spaces. Integers are `0|[1-9][0-9]*` (`-1` only where a leaf
marker is allowed), at most 19 digits. Floats are `-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?`, at most
64 characters, which is the subset `repr()` emits. `inf`, `nan`, `.5`, `5.`, `+1`, `00.5`, hex floats and
`1_0` are all rejected. A token must be finite. A token with a non-zero significand that rounds to zero
(`2e-324`) is rejected, because `float()` returns 0.0 for it while `std::from_chars` returns
`result_out_of_range`; leaving that case open would let the two parsers diverge. Subnormal values are
accepted by both. Feature names are `[a-z][a-z0-9_]{0,63}` and must be unique.

**Semantic.** `kind` determines `aggregation`. `base_score` is 0 for rf and iforest. `max_samples` is 0 for
rf and gb and in [2, 2^31-1] for iforest (c(1) = 0 would divide by zero). Calibration is allowed only for
rf and gb, with 1 to 65,536 breakpoints: x strictly increasing, y in [0, 1] and non-decreasing (an isotonic
map must never invert the fraud ranking), and every segment slope finite. Leaves are
`feature=-1 left=right=-1 threshold=0`. Internal nodes satisfy `0 <= feature < N`, `id < left, right < n`
and `left != right`. **Every non-root node has exactly one parent**: no DAGs and no unreachable "hidden"
nodes. rf values lie in [0, 1] and iforest values are >= 0, which guarantees final outputs in [0, 1].
Implementation limits: N <= 65,535 and file size <= 64 MiB. Arrays are allocated only for records that
are actually present (declared counts are capped by the remaining input).

**Arithmetic.** These definitions are identical in both scorers and in the order shown:

* rf: `raw = (Σ v_t)/T`, with `p = raw`.
* gb: `raw = base + Σ v_t`, accumulated in tree order, with `p = 1/(1+exp(-raw))`.
* iforest: `raw = (Σ v_t)/T` (mean path length) and `score = exp2(-(Σ v_t)/(T·c(ψ)))`. This is `Σ/(T·c)`, as
  scikit-learn computes it, rather than the spec's `mean/c`; the two are mathematically equal.
* Calibration is exactly `numpy.interp`. The result is then clamped to [0, 1], a no-op except for rounding
  at a segment end (CalibratedClassifierCV clamps too).
* Inputs above the float32 range saturate as in numpy's cast (≥ `0x1.ffffffp+127` becomes +inf). C++
  implements this without the undefined out-of-range `double→float` conversion.

**Contributions.** For gb, `bias` starts from `base_score` and adds the root values, so
`bias + Σ contrib = raw` holds for every kind. For iforest the decomposition is in path-length space
(`bias + Σ contrib = E[h]`); `ModelOutput.contributions` carries the classifier's contributions only. The
identity holds up to floating-point rounding *relative to the magnitudes of the visited node values*;
tests use a rigorous error bound for this (see the cancellation note in §9).

**Manifest.** Bundles are written exactly as in the spec, with these additional rules:
* `"anomaly": null` when there is no anomaly model. The key is always present, and loading requires the exact key set.
* `threshold` is `repr(float)`, a decimal string in (0, 1], or `null`.
* `created_at` is UTC with second precision.
* `training` automatically gains `sklearn` (version) and `exporter` (`paycheck.ml.export/1`) unless the caller supplies them.
* `metrics` and `training` are limited to 64 printable `str → str` entries; keys match `[A-Za-z0-9][A-Za-z0-9_.-]{0,63}`.
* The default model id is `<kind>-<YYYYMMDD>-<6 hex>`.
* The manifest must be byte-for-byte canonical and contain no duplicate keys, floats or NaN.
* Its `model_id` must equal the directory name, so a renamed copy of an old bundle is refused.

**Publication.**
* `mkdir` reserves `models_root/<id>` exclusively, so an existing bundle is never overwritten.
* Files are written with `O_EXCL|O_NOFOLLOW` into a private, unpredictable staging directory and fsynced.
* The staging directory is then atomically renamed over the empty reservation, so readers never see a partial bundle.
* `CURRENT` is then replaced atomically (temporary file, fsync, rename).
* Permissions: directories 0750, files 0640 (umask applies). Models are confidential: a tree dump is a recipe for evasion.
* Before signing, the exporter re-parses its own output (round trip) and validates the manifest with the serving parser.

## 3. Parity findings: scikit-learn 1.9.1 internals, verified empirically

All of these are asserted in `tests/ml_serving/test_sklearn_internals.py`, so a scikit-learn upgrade that
changes any of them fails there first.

1. **`tree_.value` holds weighted class fractions** for classifiers (rows sum to 1), and
   `DecisionTreeClassifier.predict_proba` returns them unnormalised. RF sums per-tree fractions in
   estimator order starting from 0 and divides by T, so our RF scorer is **bit-exact**.
2. **float32 decision rule.** Inputs are cast to float32 and compared with float64 thresholds. Thresholds
   are float64 midpoints of float32 data values, so for example `nextafter(t)` can round *down* to a
   float32 ≤ t and go left. A naive float64 scorer is wrong on such inputs; the adversarial probes prove it
   (`test_probes_defeat_a_naive_float64_scorer`).
3. **GB raw score** is `_raw_predict_init(X)` + Σ `learning_rate * value[leaf]` in stage order (Cython
   `predict_stages`, no FMA). Pre-multiplying leaf values by the learning rate at export reproduces it
   **bit-exactly**. `predict_proba` is `scipy.special.expit`, which equals `1/(1+exp(-x))` with libm `exp`,
   so probabilities are bit-exact as well.
4. **The GB init score is `scipy.special.logit(clip(prior, eps, 1-eps))`, which is *not* the naive
   `log(p/(1-p))`.** The two differ in the last bits (for example 0.10676797542570587 vs ...594). The
   exporter therefore reads `base_score` from `_raw_predict_init` instead of recomputing it. Only
   `init=None` (prior) and `init='zero'` are exportable; any other init estimator, `loss='exponential'` and
   multiclass models are refused.
5. **Only GB leaves are Newton-updated.** Internal-node values are mean residuals and are inconsistent
   with their leaves (stage 1: root 0.0008 vs leaf mean 0.029). As the spec requires, the exporter
   recomputes them as the sample-weighted (`weighted_n_node_samples`) mean of the subtree's leaves × lr.
6. **IsolationForest** accumulates `decision_path_lengths[leaf] + c(n_node_samples[leaf]) - 1.0` per tree,
   with root depth 1 from `compute_node_depths`. The exporter stores exactly `(dpl + c) - 1.0` (the same
   operation order) using sklearn's own cached arrays, so the sums are bit-identical. `c(ψ)` uses
   `_max_samples`.
7. **Feature remapping is conditional.** `estimators_features_` is applied **only when
   `_max_features != n_features_in_`**. Otherwise trees are trained and scored on the full X and the
   (possibly permuted) feature list is ignored. Remapping unconditionally would be wrong, and omitting it
   when subsampling is wrong too (a test shows a 1e-3+ error).
8. **IsolationForest parity is limited to one ulp, and the limit is CPU-dependent.** scikit-learn computes
   `2 ** x` with numpy, which on AVX-512 CPUs dispatches to SIMD (SVML) kernels that differ from libm by
   ≤ 1 ulp in about 5% of cases. Measured maximum difference: 1.1e-16, well within the 1e-12 tolerance.
   The implication is that sklearn's own scores are not bit-reproducible across CPUs, whereas ours are.
9. **`IsotonicRegression.predict` (interp1d, `out_of_bounds='clip'`) equals `numpy.interp`** on
   `X_thresholds_/y_thresholds_` bit for bit. `calibration_from_isotonic` refuses `out_of_bounds='nan'`
   (sklearn would return NaN off-range while PCTREE clamps) and decreasing maps. The calibration x-axis is
   the **uncalibrated probability**. `train.py` already fits it that way. Do not export calibrators from
   `CalibratedClassifierCV(GradientBoosting)`: that fits on `decision_function` (log-odds), not on the
   probability.
10. **Compiler finding:** LLVM rewrites `pow(2.0, y)` into `exp2(y)` even under strict FP semantics, while
    GCC keeps `pow`, and glibc's two functions differ in the last bit (13 of 6,509 iforest scores in a
    clang build). Both scorers therefore call `exp2` explicitly, and the clang-built library is
    bit-identical to Python. All builds use `-ffp-contract=off`, so no FMA contraction can occur.
11. `export_bundle` runs `verify_export_parity` (path-directed adversarial probes at up to 512 sampled
    split nodes plus Gaussian rows) for every estimator before writing anything. A semantic change in a
    future scikit-learn therefore makes the export fail instead of shipping a different model. Pass the
    evaluation corpus as `x` to extend the check to real data.

### Before a scikit-learn minor update (#129)

The version pins (`test_sklearn_internals.py::test_version_under_test` and the `training.sklearn` prefix in
`test_bundle.py`) move only together with a recorded comparison, and Dependabot ignores scikit-learn minor and
major updates until then (patches still open):

1. With the same corpus seed, numpy and scipy, generate the corpus, replay it and train once per scikit-learn
   version (`make corpus replay train` in two virtual environments). `export_bundle` runs the parity probes
   (item 11 above) on each side.
2. Compare the two signed bundles on the evaluation feature CSV:
   `python -m paycheck.ml.compare --a models/<old> --b models/<new> --public-key <pub.b64> --csv features.csv`.
   It reports whether the model files are byte-identical, the largest and mean probability and anomaly-score
   differences, ML hold and anomaly decisions that flip (each bundle with its own signed thresholds), and the
   calibration knot counts. It exits 1 on any difference unless `--max-probability-diff` / `--max-hold-flips`
   are raised.
3. An accepted difference is a reviewed decision. Record the report in the PR that moves both pins and this
   note. For the 1.9.1 to 1.10.0 step, the random-forest and isolation-forest files were byte-identical on the
   test fixture, while gradient boosting differed: isotonic knots 22 vs 20, and leaf values moved.

## 4. Threat analysis

Assets: the integrity of the hold/approve decision; the confidentiality of the model, since knowing its
trees makes evasion easy; and the availability of scoring. The trust boundary is that `models/` is written
by the release process and read by the API server. The model signing key is offline, used only at export,
and serving needs only the public key.

### Model supply chain

| Threat | Control |
|---|---|
| Tampered model file (insider, compromised storage or backup) | Ed25519 signature over the canonical manifest with domain separation (`PAYCHECK-MODEL-MANIFEST-V1`); the manifest pins each file's SHA-256. Verified **before** any parsing (JSON included), so an attacker without the key reaches only the base64 decoder and Ed25519 verify. Tests flip a byte in each file. |
| Signature replay from another purpose (e.g. an approval signature) | Domain separation; tested. |
| Signed-but-wrong manifest (compromised pipeline, or a signer tricked into signing) | Strict post-signature validation: exact key sets, canonical bytes, no duplicates or floats, schema hash and names, fixed file names (no paths), id = directory, thresholds and ranges. 18 signed-but-invalid cases tested, plus a correctly hashed **and** signed malicious `.pctree` that must still pass full parser hardening. |
| TOCTOU (file swapped between hash check and parse) | Each file is read once into memory; the very bytes that were hashed are parsed by both parsers. |
| Symlink, FIFO and oversize tricks; CWE-59; DoS | `O_NOFOLLOW\|O_NONBLOCK` opens, `fstat` S_ISREG, size checked before reading and on reading; the bundle directory is `lstat`-checked; `CURRENT` must not be a symlink. FIFOs are refused without blocking. |
| `CURRENT` path traversal (CWE-22) | Content must match `^[a-z0-9][a-z0-9-]{2,63}$` after removing one trailing `\n`; 14 hostile variants tested. |
| Rollback (pointing `CURRENT` at an older, validly signed bundle) | **Prevented when `PAYCHECK_MODEL_ALLOWED_SHA256` is set.** The digest of the signed manifest must be listed, and the check runs right after signature verification, before any parsing. Malformed entries are a `ConfigurationError`, validated even when no model is deployed. Without an allow-list, `CURRENT` (unsigned by design) can select any signed bundle; every `RiskAssessment` still records `model_id` and `model_sha256`. Production should pin the deployed digest. |
| Pickle / joblib deserialisation (CWE-502) | Serving never imports scikit-learn, pickle or joblib. The export side is the only scikit-learn consumer and only reads fitted attributes. |
| Signing-key theft | Key files are created 0600 with `O_EXCL`; the loader refuses group/other access, symlinks and non-regular files; optional PKCS#8 encryption; the CLI never prints private material. |
| Malicious native library (CWE-426/427) | The library must be a regular file owned by root or the current user, not group/world-writable, in a directory that is not world-writable without the sticky bit. Version prefix `pctree/1 ` is checked. Otherwise the loader falls back to Python. Only `pc_*` symbols are exported (no interposition). |

### Parser attack surface (both parsers, with the C++ one hardened for memory safety)

* **Bounds and termination** (CWE-125/787/835): every index is range-checked at parse time and children
  have strictly larger ids, so evaluation needs no checks, cannot leave the arrays and terminates. Depth
  is at most 65,534, traversal is iterative (no recursion, no stack exhaustion), and a 65,535-node chain
  is tested.
* **Resource exhaustion** (CWE-400/770/789): 64 MiB cap checked before scanning; at most 2,000 trees and
  65,535 nodes per tree; allocation is bounded by the bytes present, so a declared count far beyond the
  data fails without allocating (tested); tokens are at most 64 characters, integers at most 19 digits.
* **Integer and float hazards** (CWE-190/681): `from_chars` into int64 with explicit range checks before
  any narrowing to int32; `rows*n` overflow is checked in `pc_model_predict_batch`; the saturating float32
  cast avoids UB; UBSan with float-cast-overflow and float-divide-by-zero is clean.
* **Parser differential** (CWE-436): one lexical grammar, identical semantic rules, a shared corpus and
  6,000-mutant differential fuzzing with zero disagreements. Underflow-to-zero, a known `float()` vs
  `from_chars` divergence, is closed explicitly. The strtod fallback is compiled and tested too; under a
  foreign `LC_NUMERIC` it can only *reject*, never misread.
* **Information leakage** (CWE-209/117): diagnostics are static strings plus a record number and never
  echo file bytes (tested for both parsers). The API's public message stays generic.
* **Exceptions across the ABI**: every `extern "C"` function is `noexcept`; `try_parse` catches
  `bad_alloc` and everything else; evaluation never allocates.
* **Build hardening** follows the OpenSSF compiler hardening guide. Verified with `readelf`: full RELRO +
  BIND_NOW, non-executable stack, stack protector, `_FORTIFY_SOURCE=3` (`__snprintf_chk`), CET IBT/SHSTK,
  hidden visibility with a version script, `_GLIBCXX_ASSERTIONS`, `-fstack-clash-protection`.

### Model-level threats

* **Evasion by an attacker who controls features** (`FeatureSpec.attacker_controllable`): the hard rules
  are floors that ML can never lower, so a perfectly evading model input still hits R1/R4/R6/R7 etc.
  Monotonicity is property-tested with the model output held fixed. Tree models are not monotone in
  general; for full end-to-end monotonicity, train with `monotonic_cst` (scikit-learn 1.9 supports it for
  `RandomForestClassifier` and `HistGradientBoostingClassifier`, not `GradientBoostingClassifier`).
* **Misleading explanations**: the polarity guard means a binary feature is never reported against its
  observed value. Without it, "DKIM missing" would appear for mail that is DKIM-signed whenever a tree
  interaction gives `dkim_present=1` a positive contribution.
* **Model confidentiality**: 0640/0750 permissions. Contributions exposed via the API reveal local model
  behaviour; the API owner should limit them to roles that need them.

## 5. Hard rules (`paycheck/risk/rules.py`, each with full rationale in its docstring)

Indicator features trigger at **≥ 0.5**. This keeps every rule monotone and fails closed on non-canonical
encodings. Floors are mapped onto the bands: CRITICAL ≥ 85, HIGH 60–84, MEDIUM 30–59.

| Rule | Condition | Floor | Hold | Ack | Pattern and rationale |
|---|---|---|---|---|---|
| R1_BANK_CHANGE | bank_details_changed | 60 | ✓ | ✓ | The defining step of mandate fraud (F1–F4). Take Five / UK Finance: confirm any change directly with the supplier (call-back to the number on file). Genuine changes exist, so the floor is HIGH, not CRITICAL. |
| R2_NO_MANDATE | no_active_mandate | 50 | ✓ | | A control gap, not evidence: nothing to compare against. Verify out of band before the first payment. |
| R3_DMARC_FAIL_KNOWN_SENDER | dmarc_fail ∧ sender_domain_known | 85 | ✓ | ✓ | Exact-domain spoofing (F2); RFC 7489 alignment failed on the supplier's own domain. |
| R4_LOOKALIKE | lookalike_score ≥ 0.75 | 90 | ✓ | ✓ | Cousin/homoglyph domain BEC (F1, UTS #39). These domains pass SPF/DKIM/DMARC by construction. The 0.75 threshold should be re-validated on hard negatives. |
| R5_ACTIVE_CONTENT | pdf_active_content | 70 | ✓ | | JavaScript/Launch/EmbeddedFile/XFA in an invoice: malware or forgery signal. |
| R6_IBAN_INCONSISTENT | iban_inconsistent | 85 | ✓ | ✓ | The GB IBAN (ISO 13616) embeds a different sort code/account: an edited invoice (F4). |
| R7_MULE_ACCOUNT | payee_seen_other_supplier | 95 | ✓ | ✓ | Mule-account reuse across suppliers: the strongest single indicator. |
| R8_DUPLICATE | duplicate_suspect | 70 | ✓ | ✓ | Duplicate or resubmitted invoice (F5): a classic AP loss. |
| R9_LOW_CONFIDENCE | 0 < extraction_min_conf < 0.80 | 40 | | ✓ | OCR error or adversarial-document risk in bank fields. A data-quality issue, so no hold, but the approver must check by eye. 0 means no bank fields were extracted. |
| R10_SUPPLIER_UNMATCHED | supplier_unmatched | 80 | ✓ | | No ledger baseline (domains, mandate, call-back number): the start of fake-supplier fraud. |
| R11_VAT_INVALID | vat_invalid | 60 | ✓ | | Fails HMRC check digits: a fabricated or altered invoice. |
| R12_BANK_DETAILS_INVALID | bank_details_invalid | 70 | ✓ | ✓ | Printed but invalid payee details (bad sort code/account, IBAN failing ISO 7064 MOD 97-10) cannot be compared with the mandate, so R1 cannot fire. This closes the gap where an unusable payee evades R1 and a clerk keys "corrected" details from the page. |
| R13_PDF_VISUAL_MISMATCH | pdf_visual_mismatch | 85 | ✓ | ✓ | The text layer contradicts the rendered page: invisible text (rendering mode 3), white-box overlays, substituted glyphs. The machine reads one payee and the approver sees another, the human/machine variant of PDF "shadow attacks" (Mainka, Mladenov, Rohlmann, Schwenk, NDSS 2021). CRITICAL. |

Both new rules trigger at ≥ 0.5, so they are monotone like the rest. Ties at floor 85 keep the table order
(R3, R6, R13). Guidance cited (verified while writing):
* Take Five to Stop Fraud, *Invoice and mandate scams*: "always confirm … bank details directly with the company"; "companies rarely change their bank details".
* UK Finance blog *Invoice and mandate fraud*: never reply to the contact details in an email; use official details.
* NCSC (UK), *Business email compromise* (2024): "Ensure that all important email requests are verified using another method".
* PSR Specific Direction 17 (2022): Confirmation of Payee extended to about 400 PSPs. CoP checks the name only and does not show that the supplier requested the change.

**Combination** (`paycheck/risk/engine.py`):
* `ml_score = round(100p)`, where `round` is Python's (half to even), matching `evaluate.py`.
* `anomaly_flag = a ≥ anomaly_threshold`, which gives a floor of 40.
* `score = max(rule floors, ml_score, anomaly floor)`.
* `hold = any rule hold ∨ ml_score ≥ hold_threshold`, using the model's threshold, or `default_hold_threshold` when the model's is `None`.
* Acknowledgements: the codes of acknowledgement rules, plus ML_HIGH_RISK when `ml_score ≥ 85`.
* Reasons are ordered rules first (by floor, then R1..R11 order), then model reasons, then anomaly. Model reasons start with ML_HIGH_RISK when `ml_score ≥ min(hold_threshold, 85)`, followed by the top-5 Saabas reasons, skipping codes a rule already explains.
* With no model, the scorer is `rules-only`, and `ml_probability`, `ml_score` and `hold_threshold_applied` are `None`.
* `RiskAssessment.ml_score` and `.hold_threshold_applied` are always recorded with a model, so
  `hold_required` can be re-derived from the stored assessment alone. A property test checks this.
* `ReasonDetail.contribution` means floor/100 for rules; the summed Saabas contribution for model reasons
  (probability space for rf, log-odds for gb); the calibrated probability for ML_HIGH_RISK; and the anomaly
  score for ANOMALY_OUTLIER.
* `(code, source)` pairs are unique within an assessment (property-tested), because the reasons table's
  primary key requires it.
* `assess` is pure and deterministic. Invalid inputs raise rather than weaken the assessment: an invalid threshold, a foreign schema hash, or a probability or anomaly score outside [0, 1] or NaN.

## 6. Benchmarks (`python -m paycheck.ml.bench`)

Environment: 2 vCPU Intel Xeon @ 2.1 GHz, **shared with other agents (load average ≈ 4.4 during this run)**;
Python 3.13.18, numpy 2.5.3, GCC 13.3 `-O2`, glibc 2.39. Synthetic rows over the fs-2 schema (49 features).
Each cell is the median of 30 repetitions (after 5 warm-up runs), with a percentile-bootstrap 95% CI (5,000
resamples). A repetition is the mean of 200 calls, or one batch of 2,000 rows.

| Bundle (fs-2) | Scorer | classifier predict (µs/call) | full invoice predict¹ (µs/call) | batch (rows/s) |
|---|---|---|---|---|
| GB 300 trees d3 (4,384 nodes) + IF 100 trees ψ=256 (18,058 nodes) | Python | 199 [182, 224] | 937 [841, 1,015] | 35,260 [31,590, 39,410] |
| | native | **10.9** [9.9, 17.1] | **79.0** [58.9, 96.3] | **77,970** [69,050, 81,830] |
| RF 300 trees d≤10 (85,876 nodes) + same IF | Python | 895 [784, 979] | 2,394 [2,201, 2,645] | 12,700 [11,240, 13,610] |
| | native | **84.6** [82.7, 87.4] | **230** [218, 245] | **16,520** [15,860, 17,500] |

¹ `LoadedModel.predict(FeatureVector)`: classifier, Saabas contributions and anomaly score.

Absolute numbers depend on host contention. The previous fs-1 run, at a lower and steadier load, measured
roughly half these latencies for *both* scorers: GB native 9.3 µs/call and RF native 35 µs/call. The robust
quantities are the ratios:
* native is 10–18× faster per classifier call and about 10–12× faster per invoice;
* batch throughput is 1.3–2.2× higher.

A single native GB call is ≈ 6.5 µs of C++ plus ≈ 3 µs of ctypes/binding overhead (measured in isolation).

Two optimisations were found by profiling and kept; both are proven bit-identical by the tests:
1. Size-checked `from_buffer_copy` buffer passing in the binding, instead of `ndarray.ctypes.data_as`
   (about 6 µs per call), plus rounding each input row to float32 once per call instead of at every node
   visit. Together these took the native GB classifier call from 56 to 9 µs.
2. A tree-major batch over 64-row blocks, which keeps one tree cache-resident (2.5× on GB).

Before the second change, the RF batch was memory-bound in row-major order: about 2.6 MB of nodes, larger
than L2. Numpy's tree-major vectorisation is competitive there, so native gains on the RF batch are
smaller (1.3×). An 8-lane lockstep traversal was tried and **rejected**: it was 1.5–1.9× slower.

## 7. Build and test

```
cmake -S native -B native/build && cmake --build native/build -j2 && ctest --test-dir native/build
cmake -S native -B native/build-sanitize -DPAYCHECK_SANITIZE=ON && cmake --build native/build-sanitize -j2 \
  && ctest --test-dir native/build-sanitize --output-on-failure      # ASan+UBSan(+float checks), -O1
CXX=clang++ cmake -S native -B native/build-clang ...                  # also warning-free and green
python tests/native/pctree_corpus.py                                   # regenerate the shared corpus
python -m pytest tests/ml_serving tests/native tests/risk              # -m "not slow" skips the ctest wrapper
```

* Hardening flags: `-O2 -fstack-protector-strong -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -fPIC -fvisibility=hidden -ffp-contract=off -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wsign-conversion -Wold-style-cast -Wcast-qual -Wformat=2 -Wimplicit-fallthrough -Werror -D_GLIBCXX_ASSERTIONS -fstack-clash-protection -fcf-protection=full`.
* Link flags: `-Wl,-z,relro,-z,now,-z,noexecstack,-z,defs`.
* `-U` before `-D_FORTIFY_SOURCE=3` is required on Ubuntu, whose GCC predefines it; otherwise `-Werror` fails on the redefinition.
* Sanitizer builds drop FORTIFY, because ASan's interceptors supersede it.
* The libFuzzer target `pctree_fuzz` builds only when the compiler is clang **and** `-fsanitize=fuzzer` links. On this machine clang 18 lacks the `libclang_rt.fuzzer` runtime, so it is skipped and the same harness runs through the `pctree_fuzz_replay` driver: corpus plus 4,000 deterministic mutations per input under ASan/UBSan, as a ctest. With a full LLVM install: `./pctree_fuzz -max_len=262144 native/tests/corpus/valid`.
* The ops-owned wrapper `scripts/build-native.sh release|sanitize --test` builds this project with its extra
  flags (`-ftrivial-auto-var-init=zero`, `-fstrict-flex-arrays=3`, ...). Both modes pass ctest, the
  sanitize mode with its stricter `ASAN_OPTIONS` (stack-use-after-return, strict string checks), and
  `scripts/check-elf-hardening.sh` reports every check ok, CET included.
* Native-dependent Python tests carry `@pytest.mark.native` and skip cleanly when the library is absent. `tests/native/test_native_parity.py::test_ctest_suites_pass` (`slow`) runs both configured ctest builds.

## 8. Test inventory

* `tests/ml_serving` (265):
  * format round trips, including hypothesis properties;
  * the shared malformed corpus through the Python parser, and limits (64 MiB, 2,000/2,001 trees, a 65,535-node chain and 65,536 nodes, declared-count allocation);
  * scorer semantics (hand-computed models, float32 rule, saturation, `interp` vs `numpy.interp` property, batch ≡ scalar, Saabas identity property);
  * sklearn parity across 4 RF, 5 GB and 5 IF configurations (subsample, sample weights, best-first, zero init, feature subsampling, bootstrap, ψ=2);
  * a test showing the probes defeat a naive float64 scorer, the remap necessity, calibration parity, and exporter refusals;
  * sklearn-internals assertions; 63 bundle/tampering tests (allow-list rollback protection and the
    native-preference setting included); explanations (contract-derived polarity, the new document
    features); benchmark statistics.
* `tests/native` (10): corpus sync, corpus verdict agreement, differential mutation fuzzing, three-way parity, calibrated parity, binding misuse, library permission checks, fallback when the library is absent, native preference with fallback on an injected parity failure, and the ctest wrapper.
* `tests/risk` (47): the rule table against the design (R1–R13), each rule alone, boundaries (0.75, 0.8, 0, 0.5, 2.0), ordering (including the floor-85 tie), the R12 evasion gap, and PII-free details. Hypothesis properties:
  * invariants: band consistency, score ≥ floor, hold logic, `hold_required` re-derivable from `ml_score` and `hold_threshold_applied`, acknowledgements, reason ordering, unique `(code, source)`, determinism, rules-only mode;
  * monotonicity in every rule flag, in lookalike score, in decreasing extraction confidence and in probability;
  * fail-closed handling of invalid outputs and arguments, and integration with a real signed model.

## 9. Limitations

* **Rollback** to an older signed bundle via `CURRENT` is prevented only when `PAYCHECK_MODEL_ALLOWED_SHA256`
  is configured. Deployment must set it, and update it in the same change that switches `CURRENT`.
* **Floating-point cancellation:** the Saabas identity holds only up to rounding relative to the
  magnitudes of node values. A (signed) model with absurd internal values (e.g. 4e9) yields meaningless but
  finite contributions, found by fuzzing. Exported models use weighted means, so this does not arise in
  practice.
* **Monotonicity end to end:** monotonicity is guaranteed only with the model output held fixed. With a
  real model, raising a rule feature cannot push the score below the rule floor, but it can lower `ml_score`.
* **R9 discontinuity:** at `extraction_min_conf = 0` the design intends this, since no extracted bank
  fields are handled by the mandate rules.
* **Polarity of continuous features:** the explanation guard applies to binary features only. Continuous
  features are reported on the sign of their contribution, with their value shown.
* **Native binding overhead:** about 3 µs per call. An `explain` entry point returning raw, final,
  contributions and bias from one traversal would halve the classifier cost per invoice; it was not added
  because the ABI was specified.
* **`close()` concurrency:** `NativeModel.close()` must not race with calls on the same handle. It is
  only used in tests; `BundleModel` keeps its scorers for its whole lifetime.
* **Benchmark noise:** the numbers come from a contended shared VM and should be re-run on the target host.
* **libFuzzer coverage:** the coverage-guided fuzzer was not run (runtime absent). Mutation-based replay
  under sanitizers was run instead.

## 10. Shared-file changes

Applied by the lead in the fs-2 contract batch and adopted in my code:
* `FeatureSpec.risk_polarity` and `.binary`;
* `RiskAssessment.ml_score` and `.hold_threshold_applied`;
* `ReasonDetail.contribution` semantics;
* `LoadedModel.manifest`, which `BundleModel` provides as the validated `Manifest`;
* `Settings.model_allowed_sha256` and `.prefer_native_scorer`.

I made `docs/specs/MODEL_FORMAT.md` normative with the lead's permission.

Still requested:
1. **`pyproject.toml`**: `[tool.pytest.ini_options] pythonpath = ["."]`, so plain `pytest` works.
2. **CI (`.github/workflows`)**:
   * Run `scripts/build-native.sh release --test` and `scripts/build-native.sh sanitize --test`.
   * Run `python -m pytest -m native`.
   * Run `python tests/native/pctree_corpus.py`, then fail if `native/tests/corpus` changed.
   * Optionally run a clang job with libFuzzer for 10 minutes on the corpus.
3. **Deployment**: set `PAYCHECK_MODEL_ALLOWED_SHA256` to the deployed manifest digest. The load log shows
   only a 16-hex prefix, so compute the full value with `sha256sum models/<id>/manifest.json`. Switching
   models means updating the allow-list and `CURRENT` together.
4. **API owner**:
   * Load the model once at start-up via `load_current_model(settings)`.
   * On `IntegrityFailure`, refuse to start, or start in explicit rules-only mode with a security alert.
   * Pass `settings.hold_score_threshold` as `default_hold_threshold`.
   * Persist `ml_score` and `hold_threshold_applied`, which the frontend already displays.
5. Optional: add `predict_batch` to the `LoadedModel` protocol. `BundleModel` already has it.

Observed but outside my scope: `tests/provenance/test_dkim.py::TestDkimpyAssumptions::test_dkimpy_cannot_verify_ed25519_without_pynacl`
fails in the current tree (provenance owner).
