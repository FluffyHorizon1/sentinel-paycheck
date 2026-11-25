# PCTREE/1 — signed tree-ensemble model format

PayCheck never unpickles a model in the serving path (`pickle`/`joblib` deserialisation is arbitrary code
execution, CWE-502). Training exports every tree ensemble to this plain-text format and signs a manifest that
pins each file's SHA-256. The server verifies the signature before parsing a single byte of model data.

The same file is evaluated by the pure-Python scorer (`paycheck/ml/pyscorer.py`) and by the header-only C++17
scorer (`native/include/paycheck/pctree.hpp`). Both parsers MUST accept exactly the same language, and both
scorers MUST produce identical outputs. They are bit-identical in practice; the CI tolerance is |Δ| ≤ 1e-12.

The key words MUST, MUST NOT and SHOULD are normative. Reference implementation:
`paycheck/ml/model_format.py`, `paycheck/ml/serving.py`, `paycheck/ml/export.py` and `native/`.

## Bundle layout

```
models/<model_id>/
  classifier.pctree      calibrated supervised classifier (Random Forest or Gradient Boosting)
  anomaly.pctree         Isolation Forest (unsupervised outlier score), optional
  manifest.json          canonical JSON (paycheck.canonical) – see below
  manifest.sig           base64 Ed25519 signature over b"PAYCHECK-MODEL-MANIFEST-V1\x00" + manifest.json bytes
models/CURRENT           single line: <model_id>   (a regular file, never a symlink)
```

* `<model_id>` matches `^[a-z0-9][a-z0-9-]{2,63}$`. The exporter's default is `<kind>-<YYYYMMDD>-<6 hex>`.
* `manifest.sig` is strict base64 of exactly 64 bytes, optionally followed by one `\n`.
* `CURRENT` holds the model id, optionally followed by one `\n`, and nothing else. Anything else, including
  `..`, `/`, whitespace or non-ASCII, MUST be rejected. That rule makes path traversal impossible.
* Publication is atomic, and an existing bundle is never overwritten:
  1. `mkdir` exclusively reserves `models/<model_id>`.
  2. The files are written into a private, unpredictable staging directory with `O_EXCL|O_NOFOLLOW` and fsynced.
  3. The staging directory is renamed over the empty reservation.
  4. `CURRENT` is replaced with a temporary file, fsync and rename.
* Permissions are 0750 for directories and 0640 for files, both subject to umask. Models are confidential,
  because the trees are a recipe for evasion.

## Manifest

All numbers are integers or strings, because canonical JSON forbids floats:

```json
{
  "format": "PCTREE/1",
  "model_id": "gb-20261125-1a2b3c",
  "created_at": "2026-11-25T13:00:00+00:00",
  "feature_schema_hash": "<paycheck.contracts.FEATURE_SCHEMA_HASH>",
  "feature_names": ["spf_pass", "..."],
  "classifier": {"file": "classifier.pctree", "sha256": "<hex>", "kind": "gb"},
  "anomaly": {"file": "anomaly.pctree", "sha256": "<hex>", "threshold": "0.6215"},
  "hold_threshold": 55,
  "metrics": {"test_recall": "0.9667", "test_fpr": "0.0212", "...": "..."},
  "training": {"corpus_sha256": "<hex>", "n_train": "700", "n_test": "300", "seed": "20261125", "sklearn": "1.9.1"}
}
```

Each of the following is a MUST.

* **Encoding**: the bytes are exactly `canonical_json(parsed)`. There are no duplicate keys, floats, `NaN` or
  `Infinity`, and no other formatting. The manifest is at most 1 MiB.
* **Key sets**: the top-level key set is exactly the one shown. `"anomaly"` is always present and is `null`
  when the bundle has no anomaly model.
* **File names**: `classifier.file` is exactly `classifier.pctree`; `anomaly.file`, when present, is exactly
  `anomaly.pctree`. No paths are allowed.
* **Hashes**: `sha256` values are 64 lowercase hex digits.
* **`kind`** is `rf` or `gb`. The anomaly model is always `iforest`.
* **`threshold`** is `null` or a decimal string. Its grammar is the float grammar below, at most 32
  characters, finite and in (0, 1]. The exporter writes `repr(float)`.
* **`hold_threshold`** is an integer (not a boolean) in 0..100.
* **`created_at`** is a timezone-aware ISO-8601 timestamp. The exporter writes UTC with second precision.
* **`feature_schema_hash` and `feature_names`** equal the serving schema.
* **`model_id`** equals the bundle directory name, so a renamed copy of an older bundle is refused.
* **`metrics` and `training`** each hold at most 64 entries of printable `str → str`. Keys match
  `[A-Za-z0-9][A-Za-z0-9_.-]{0,63}` and values are at most 512 characters. The exporter adds
  `training.sklearn` and `training.exporter` when the caller does not supply them.

## Loading order

Loaders MUST perform the following steps in this order. Every failure is an `IntegrityFailure`, and loaders
fail closed.

1. Open `manifest.json` and `manifest.sig` with bounded, non-symlink-following, non-blocking opens. They must
   be regular files within their size limits.
2. Verify the Ed25519 signature before parsing anything, JSON included.
3. **Rollback protection.** If `Settings.model_allowed_sha256` (`PAYCHECK_MODEL_ALLOWED_SHA256`) is non-empty,
   the SHA-256 of the manifest bytes MUST be one of the listed digests. Entries are 64 hex digits; case and
   surrounding whitespace are ignored, and a malformed entry is a `ConfigurationError`. `CURRENT` is unsigned
   by design, so without an allow-list it can select any validly signed bundle.
4. Parse and validate the manifest as above.
5. Read each model file once, compare its SHA-256 with the manifest, and parse exactly those bytes. There is
   no second read, so there is no TOCTOU window.
6. Parse with the full rules below, and require each file's `kind` to match the manifest.
7. If the native scorer is preferred (`Settings.prefer_native_scorer`) and available (see
   `PAYCHECK_NATIVE_LIB` under "Native C ABI"), cross-check it against the Python scorer on deterministic
   adversarial probes. Any difference above 1e-12 disables it for the bundle, and the event is logged.

## Text grammar

Records are terminated by `\n`. Tokens within a record are separated by single spaces.

```
PCTREE 1
kind <rf|gb|iforest>
n_features <N>
feature <i> <name>                         (N lines, i = 0..N-1, names must equal the feature schema)
aggregation <mean|sum_logit|iforest>
base_score <float>                         (gb: initial raw log-odds; rf: 0; iforest: 0)
max_samples <int>                          (iforest only: psi used for c(psi); otherwise 0)
calibration <none|isotonic> <K>            (K breakpoints follow as "cal <x> <y>" lines)
cal <x> <y>
n_trees <T>
tree <t> <n_nodes>
node <id> <feature> <threshold> <left> <right> <value>
...
end
```

### Lexical rules

* **File**: ASCII only and at most 64 MiB. That limit is checked before any byte is examined. Every record,
  including `end`, MUST be `\n`-terminated, and nothing may follow `end\n`. Carriage returns, tabs, empty
  records, and leading, trailing or repeated spaces are errors.
* **Integers**: `0|[1-9][0-9]*`, at most 19 digits. The leaf marker `-1` is additionally allowed in the
  `feature`, `left` and `right` positions. `-0`, `+1` and leading zeros are errors.
* **Floats**: `-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?`, at most 64 characters. This is the subset that
  `repr()` emits; writers MUST use `repr()` (shortest round trip, IEEE-754 binary64).
  * The value MUST be finite.
  * A token whose significand contains a non-zero digit MUST NOT round to zero (e.g. `2e-324`). Python's
    `float()` returns 0.0 for such a token while `std::from_chars` reports `result_out_of_range`, so
    allowing it would let the two parsers diverge.
  * Subnormal values are allowed.
  * `inf`, `nan`, `.5`, `5.`, `00.5`, hex floats and digit separators are errors.
* **Conversion** is correctly rounded and locale-independent (`float()`, `std::from_chars`). A `strtod`
  fallback MUST only be able to reject under a foreign `LC_NUMERIC`, never to misread.
* **Feature names**: `[a-z][a-z0-9_]{0,63}`, unique.
* **Records and indices**: records appear in exactly the order shown. Feature `i`, tree `t` and node `id` are
  sequential from 0.

### Semantic rules

* `kind` determines `aggregation`: rf → `mean`, gb → `sum_logit`, iforest → `iforest`.
* `base_score` is 0 for rf and iforest.
* `max_samples` is 0 for rf and gb, and in [2, 2^31−1] for iforest. c(1) = 0 would divide by zero.
* `1 ≤ N ≤ 65,535`, and N MUST equal the expected feature count. Names MUST equal the schema when the caller
  supplies it.
* `1 ≤ T ≤ 2,000` and `1 ≤ n_nodes ≤ 65,535`. Allocation MUST be bounded by the bytes actually present, not
  by the declared counts.
* **Calibration** is allowed only for rf and gb.
  * `none` declares `K = 0`; `isotonic` declares `1 ≤ K ≤ 65,536`.
  * x is finite and strictly increasing.
  * y is in [0, 1] and non-decreasing: an isotonic map must never invert the fraud ranking.
  * Every segment slope `(y[j+1]−y[j])/(x[j+1]−x[j])` is finite.
* **Leaves**: `feature = -1`, `left = right = -1`, `threshold = 0` (`-0.0` compares equal).
* **Internal nodes**: `0 ≤ feature < N`, a finite threshold, `id < left < n_nodes`, `id < right < n_nodes`,
  and `left ≠ right`.
* **Every non-root node has exactly one parent.** The structure is a tree: no DAGs and no unreachable
  ("hidden") nodes. Because child ids exceed their parents', it cannot contain cycles either.
* **Values**: every value is finite. rf values are in [0, 1] (class fractions) and iforest values are ≥ 0
  (path lengths). Together these guarantee final outputs in [0, 1].
* Error messages MUST name only the record number and the violated rule, and MUST NOT echo input bytes
  (CWE-209/117).

## Evaluation

`v_t` is the leaf value reached in tree `t`. Sums are accumulated in tree order. `T` is the number of trees,
as a double.

* **Decision rule** (matches scikit-learn exactly): go **left** iff `float32(x[feature]) <= threshold`.
  * The cast is IEEE round-to-nearest-even with overflow to ±∞: `x ≥ 0x1.ffffffp+127` becomes +∞. Everything
    else stays finite; for example `1e300` becomes +∞, while values just above FLT_MAX saturate to FLT_MAX.
  * scikit-learn casts inputs to float32 and compares them with float64 thresholds. A naive float64
    comparison is wrong near thresholds.
  * C++ MUST implement the cast without the undefined out-of-range `double → float` conversion.
  * Inputs MUST be finite. The C ABI reports `PC_ERR_NON_FINITE`.
* **`rf`**: `raw = (((0 + v_0) + v_1) + …) / T`, and `p = raw`. This is `predict_proba`, bit-exact.
* **`gb`**: `raw = ((base_score + v_0) + v_1) + …`, and `p = 1 / (1 + exp(−raw))`. Overflow of `exp` gives
  exactly 0. This is `decision_function` and `predict_proba`, bit-exact.
* **`iforest`**:
  * `s = ((0 + v_0) + v_1) + …`; `raw = s / T` (the mean path length E[h]).
  * `score = exp2(−(s / (T · c(max_samples))))`, which lies in [0, 1].
  * `c(n) = 2(ln(n−1) + γ) − 2(n−1)/n` for n > 2, with c(2) = 1 and γ = 0.5772156649015329.
  * Implementations MUST call `exp2`, not `pow(2, ·)`. LLVM rewrites `pow(2.0, y)` into `exp2(y)` while GCC
    does not, and the two can differ in the last bit.
  * This equals scikit-learn's `-score_samples` up to one ulp, because numpy computes `2**x` with SIMD kernels.
* **Calibration** (rf and gb) is applied to `p` exactly as `numpy.interp`:
  * Let `j` be the last breakpoint with `x[j] ≤ p`.
  * If `p` is below `x[0]`, the result is `y[0]`. If `j = K−1` (p at or above the last breakpoint), the result
    is `y[K−1]`.
  * If `p` equals `x[j]`, the result is `y[j]`.
  * Otherwise the result is `slope·(p − x[j]) + y[j]`.
  * The x axis is the uncalibrated probability.
* **Final clamp**: the final probability is clamped to [0, 1]. This is a no-op except for rounding at a
  segment end.
* **Floating point**: implementations MUST NOT use `-ffast-math`/FMA contraction (`-ffp-contract=off`), and
  they MUST use the C library `exp`, `log` and `exp2`.

`value` is stored on **every** node, internal nodes included, so that Saabas contributions can be computed:

* `rf`: the weighted fraction of the positive (fraud) class at the node.
* `gb`: the node value × learning_rate. Leaf values are the additive raw scores. Internal-node values are the
  sample-weighted (`weighted_n_node_samples`) mean of their subtree's leaves × learning_rate, because
  scikit-learn only Newton-updates leaves.
* `iforest`: `depth(node) + c(n_node_samples) = (decision_path_length + c(n)) − 1` (scikit-learn's operation
  order). Feature indices are global: scikit-learn's per-tree `estimators_features_` are remapped at export,
  if and only if `_max_features != n_features_in_`.

## Contributions (Saabas decomposition)

For each tree, walk from root to leaf. For each split feature `f`, `contrib[f] += value(child) − value(node)`.
`bias` accumulates the root values, starting from `base_score` for gb.

* **rf and iforest**: `contrib` and `bias` are divided by `T` at the end.
* **gb**: they are not divided.

So `bias + Σ contrib = raw` for every kind, up to rounding relative to the magnitudes of the visited values.
That is probability space for rf, log-odds for gb, and path length for iforest. Contributions are computed
before calibration.

## Parser hardening (both scorers)

Both parsers reject:
* a wrong magic or version;
* N ≠ the expected features, or feature names ≠ the schema;
* more than 2,000 trees, or more than 65,535 nodes per tree;
* a child index ≤ its parent or out of range, or a node with zero or two parents;
* a non-leaf with feature outside [0, N);
* non-finite or out-of-range values;
* every lexical and semantic violation above, trailing garbage, and files over 64 MiB.

Both parsers MUST accept and reject exactly the same inputs. This is tested with a shared corpus
(`native/tests/corpus`) and differential mutation fuzzing. Evaluation MUST terminate: ids strictly increase,
and implementations MUST NOT recurse.

## Native C ABI (`libpaycheck_scorer.so`)

The library is located by `PAYCHECK_NATIVE_LIB` (an absolute path) or, by default,
`native/build/libpaycheck_scorer.so`.

Loaders MUST refuse a library that:
* is not a regular file;
* is owned by a user other than root or the current user;
* is group- or world-writable;
* sits in a world-writable directory without the sticky bit;
* reports a version that does not start with `pctree/1 `.

Only the `pc_*` symbols are exported.

The interface is declared in `native/include/paycheck/pctree_capi.h`. No C++ exception crosses it, and every
argument is validated before use.

| Function | Semantics |
|---|---|
| `void* pc_model_load(const char* text, size_t len, size_t expected_features, char* err, size_t errlen)` | Parse and validate. Returns a handle, or NULL with a NUL-terminated, non-echoing message. `len` > 64 MiB is rejected before reading. |
| `void* pc_model_load_with_schema(const char* text, size_t len, const char* const* names, size_t n_names, char* err, size_t errlen)` | As above, and the feature names must equal `names[0..n_names)` in order. Each name is scanned for at most 65 bytes. |
| `void pc_model_free(void* model)` | Release a handle. NULL and foreign pointers (wrong magic) are ignored. |
| `int pc_model_predict(void* model, const double* x, size_t n, double* out_raw, double* out_final)` | One row: raw and final output as defined under Evaluation. |
| `int pc_model_contributions(void* model, const double* x, size_t n, double* contrib_out, double* bias_out)` | Saabas contributions (`n` doubles) and bias. |
| `int pc_model_predict_batch(void* model, const double* X, size_t rows, size_t n, double* out_final)` | Row-major batch. Each value is bit-identical to `pc_model_predict`. `rows == 0` is a no-op. |
| `size_t pc_model_num_features(void* model)` | Feature count; 0 for an invalid handle. |
| `int pc_model_kind(void* model)` | `PC_KIND_RF` 0, `PC_KIND_GB` 1, `PC_KIND_IFOREST` 2, or `PC_ERR_BAD_HANDLE`. |
| `const char* pc_version(void)` | Static string, e.g. `pctree/1 libpaycheck_scorer/1.0.0`. |

Status codes:
* `PC_OK` 0
* `PC_ERR_NULL_ARGUMENT` −1
* `PC_ERR_BAD_HANDLE` −2
* `PC_ERR_DIMENSION` −3: `n` ≠ the model's feature count, or `rows·n` overflows
* `PC_ERR_NON_FINITE` −4
* `PC_ERR_INTERNAL` −5

Outputs are written only on `PC_OK`, and callers size the output buffers from `pc_model_num_features`. A
handle is immutable: concurrent calls are safe, but `pc_model_free` MUST NOT race with them.
