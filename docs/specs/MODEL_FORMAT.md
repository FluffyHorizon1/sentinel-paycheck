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
7. If the native scorer is preferred (`Settings.prefer_native_scorer`) and available (see "Loading the
   library" under "Native C ABI"), cross-check it against the Python scorer on deterministic adversarial probes.
   The check covers raw, final, bias, every contribution and the batch output. Any of the following disables the
   native scorer for the bundle, and the event is logged:
   * a difference above 1e-12;
   * a NaN or infinity on either side, including equal infinities;
   * a shape mismatch;
   * an output error raised by the native scorer.

   The comparison MUST be NaN-aware: Python's builtin `max(0.0, nan)` is `0.0`, so a plain maximum would report a
   NaN as perfect agreement. An output error raised by the *Python* scorer fails the whole load.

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
* **Output bound**: the model's worst-case output bound `W` (below) MUST NOT exceed `1e30`.
* Error messages MUST name only the record number and the violated rule, and MUST NOT echo input bytes
  (CWE-209/117).

### Output bound

Finite values alone do not make finite outputs: two gb leaves of `1e308` sum to `+inf`, which `sigmoid` turns
into a probability of exactly 1 (`-inf` into exactly 0), and Saabas differences such as `1e308 − (−1e308)`
overflow and then cancel to NaN. Every model is therefore checked statically. Let `I_t` be the number of internal
nodes of tree `t` and `M_t` the largest `|value|` over **all** its nodes, internal ones included. Then

```
W = |base_score|
for t = 0 .. T−1:   W = W + (2·I_t + 1) · M_t
```

is evaluated in IEEE-754 binary64, in tree order, with one rounded multiply and one rounded add per tree (no FMA).
The maximum and the integer scale are exact, so both parsers MUST reach the same verdict bit for bit; a term
below half an ulp of the running sum is absorbed exactly as the arithmetic dictates. An overflow makes `W = +inf`,
which is rejected. A model is valid only if `W ≤ 1e30` (the binary64 value nearest 10^30). The error message is
`worst-case model output exceeds the output bound`, without a record number or any value.

`W` bounds every output for **every** input:

* the raw accumulator, and each of its partial sums, by `|base| + Σ M_t`;
* the bias likewise, as it adds the root values;
* `Σ_f |contrib_f|` by `Σ 2·I_t·M_t`, because a root-to-leaf path has at most `I_t` edges and each adds
  `|v_child − v_node| ≤ 2·M_t`.

Division by `T` (rf, iforest) only shrinks these. Inputs never enter the arithmetic. They are rounded to float32,
which may turn a finite input into ±∞, and then only compared with thresholds. So the bound is static, and the
comparisons are always defined. Rounding enlarges a computed sum by at most a factor `1 + 1.5·10⁻⁸`
(≤ 2,000 × 65,535 additions).

The limit `1e30` is chosen as follows:

* **Below float32 overflow** (`FLT_MAX ≈ 3.4·10³⁸`). Every model value and every output stays finite when it is
  narrowed to float32, for example in PostgreSQL `real` columns or numpy casts.
* **278 orders of magnitude below binary64 overflow.** Neither rounding nor downstream arithmetic on outputs can
  overflow. This covers sums of contributions per reason or the Saabas identity check, and even the square of
  `65,535 · W`.
* **At least 17 orders of magnitude above genuine models.**
  * rf values are ≤ 1, so `W ≤ 2,000 · 65,535 ≈ 1.3·10⁸` for every legal rf.
  * iforest path lengths are ≤ 65,534 + c(2³¹ − 1), so `W ≤ 8.6·10¹²`.
  * gb log-odds contributions are O(1).
  * The deployed integration bundle has `W = 1.2·10⁴` (rf) and `3.3·10⁵` (iforest). The test bundles have
    `W` from `1.3·10²` to `5.2·10⁴`.

  No model that the exporter can produce from scikit-learn is affected. PCTREE has no learning-rate field: the
  exporter folds `learning_rate` into every stored value, refuses a non-finite or non-positive rate, and the bound
  covers the product.

The writer (`write_pctree`), the exporter and `TreeModel.validate` enforce the same rule, so no tool can produce a
file that the parsers would refuse. The scorers also check every output when they score (raw, final, bias and each
contribution). This check is defence in depth and cannot fire for a model within the bound. It fails closed:
Python raises `ModelOutputError`, an `IntegrityFailure`, and the C ABI returns `PC_ERR_NON_FINITE_OUTPUT` (−6) and
writes nothing.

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
* a worst-case output bound `W` above `1e30` (see "Output bound"), although every value is finite;
* every lexical and semantic violation above, trailing garbage, and files over 64 MiB.

Both parsers MUST accept and reject exactly the same inputs. This is tested with a shared corpus
(`native/tests/corpus`) and differential mutation fuzzing. Evaluation MUST terminate: ids strictly increase,
and implementations MUST NOT recurse.

## Native C ABI (`libpaycheck_scorer.so`, ABI 1.1.0)

The library is located by `PAYCHECK_NATIVE_LIB` or, by default, `native/build/libpaycheck_scorer.so`. Only the
`pc_*` symbols are exported. ABI 1.1.0 adds the output bound and `PC_ERR_NON_FINITE_OUTPUT`. Every 1.x
library is accepted, because the binding re-checks every output itself.

### Loading the library

Loading a shared library runs its initialisers, so the file is treated as code. Loaders (`paycheck.ml.native`)
MUST apply the rules below. Any violation, and any failure to open a path component, refuses the library. The
refusal is logged at INFO with a reason that names only the rule (no path, owner or mode), and the Python scorer
is used. A missing file is reported as `library not found`.

1. **The path is absolute** and does not end in `/`. A relative path would depend on the working directory
   (CWE-427).
2. **Resolution is descriptor-based.** The path is resolved as the kernel resolves it: symbolic links are
   followed, at most 40, and `..` is physical. But it is resolved one component at a time from `/` with
   `openat(O_PATH | O_NOFOLLOW)`, so each check applies to the descriptor of the object that is traversed next.
   Nothing can be swapped between a check and its use (CWE-367). This replaces `realpath()` followed by
   path-based checks, which has exactly that race.
3. **Every directory traversed, up to and including `/`,** is owned by root or the effective uid and is not
   group- or world-writable. One exception applies: a **root-owned directory with the sticky bit**, such as
   `/tmp`, may be traversed. It MUST NOT hold the library itself or a symbolic link that is followed.
4. **Every symbolic link followed** is owned by root or the effective uid and sits in a directory that no one else
   can write. Its target is read from the link's own descriptor.
5. **The library** is opened with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK` relative to its verified
   directory. With `O_NONBLOCK`, a FIFO is refused instead of blocking start-up. `fstat` of that descriptor MUST
   show:
   * the inode that was probed;
   * a regular file;
   * an owner that is root or the effective uid;
   * no group or world write permission.
6. **It is loaded with `dlopen("/proc/self/fd/<n>")`.** The inode that passed the checks is the inode that is
   mapped, whatever happens to the path in the meantime. The descriptor is closed afterwards.
   * glibc returns an already-loaded object whose *name* matches without opening the file. A `/proc/self/fd/<n>`
     name is therefore never used twice in a process: a descriptor number used before is first moved past every
     number used so far (`F_DUPFD_CLOEXEC`).
   * This needs Linux (`O_PATH`, `/proc/self/fd`). Elsewhere the library is refused.
7. **`pc_version()`** starts with `pctree/1 `.

These rules follow OpenSSH `StrictModes` (`auth_secure_path`: the owner is root or the user, and neither the file
nor any directory above it is group- or world-writable). There are three deliberate differences.
* **The walk always reaches `/`.** OpenSSH stops at `$HOME`.
* **Root-owned sticky directories are an exception.** OpenSSH has none.
  * Why it is safe: in a sticky directory only an entry's owner, the directory's owner or root may rename or remove
    the entry. Below a *root-owned* one, an unprivileged user can neither replace an entry we own nor plant one we
    would accept, because an entry they create is theirs and fails the ownership check.
  * Why it is needed: pytest's `tmp_path` and CI scratch space live under `/tmp`.
  * A sticky directory owned by anyone else gets no exception, because its owner may remove any entry.
  * The directory that holds the library, or a followed link, gets no exception either. There an untrusted user
    could pre-empt the *name* itself, for example with a hard link to a root-owned file where
    `fs.protected_hardlinks` is off, and that file would pass the ownership checks.
* **Every check is made on a descriptor**, which closes the stat-then-open window.

Consequences:
* **`umask 002` build directories are refused.** Ubuntu user-private groups produce group-writable (0775)
  directories. Such a library is refused, the refusal is logged, and the Python scorer is used. OpenSSH upstream
  behaves the same way; Debian patches in a user-private-group exception, and these rules deliberately do not.
  Fix with `chmod g-w`.
* **Kernel-reported ownership is trusted.** A filesystem whose metadata an unprivileged user controls, such as a
  FUSE mount with `allow_other`, defeats any ownership-based check, OpenSSH's included. This residual risk is
  accepted: `user_allow_other` is off by default.

The API image (`/app/native/build`, root-owned 0755) and CI (`$GITHUB_WORKSPACE`, owned by the runner user)
satisfy the rules.

### Interface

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
| `const char* pc_version(void)` | Static string, currently `pctree/1 libpaycheck_scorer/1.1.0`. |

Status codes:
* `PC_OK` 0
* `PC_ERR_NULL_ARGUMENT` −1
* `PC_ERR_BAD_HANDLE` −2
* `PC_ERR_DIMENSION` −3: `n` ≠ the model's feature count, `rows·n` overflows, or `rows` doubles of scratch
  space cannot be addressed
* `PC_ERR_NON_FINITE` −4: a feature value is NaN or infinite
* `PC_ERR_INTERNAL` −5: an unexpected internal failure, including no memory for scratch space
* `PC_ERR_NON_FINITE_OUTPUT` −6 (since 1.1.0). The result is invalid: a non-finite raw output, bias or
  contribution, or a final output outside [0, 1] (NaN included). The parser's output bound makes this impossible
  for every model it accepts. The check is defence in depth, so that a violated invariant fails closed instead of
  surfacing as a probability of exactly 0 or 1. The Python binding raises `ModelOutputError`, an
  `IntegrityFailure`, so the invoice becomes `ANALYSIS_FAILED`. The binding also re-checks every value that it
  returns, so a library older than 1.1.0 cannot pass a NaN through.

**Nothing is written on error.** Output buffers are written only on `PC_OK`, for every status, including
`PC_ERR_NON_FINITE_OUTPUT`, which is detected only after evaluation. Results are therefore computed into private
scratch memory and copied out only once they are valid. Contributions use the stack for up to 512 features and
the heap beyond that. A batch uses `rows` doubles of heap, because `Model::predict_batch` accumulates in its
output buffer. Callers size the output buffers from `pc_model_num_features`. A handle is immutable: concurrent
calls are safe, but `pc_model_free` MUST NOT race with them.

The score-time output checks are unreachable through the shipped library. `native/tests/test_capi_unbounded.cpp`
exercises them by compiling `src/capi.cpp` with the bound removed. The macro that removes it is refused unless a
second, test-only definition is also present, so the shipped library cannot be built without the bound by
accident.
