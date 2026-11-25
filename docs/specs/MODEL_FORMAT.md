# PCTREE/1 — signed tree-ensemble model format

PayCheck never unpickles a model in the serving path (`pickle`/`joblib` deserialisation is arbitrary code
execution, CWE-502). Training exports every tree ensemble to this plain-text format, signs a manifest that
pins each file's SHA-256, and the server verifies the signature before parsing a single byte of model data.
The same file is evaluated by the pure-Python scorer and by the header-only C++17 scorer; the CI parity test
requires identical outputs (|Δ| ≤ 1e-12) on the evaluation corpus.

## Bundle layout

```
models/<model_id>/
  classifier.pctree      calibrated supervised classifier (Random Forest or Gradient Boosting)
  anomaly.pctree         Isolation Forest (unsupervised outlier score)
  manifest.json          canonical JSON (paycheck.canonical) – see below
  manifest.sig           base64 Ed25519 signature over b"PAYCHECK-MODEL-MANIFEST-V1\x00" + manifest.json bytes
models/CURRENT           single line: <model_id>   (no symlinks)
```

`manifest.json` (all numbers are integers or strings — canonical JSON forbids floats):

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

## Text grammar

Tokens are separated by single spaces, records by `\n`. Floats are written with `repr()` (shortest
round-trip, IEEE-754 binary64) — `float(token)` / `strtod` recover the exact value.

```
PCTREE 1
kind <rf|gb|iforest>
n_features <N>
feature <i> <name>                         (N lines, i = 0..N-1, names must equal manifest/feature schema)
aggregation <mean|sum_logit|iforest>
base_score <float>                         (gb: initial raw log-odds; rf: 0; iforest: 0)
max_samples <int>                          (iforest only: psi used for c(psi); otherwise 0)
calibration <none|isotonic> <K>            (K breakpoints follow as "cal <x> <y>" lines, x strictly increasing)
cal <x> <y>
n_trees <T>
tree <t> <n_nodes>
node <id> <feature> <threshold> <left> <right> <value>
...
end
```

* `node`: `feature = -1` and `left = right = -1` for leaves. Ids are 0-based, node 0 is the root, children have
  larger ids than parents (no cycles; parsers MUST verify).
* Decision rule (matches scikit-learn exactly): go **left** iff `(float32) x[feature] <= threshold`.
  scikit-learn casts inputs to float32 before traversal while thresholds are float64 — the scorers must do the
  same cast or parity breaks for values near a threshold.
* `value` is stored on **every** node (internal nodes too) so that Saabas path contributions can be computed:
  * `rf`: value = fraction of positive (fraud) class at the node; prediction = mean of leaf values.
  * `gb`: value = node value × learning_rate (leaf values are additive raw scores); internal-node values are the
    sample-weighted mean of their subtree leaves × learning_rate; raw = base_score + Σ leaf values; p = σ(raw).
  * `iforest`: leaf value = depth(leaf) + c(n_leaf_samples) (the sklearn path-length correction); internal-node
    value = depth(node) + c(n_node_samples); score = 2^(−mean(leaf values)/c(max_samples)) ∈ (0, 1].
    Feature indices are global (sklearn's per-tree `estimators_features_` are remapped at export).
* `calibration isotonic`: the final probability is the piecewise-linear interpolation of the raw probability
  through the breakpoints, clamped to [y_0, y_{K-1}] outside the range (identical to `numpy.interp`).

## Contributions (Saabas decomposition)

For each tree, walking root → leaf: `contrib[f] += value(child) − value(parent)` for the split feature `f`.
For `rf` the contributions are averaged over trees (probability space); for `gb` they are summed (log-odds
space). `bias = mean/sum of root values`, so `bias + Σ contrib = model output` exactly (before calibration).

## Parser hardening (both scorers)

Reject: wrong magic/version, N ≠ expected features, feature names ≠ schema, more than 2,000 trees, more than
65,535 nodes per tree, child index ≤ parent or out of range, a non-leaf with feature outside [0, N), non-finite
thresholds/values, trailing garbage, total file > 64 MiB. Errors are reported without echoing file content.
