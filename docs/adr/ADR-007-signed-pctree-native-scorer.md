# ADR-007: Signed PCTREE/1 model bundles and a C++17 scorer instead of pickle

* **Status:** Accepted
* **Date recorded:** 2026-11-25
* **Deciders:** Team Sentinel (CITY2165; CITY2161 for the models, CITY2160 for the native scorer)
* **Related:** ADR-001, ADR-008; threats T13, T37, T39, T40; controls C25, C26, C52; specification
  [`specs/MODEL_FORMAT.md`](../specs/MODEL_FORMAT.md); hand-off [`handoff/serving.md`](../handoff/serving.md)

## Context

The fraud model is a security component: a swapped or poisoned model silently lowers detection (asset A6), and an
older, weaker but genuine model is almost as bad (rollback). The default way to ship scikit-learn models —
`pickle`/`joblib` — executes arbitrary code when the file is loaded (CWE-502), so whoever can write the model
directory owns the API process and its keys. The scorer also sits on the synchronous upload path, which has a 3 s
budget, and is a natural CITY2160 hot path to optimise.

## Decision

1. **A data-only model format.** Training exports each tree ensemble (Random Forest or Gradient Boosting classifier,
   isotonic calibration breakpoints, optional Isolation Forest) to **PCTREE/1**, a plain-text format with a strict,
   bounded grammar that both parsers must accept identically. Nothing in the serving path can deserialise code; joblib
   is not even installed in the serving image, and a Semgrep rule bans `pickle` in `paycheck/`.
2. **Signed bundles, verified before parsing.** `models/<id>/manifest.json` (canonical JSON, integers and strings
   only) pins the SHA-256 of every model file, the feature-schema hash and the hold threshold; `manifest.sig` is an
   Ed25519 signature over `PAYCHECK-MODEL-MANIFEST-V1 ‖ 0x00 ‖ manifest`. The server reads both files with bounded,
   non-symlink-following opens and verifies the signature **before parsing a byte** of JSON or model data. The signing
   key is generated and kept offline; serving holds only the public key.
3. **Rollback protection.** `models/CURRENT` (unsigned, a selector only, strict model-id grammar) must name a bundle
   whose manifest digest is on `PAYCHECK_MODEL_ALLOWED_SHA256`.
4. **Two independent scorers.** A pure-Python reference scorer and a header-only C++17 scorer
   (`native/include/paycheck/pctree.hpp`) behind a C ABI (`pc_*`), loaded with `ctypes` only after ownership and
   permission checks and a parity probe; the CI tolerance is |Δ| ≤ 1e-12, and the observed difference is zero for
   RF/GB and at most one ulp for Isolation Forest. The C++ side is built with hardening flags, tested under ASan and
   UBSan, and replays a fuzz corpus in CTest.
5. **Fail closed.** A bundle that fails any check is rejected at start-up, the service runs in explicit rules-only
   mode and appends `security.model_rejected` (ADR-008 keeps every rule active).

## Consequences

* Positive: write access to the model directory no longer means code execution; a modified, re-ordered or older
  bundle is refused; the model's provenance is a signature that CI and auditors can check.
* Positive: the native scorer is 10–18× faster per classifier call than the Python scorer (79 µs vs 937 µs for the
  full invoice model), with bit-identical results ([`handoff/serving.md`](../handoff/serving.md) §6).
* Negative: the project owns a file format, two parsers and an exporter, and must keep them in lock-step with
  scikit-learn's internals (parity findings are recorded in the serving hand-off); only tree ensembles are
  supported.
* Negative: a C++ parser of attacker-reachable input is itself an attack surface — mitigated because bundle bytes
  are parsed only after the signature verifies, by the bounded grammar and by the sanitiser and fuzz tests.
* Operational: model releases need the offline key, the allow-list and `CURRENT` updated together
  ([`OPERATIONS.md`](../OPERATIONS.md) §3.4); an empty allow-list disables rollback protection.

## Alternatives considered

| Option | Why not |
|---|---|
| `pickle` / `joblib` (with or without a signature) | a signature over a pickle still executes code on load if the signing key or build is compromised; the format itself is the vulnerability (CWE-502) |
| ONNX with ONNX Runtime | a standard, data-only format, but a large native runtime and a protobuf parser in the API process; tree-ensemble operators would still need parity work |
| PMML | XML parsing of attacker-reachable input, and mature evaluators are JVM-based |
| Compiling trees to code (Treelite, m2cgen) | turns each model release into native or Python *code* that must be built and trusted — the opposite of a data-only artefact |
| `skops` secure persistence | safer than pickle by allow-listing types, but still a general object-graph loader with a growing type list |
| Python scorer only | simpler, and kept as the reference and fallback; the native scorer was chosen for the CITY2160 performance work and the latency budget |
