# Handoff: ML serving / native scorer, round 2 (review stream B: B8, B9)

Owner scope: `native/**` (sources, tests, fuzz harness, corpus), `paycheck/ml/**`, `tests/native/**`,
`tests/ml_serving/**`, and the "Output bound" rule in `docs/specs/MODEL_FORMAT.md`. Round 1 is
`docs/handoff/serving.md`. Nothing outside this scope was changed. The feature schema is unchanged and nothing was
retrained. The deployed integration bundle (manifest SHA-256 `dec441e6…070d`) still loads and scores bit-identically
in both scorers. `tests/native/test_deployed_model.py` proves this against a digest recorded with the pre-fix code.

## B8: accepted models could produce ±inf raw scores and NaN contributions (LOW, fixed)

**Cause.** The parsers required every value to be finite but never bounded their sums. Two gb leaves of `1e308`
sum to `+inf`, which `sigmoid` turns into a probability of exactly 1, and `-inf` into exactly 0. Saabas
differences such as `1e308 − (−1e308)` overflow and then cancel to NaN. An Isolation Forest whose path lengths
sum to `+inf` scores exactly 0. `_parity_gap` used the builtin `max`, which drops NaN (`max(0.0, nan) == 0.0`). The
exporter's `verify_export_parity` had the same pattern.

**1. Parse-time limit (both parsers, identical).**
* Definition: `W = |base| + Σ_t (2·I_t + 1)·M_t`. `I_t` is the number of internal nodes and `M_t` the largest
  `|value|` over *all* nodes of tree `t`. `W` is evaluated in binary64 in tree order, one rounded multiply and one
  rounded add per tree. A model is valid only if `W ≤ 1e30`.
  * Implementations: `paycheck.ml.model_format.output_bound`, enforced in `TreeModel.validate` (so in the
    parser, the writer, the exporter and `PyScorer`), and `paycheck::pctree::output_bound`, enforced in
    `parse_impl`.
* Soundness: for every input, `W` bounds the raw accumulator, the bias and `Σ_f |contrib_f|`, including every
  partial sum.
  * A path has at most `I_t` edges, and each adds `|v_child − v_node| ≤ 2·M_t`.
  * Inputs only select branches. The float32 cast can map a finite input to ±∞, but that value is only compared.
  * Rounding grows a computed sum by at most `1 + 1.5·10⁻⁸`.
  * The bound is checked empirically by a Hypothesis property and by new fuzz invariants.
* Why `1e30`:
  * It is below `FLT_MAX` (3.4·10³⁸), so outputs and values stay finite in float32 (PostgreSQL `real`, numpy
    casts).
  * It is 278 orders below `DBL_MAX`, so no downstream sum, or even a square, of outputs can overflow.
  * It is at least 17 orders above any *legal* rf (`W ≤ 1.3·10⁸`) or iforest (`≤ 8.6·10¹²`), and 24 orders above
    the deployed bundle (rf 1.2·10⁴, iforest 3.3·10⁵).
* Learning rate: PCTREE stores none, because it is folded into the values. The exporter now refuses a non-finite
  or non-positive `learning_rate`, and the bound catches a huge finite one.
* Leaves, thresholds and base score were already required to be finite. Tests confirm this again for signed
  bundles.
* The two parsers agree exactly at the limit. Verified cases: `1e30` accepted and its successor rejected;
  `3·fl(1e30/3)`, which rounds to 1e30, accepted and the next value rejected; a `5e-324` term absorbed. Spec:
  MODEL_FORMAT.md "Output bound".

**2. Score-time checks (defence in depth; unreachable within the bound).**
* Typed error: `paycheck.ml.pyscorer.ModelOutputError(IntegrityFailure)`. `ingest.service.analyse_received`
  already maps an `IntegrityFailure` from `assess()` to **ANALYSIS_FAILED** with reason `model_integrity`. The
  invoice can be re-analysed but never paid, so there is never a silent 0 or 1. The detail names the check, never a
  value.
* Python scorer: `check_prediction` (raw finite, final in [0, 1], NaN-safe), `check_contributions` (bias and
  every contribution) and `check_batch` (raw sums, final values), on every public method.
* C ABI 1.1.0: new status `PC_ERR_NON_FINITE_OUTPUT` (−6).
  * Results are computed into scratch memory (stack for ≤ 512 features; heap for a batch) and copied out only when
    valid. "Outputs are written only on `PC_OK`" therefore still holds.
  * `Model::predict_batch` now returns `[[nodiscard]] bool`. `valid_prediction()` is new.
* Binding: `-6` is mapped to `ModelOutputError`. Every returned value is also re-checked, so a library build older
  than 1.1.0 cannot pass a NaN through.
* `BundleModel.predict` re-checks raw, probability, bias, contributions and the anomaly path length and score,
  whichever scorer produced them.
* Cost: native `BundleModel.predict` on the deployed model takes 28 µs/call. The checks add about 0.1 µs
  (predict) and about 1.2 µs (contributions).

**3. NaN-aware comparisons.**
* `pyscorer.max_abs_difference` returns `+inf` for any NaN or ∞ on either side, including `inf` vs `inf`, and for
  a shape mismatch (no silent broadcasting).
* `_parity_gap` uses it, and a `ModelOutputError` from the native side counts as an infinite gap. One from the
  Python side propagates and the bundle does not load.
* `_native_scorers` uses a NaN-aware max and closes native handles on every exception.
* `verify_export_parity` uses the same helper.

**4. Tests.**
* `tests/ml_serving/test_output_bound.py` (41 tests):
  * the definition and boundary pairs;
  * a Hypothesis soundness property;
  * the writer, exporter and learning-rate refusals;
  * crafted bundles signed with the suite's `signing_key`: the overflow PoC, NaN leaf, `inf` and `1e309`
    thresholds, an over-bound and a within-bound huge-but-finite model, and an unbounded anomaly model;
  * fail-closed runtime checks with the Python bound bypassed, covering both the silent-1 and silent-0 directions
    and `paycheck.risk.assess`;
  * NaN-aware parity.
* `tests/native/test_native_output_checks.py`: C++ enforcement of every `output_bound_*` corpus case.
  * 600-model boundary differential: 457 accepted, 143 rejected, 0 disagreements, accepted ones bit-identical.
  * Status mapping; a fake pre-1.1.0 library returning `PC_OK` with NaN and ∞.
  * The C++ bound holding when the Python bound is bypassed, with a logged fallback to Python.
  * A native scorer returning NaN is now disabled. The old `max()` would have kept it.
* Corpus: 3 new valid seeds (at the bound and huge-but-finite) and 8 new malformed cases (`output_bound_*`). The
  reviewer's PoC is one of them.
* C++:
  * `test_pctree.cpp`: definition, boundary rounding, internal values, iforest, outputs finite at the bound.
  * `test_capi.cpp`: version, bound through the ABI, heap-scratch path with 600 features.
  * New `test_capi_unbounded.cpp`: compiles `capi.cpp` with the bound removed and asserts that `predict`,
    `contributions` and `batch` all return −6 and write nothing. The bypass macro needs a second, test-only
    definition, otherwise `capi.cpp` does not compile, so the shipped library cannot lose the bound by accident.
* Fuzz harness: new invariants (accepted ⇒ `W ≤ 1e30`; `|raw|`, `|bias|`, `Σ|contrib| ≤ W`; `predict_batch` valid)
  and boundary or huge tokens. The Python differential mutator gained the same tokens.

## B9: the library check was weaker than StrictModes (LOW, fixed)

`paycheck/ml/native.py` now loads only through `_open_library`. The module docstring has the full rationale. The
policy:
* The path must be absolute (CWE-427) and must not end in `/`.
* It is resolved like the kernel does (≤ 40 symlinks, `..` resolved physically), but component by component from
  `/` with `openat(O_PATH|O_NOFOLLOW)`. Each check therefore applies to the descriptor that is traversed next,
  with no stat/use window. This is the "realpath, then check ancestors" step without `realpath`'s race.
* Every directory up to `/`: owner root or euid, and not group- or world-writable. Exception: a **root-owned
  sticky** directory may be *traversed*, but may not hold the library or a followed symlink.
* Symlinks: they must be owned by root or euid, sit in a directory nobody else can write, and are read via their
  own descriptor.
* The file is opened `O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK`. A FIFO is refused, never blocks. `fstat` must
  show the same inode as the probe, a regular file, owner root or euid, and no group or world write.
* `dlopen("/proc/self/fd/<n>")`, then close.
  * **Finding:** glibc returns an already-loaded object whose *name* matches, without opening the file. Verified
    here: two different files loaded through a reused fd number gave the same handle.
  * Load names are therefore unique per process (`F_DUPFD_CLOEXEC` past every number used so far).
* The version prefix is checked as before. A refusal is logged at INFO exactly as before, with a path-free reason,
  and falls back to Python.

**Sticky decision.** OpenSSH has no sticky exception and stops at `$HOME`. Here the walk goes to `/`.
* Why the exception is safe: in a sticky directory only an entry's owner, the directory's owner or root can rename
  or remove that entry. Below a root-owned one, an attacker can neither replace our entry nor plant one we would
  accept, because their entry is owned by them.
* Why it is needed: pytest's `tmp_path` and CI scratch live under `/tmp`.
* Where it does not apply: the library's own directory, and the directory of a followed link. There the *name*
  could be pre-empted, for example by a hard link to a root-owned file where `fs.protected_hardlinks=0`.

Docker (`/app/native/build`, root-owned 0755) and CI (`$GITHUB_WORKSPACE`) satisfy the policy.

Tests are in `tests/native/test_library_loading.py`: group-writable parent and ancestor; world-writable;
group- or world-writable file; foreign-owned ancestor, file and sticky directory (the reviewer's 0775 / uid 1234
PoC); root-owned sticky traversal accepted but direct placement refused; trusted, relative, absolute and `..`
symlinks; untrusted, sticky and loop symlinks; relative, missing, FIFO, directory and trailing-slash paths; the
swap test; unique load names; logging and fallback; the real library. The **swap test** replaces the checked file
with a symlink to a non-ELF file inside a wrapped `CDLL`. It asserts that `CDLL` received `/proc/self/fd/<n>` for
the checked inode, that the real library loaded, and that `/proc/self/maps` shows the checked inode. The root-only
cases ran here, as uid 0.

## Results (this checkout, 2026-11-25, 2 shared vCPUs, everything niced)

| Check | Result |
|---|---|
| `python -m pytest -q -p no:cacheprovider tests/native tests/ml tests/ml_serving -x` | 455 passed, 0 skipped (baseline 381), with `test_ctest_suites_pass` deselected; that wrapper fails only on the stale `native/build-sanitize` (below) |
| ctest, GCC 13 release, out of tree | 5/5 (new `pctree_capi_unbounded`) |
| ctest, GCC 13 + ASan/UBSan (+float-cast-overflow, float-divide-by-zero), strict `ASAN_OPTIONS` | 5/5 |
| ctest, clang 18 (`-Werror`) | 5/5. The clang library is bit-identical on the deployed model and the differentials. |
| Fuzz replay, ASan/UBSan, 30,000 mutations per input (140 inputs incl. the reviewer's seed), 67 s | 4,200,140 executions, no violation |
| The reviewer's `pctree_fuzz_ext.cpp` rebuilt against the new header, ASan/UBSan, 44 s | 2,800,140 executions, no violation (it previously aborted on the seed) |
| Python/C++ mutation differential (6,000 mutants) | 564 accepted, 5,436 rejected (18 by the bound), 0 disagreements |
| `ruff`, `mypy`, `bandit` on the changed modules | clean |
| Reviewer PoCs | `poc_overflow.py`: refused at parse (`ModelFormatError … output bound`). `libdir/`: refused (owned by another user). |

**Native builds.** The Python tests load `native/build/libpaycheck_scorer.so`. It was rebuilt at the very end with
`rm -rf native/build && scripts/build-native.sh release --build-dir native/build --test`. The `rm` was needed
because the script selects Ninja while the old directory was Makefiles-configured; the Dockerfile does the same.
The result: version 1.1.0, ctest 5/5, every check of `scripts/check-elf-hardening.sh` ok (CET included), and only
the `pc_*` symbols exported.

**`native/build-sanitize` was not rebuilt** (not cleared for in-place changes). It still holds the pre-fix
binaries. `test_ctest_suites_pass` runs its ctest, and there the old parser accepts the 8 new `output_bound_*`
cases and the old fuzz harness aborts on the B8 seed. To clear it, run
`rm -rf native/build-sanitize && JOBS=2 scripts/build-native.sh sanitize --build-dir native/build-sanitize --test`.
The equivalent out-of-tree ASan/UBSan build passed 5/5.

## Open items / requests

1. **Resolved.** `docs/specs/MODEL_FORMAT.md` is now self-contained. Its "Native C ABI" section documents:
   * ABI 1.1.0;
   * `PC_ERR_NON_FINITE_OUTPUT` (−6) and the guarantee that nothing is written on error;
   * the descriptor-based loader rules, including the sticky-ancestor policy, the `umask 002` consequence and the
     FUSE residual.

   Loading-order step 7 states the NaN-aware parity rule.
2. `docs/handoff/serving.md` §0 and §8 test counts are now stale. Round-2 numbers are here.
3. Developers with `umask 002` (Ubuntu user-private groups) get group-writable build directories. Those libraries
   are refused and logged, and the Python scorer is used. Debian's OpenSSH patches in a user-private-group
   exception; I did not, to keep the rule simple. The fix is `chmod g-w`.
4. Residual risk: the ownership checks trust kernel-reported metadata. A FUSE mount with `allow_other` controlled
   by an unprivileged user defeats them, as it defeats OpenSSH.
5. Out of scope: plausibility bounds beyond finiteness, for example iforest values ≤ depth + c(ψ). A malicious
   signer can still choose any finite model. The hard rules remain the floor.
