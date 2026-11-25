"""Native (C++17) scorer: cross-language parser equivalence, bit-exact parity and binding hardening."""

from __future__ import annotations

import logging
import os
import random
import shutil
import stat
import subprocess
from pathlib import Path

import numpy as np
import paycheck_tests_support as support
import pctree_corpus
import pytest
from sklearn.ensemble import GradientBoostingClassifier, IsolationForest, RandomForestClassifier

from paycheck.config import settings_for_tests
from paycheck.crypto.signing import public_key_bytes
from paycheck.ml import native as native_module
from paycheck.ml.export import export_gradient_boosting, export_isolation_forest, export_random_forest, with_calibration
from paycheck.ml.model_format import ModelFormatError, parse_pctree, write_pctree
from paycheck.ml.native import NativeError
from paycheck.ml.pyscorer import PyScorer, adversarial_probes
from paycheck.ml.serving import load_current_model, load_model_bundle

NAMES = support.CORPUS_NAMES
NATIVE_DIR = Path(__file__).resolve().parents[2] / "native"


def test_corpus_on_disk_is_current() -> None:
    for sub, cases in (("valid", pctree_corpus.valid_cases()), ("malformed", pctree_corpus.malformed_cases())):
        on_disk = {p.stem: p.read_bytes() for p in (support.CORPUS_DIR / sub).glob("*.pctree")}
        assert on_disk == cases, f"regenerate with: python tests/native/pctree_corpus.py ({sub})"


def _python_accepts(data: bytes) -> bool:
    try:
        parse_pctree(data, expected_features=NAMES)
    except ModelFormatError:
        return False
    return True


def _native_accepts(lib, data: bytes):
    try:
        return lib.load_model(data, feature_names=NAMES)
    except NativeError as exc:
        assert "SECRET" not in str(exc)
        return None


def _assert_same_outputs(data: bytes, nat, probes: np.ndarray) -> None:
    py = PyScorer(parse_pctree(data, expected_features=NAMES))
    for row in probes:
        assert py.predict(row) == nat.predict(row)
        contrib_py, bias_py = py.contributions(row)
        contrib_nat, bias_nat = nat.contributions(row)
        assert bias_py == bias_nat and contrib_py.tolist() == contrib_nat.tolist()
    assert py.predict_batch(probes).tolist() == nat.predict_batch(probes).tolist()


@pytest.mark.native
@pytest.mark.security
def test_corpus_verdicts_agree(native_lib) -> None:
    for path in sorted(support.CORPUS_DIR.glob("*/*.pctree")):
        data = path.read_bytes()
        py_ok = _python_accepts(data)
        nat = _native_accepts(native_lib, data)
        assert py_ok == (nat is not None), path.name
        assert py_ok == (path.parent.name == "valid"), path.name
        if nat is not None:
            model = parse_pctree(data, expected_features=NAMES)
            _assert_same_outputs(data, nat, adversarial_probes(model, max_nodes=100, n_random=20, seed=1))
            nat.close()


_INTERESTING = [b"-1", b"0", b"1", b"3", b"00", b"01", b"-0", b"+1", b".5", b"5.", b"1e", b"1e+", b"inf", b"nan",
                b"-inf", b"1e400", b"1e-400", b"2e-324", b"5e-324", b"2.5e-324", b"2.4703282292062327e-324",
                b"1.7976931348623159e+308", b"0e99999999999999999999", b"1" * 20, b"9" * 19, b"65535", b"65536",
                b"2000", b"2001", b"2147483647", b"2147483648", b"-0.0", b"0.5", b"1.5", b"end", b"node", b"", b"\x00",
                b"\xc3\xa9", b"1_0", b"0x10", b"1E5", b"0." + b"1" * 70,
                # B8: finite values whose sums overflow, and values on either side of the 1e30 output bound
                b"1e308", b"-1e308", b"1.7976931348623157e+308", b"1e30", b"-1e30", b"1.0000000000000002e+30",
                b"9.999999999999999e+29", b"3.333333333333333e+29", b"3.333333333333334e+29", b"5e29"]


def _random_double(rng: random.Random) -> bytes:
    """A finite double in canonical repr form: ordinary, tiny, subnormal or a float32 boundary value."""
    choice = rng.randrange(5)
    if choice == 0:
        value = rng.uniform(-3.0, 3.0)
    elif choice == 1:
        value = rng.uniform(0.0, 1.0)
    elif choice == 2:
        value = rng.choice([5e-324, 1e-310, -0.0, 0.0, 1.0, 2.2250738585072014e-308])
    elif choice == 3:
        base = float(np.float32(rng.uniform(-2.0, 2.0)))
        value = float(np.nextafter(base, rng.choice([-np.inf, np.inf])))
    else:
        value = rng.uniform(-1e6, 1e6)
    return repr(value).encode()


def _mutate(data: bytes, rng: random.Random) -> bytes:
    out = bytearray(data)
    for _ in range(rng.randint(1, 4)):
        if not out:
            break
        pos = rng.randrange(len(out))
        op = rng.randrange(9)
        if op == 0:
            out[pos] ^= 1 << rng.randrange(8)
        elif op == 1:
            del out[pos : pos + rng.randint(1, 8)]
        elif op == 2:
            out[pos:pos] = rng.choice([b" ", b"\n", b"-", b".", b"e", b"0", b"9", b"\r", b"\t"])
        elif op == 3:
            out[pos:pos] = out[pos : pos + rng.randint(1, 64)]
        elif op == 4:
            del out[pos:]
        elif op in (5, 6):  # numeric token -> another finite double: keeps most files valid
            start = pos
            while start > 0 and out[start - 1] not in b" \n":
                start -= 1
            end = start
            while end < len(out) and out[end] not in b" \n":
                end += 1
            if b"." in out[start:end]:
                out[start:end] = _random_double(rng)
        else:  # replace one token with an interesting value (most effective at reaching number parsing)
            end = pos
            while end < len(out) and out[end] not in b" \n":
                end += 1
            start = pos
            while start > 0 and out[start - 1] not in b" \n":
                start -= 1
            out[start:end] = rng.choice(_INTERESTING)
    return bytes(out)


@pytest.mark.native
@pytest.mark.security
def test_differential_mutation_parsers_agree(native_lib) -> None:
    """CWE-436: no input may be accepted by one parser and rejected by the other, and accepted inputs
    must evaluate identically in both."""
    rng = random.Random(20261125)
    seeds = [p.read_bytes() for p in sorted((support.CORPUS_DIR / "valid").glob("*.pctree"))]
    probes = np.array([[0.0, 0.0, 0.0], [0.1, -1.25, 2.5], [1.0, -2.0, 0.2], [-3.0, 7.0, 0.1], [1e30, -1e30, 3.0]])
    accepted = rejected = 0
    for i in range(6000):
        data = _mutate(seeds[i % len(seeds)], rng)
        py_ok = _python_accepts(data)
        nat = _native_accepts(native_lib, data)
        assert py_ok == (nat is not None), data[:300]
        if nat is None:
            rejected += 1
            continue
        accepted += 1
        _assert_same_outputs(data, nat, probes)
        nat.close()
    assert accepted > 400 and rejected > 2000  # observed: 553 accepted, 5447 rejected, 0 disagreements


def _sk_models():
    x, y = support.generic_dataset(400, 3, seed=21)
    rf = RandomForestClassifier(n_estimators=15, max_depth=8, random_state=0).fit(x, y)
    gb = GradientBoostingClassifier(n_estimators=40, max_depth=3, random_state=0).fit(x, y)
    iforest = IsolationForest(n_estimators=30, max_samples=64, max_features=0.67, random_state=0).fit(x)
    return x, [
        (rf, export_random_forest(rf, feature_names=NAMES), lambda e, p: e.predict_proba(p)[:, 1]),
        (gb, export_gradient_boosting(gb, feature_names=NAMES), lambda e, p: e.predict_proba(p)[:, 1]),
        (iforest, export_isolation_forest(iforest, feature_names=NAMES), lambda e, p: -e.score_samples(p)),
    ]


@pytest.mark.native
def test_sklearn_python_native_three_way_parity(native_lib) -> None:
    x, models = _sk_models()
    for estimator, model, reference in models:
        data = write_pctree(model).encode()
        nat = native_lib.load_model(data, feature_names=NAMES)
        total = sum(int(np.sum(t.feature >= 0)) for t in model.trees)
        probes = np.vstack([adversarial_probes(model, max_nodes=total, n_random=50, seed=2), x[:100]])
        expected = reference(estimator, probes)
        py_out = PyScorer(model).predict_batch(probes)
        nat_out = nat.predict_batch(probes)
        assert py_out.tolist() == nat_out.tolist()  # bit-for-bit
        assert float(np.max(np.abs(nat_out - expected))) <= 1e-12
        for row in probes[::7]:
            assert nat.predict(row) == PyScorer(model).predict(row)
        nat.close()


@pytest.mark.native
def test_calibrated_model_parity(native_lib) -> None:
    _, models = _sk_models()
    model = with_calibration(models[1][1], ((0.0, 0.3, 0.6, 1.0), (0.01, 0.2, 0.7, 0.99)))
    data = write_pctree(model).encode()
    probes = adversarial_probes(model, max_nodes=200, n_random=40, seed=9)
    _assert_same_outputs(data, native_lib.load_model(data, feature_names=NAMES), probes)


@pytest.mark.native
@pytest.mark.security
def test_binding_rejects_bad_calls(native_lib) -> None:
    data = (support.CORPUS_DIR / "valid" / "gb_small.pctree").read_bytes()
    nat = native_lib.load_model(data, feature_names=NAMES)
    assert nat.n_features == 3 and nat.kind == "gb"
    for bad in ([0.0, 0.0], [0.0, 0.0, 0.0, 0.0], [[0.0, 0.0, 0.0]]):
        with pytest.raises(ValueError, match="shape"):
            nat.predict(bad)
    with pytest.raises(ValueError, match="finite"):
        nat.predict([0.0, float("nan"), 0.0])
    with pytest.raises(ValueError, match="shape"):
        nat.predict_batch(np.zeros((4, 2)))
    strided = np.zeros((3, 6))[:, ::2]  # non-contiguous input is copied, never read with the wrong stride
    assert nat.predict_batch(strided).tolist() == nat.predict_batch(np.zeros((3, 3))).tolist()
    assert nat.predict_batch(np.zeros((0, 3))).shape == (0,)
    nat.close()
    nat.close()  # idempotent
    with pytest.raises(NativeError, match="closed"):
        nat.predict([0.0, 0.0, 0.0])
    with pytest.raises(NativeError, match="rejected"):
        native_lib.load_model(data, feature_names=("f0", "f2", "f1"))
    with pytest.raises(NativeError):
        native_lib.load_model(data, n_features=4)
    with pytest.raises(TypeError):
        native_lib.load_model(data.decode(), feature_names=NAMES)  # type: ignore[arg-type]
    huge = b"PCTREE 1\n" + b"x" * (64 * 1024 * 1024)
    with pytest.raises(NativeError, match="64 MiB"):
        native_lib.load_model(huge, feature_names=NAMES)


@pytest.mark.native
@pytest.mark.security
def test_library_file_permissions_are_enforced(native_lib, tmp_path: Path) -> None:
    copy = tmp_path / "libpaycheck_scorer.so"
    shutil.copy(native_lib.path, copy)
    copy.chmod(0o666)
    assert native_module.load_library(copy) is None  # world-writable code is refused
    safe = tmp_path / "safe" / "libpaycheck_scorer.so"
    safe.parent.mkdir()
    shutil.copy(native_lib.path, safe)
    safe.chmod(0o755)
    assert native_module.load_library(safe) is not None
    open_dir = tmp_path / "open"
    open_dir.mkdir()
    open_dir.chmod(0o777)
    shutil.copy(native_lib.path, open_dir / "libpaycheck_scorer.so")
    (open_dir / "libpaycheck_scorer.so").chmod(0o755)
    assert native_module.load_library(open_dir / "libpaycheck_scorer.so") is None
    assert stat.S_IMODE(open_dir.stat().st_mode) == 0o777


def test_missing_library_falls_back_to_python(tmp_path: Path, monkeypatch, gb_models, signing_key) -> None:
    monkeypatch.setenv(native_module.ENV_VAR, str(tmp_path / "absent" / "libpaycheck_scorer.so"))
    assert native_module.load_library() is None
    bundle = support.make_bundle(tmp_path / "models", gb_models, signing_key, model_id="gb-fallback-01")
    model = load_model_bundle(bundle, public_key=public_key_bytes(signing_key), prefer_native=True)
    assert model.scorer_kind == "python"


@pytest.mark.native
def test_serving_uses_native_and_falls_back_on_parity_failure(native_lib, tmp_path: Path, monkeypatch, gb_models,
                                                              signing_key, caplog) -> None:
    bundle = support.make_bundle(tmp_path / "models", gb_models, signing_key, model_id="gb-native-01")
    model = load_model_bundle(bundle, public_key=public_key_bytes(signing_key))
    assert model.scorer_kind == "native"
    settings = settings_for_tests(model_dir=bundle.parent, model_public_key=public_key_bytes(signing_key))
    assert settings.prefer_native_scorer and load_current_model(settings).scorer_kind == "native"
    vector = support.vector(bank_details_changed=1, urgency_score=0.9)
    python_model = load_model_bundle(bundle, public_key=public_key_bytes(signing_key), prefer_native=False)
    assert model.predict(vector) == python_model.predict(vector)

    original = native_module.NativeModel.predict

    def skewed(self, x):
        raw, final = original(self, x)
        return raw, final + 1e-9

    monkeypatch.setattr(native_module.NativeModel, "predict", skewed)
    with caplog.at_level(logging.WARNING, logger="paycheck.ml.serving"):
        fallback = load_model_bundle(bundle, public_key=public_key_bytes(signing_key))
    assert fallback.scorer_kind == "python"
    assert any("parity check failed" in record.getMessage() for record in caplog.records)
    assert all("PCTREE" not in record.getMessage() for record in caplog.records)


@pytest.mark.native
@pytest.mark.slow
def test_ctest_suites_pass() -> None:
    """Runs the C++ unit, C ABI and fuzz-replay suites (and the ASan/UBSan build when it exists)."""
    ctest = shutil.which("ctest")
    if ctest is None:
        pytest.skip("ctest not installed")
    builds = [d for d in (NATIVE_DIR / "build", NATIVE_DIR / "build-sanitize") if (d / "CTestTestfile.cmake").exists()]
    if not builds:
        pytest.skip("no configured native build directory")
    for build in builds:
        result = subprocess.run([ctest, "--test-dir", str(build), "--output-on-failure"], capture_output=True,
                                text=True, timeout=600, env={**os.environ, "ASAN_OPTIONS": "detect_leaks=1"},
                                check=False)
        assert result.returncode == 0, result.stdout[-4000:] + result.stderr[-2000:]
