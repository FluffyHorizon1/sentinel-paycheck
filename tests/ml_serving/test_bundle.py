"""Signed bundle lifecycle and supply-chain attacks: every tampering attempt must fail closed."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import stat
from pathlib import Path

import numpy as np
import paycheck_tests_support as support
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from paycheck.canonical import canonical_json
from paycheck.config import settings_for_tests
from paycheck.contracts import FEATURE_NAMES, FeatureVector
from paycheck.crypto.signing import public_key_bytes, sign
from paycheck.errors import ConfigurationError, IntegrityFailure
from paycheck.interfaces import LoadedModel
from paycheck.ml import export as export_module
from paycheck.ml.export import (
    ExportError,
    generate_model_signing_key,
    load_signing_key,
    public_key_b64,
    save_signing_key,
)
from paycheck.ml.serving import MANIFEST_DOMAIN, load_current_model, load_model_bundle


def _pub(key: Ed25519PrivateKey) -> bytes:
    return public_key_bytes(key)


def _resign(bundle: Path, key: Ed25519PrivateKey, *, mutate=None, raw: bytes | None = None) -> None:
    """Rewrite manifest.json (mutated, or raw bytes) and re-sign it with the *legitimate* key.

    This models a compromised build pipeline or a signer tricked into signing a bad manifest, and checks
    that the post-signature validation still refuses it.
    """
    manifest = json.loads((bundle / "manifest.json").read_bytes())
    if mutate is not None:
        mutate(manifest)
    data = raw if raw is not None else canonical_json(manifest)
    (bundle / "manifest.json").write_bytes(data)
    (bundle / "manifest.sig").write_bytes(base64.b64encode(sign(key, MANIFEST_DOMAIN, data)) + b"\n")


def _flip(path: Path, offset: int = -10) -> None:
    data = bytearray(path.read_bytes())
    data[offset] ^= 0x01
    path.write_bytes(bytes(data))


# ---------------------------------------------------------------------------------------------------
# Happy path
# ---------------------------------------------------------------------------------------------------


def test_bundle_layout_and_manifest(bundle: Path, signing_key: Ed25519PrivateKey) -> None:
    root = bundle.parent
    assert sorted(p.name for p in bundle.iterdir()) == ["anomaly.pctree", "classifier.pctree", "manifest.json",
                                                         "manifest.sig"]
    assert (root / "CURRENT").read_text() == "gb-test-0001\n"
    assert not [p for p in root.iterdir() if p.name.startswith(".")]  # no staging leftovers
    umask = os.umask(0)
    os.umask(umask)
    assert stat.S_IMODE(bundle.stat().st_mode) == 0o750 & ~umask
    assert stat.S_IMODE((bundle / "classifier.pctree").stat().st_mode) == 0o640 & ~umask
    data = (bundle / "manifest.json").read_bytes()
    manifest = json.loads(data)
    assert canonical_json(manifest) == data
    assert manifest["format"] == "PCTREE/1" and manifest["model_id"] == "gb-test-0001"
    assert manifest["classifier"]["sha256"] == hashlib.sha256((bundle / "classifier.pctree").read_bytes()).hexdigest()
    assert manifest["anomaly"]["threshold"] == "0.6" and manifest["hold_threshold"] == 55
    assert manifest["training"]["exporter"] == "paycheck.ml.export/1" and manifest["training"]["sklearn"].startswith("1.9")


@pytest.mark.parametrize("prefer_native", [False, True])
def test_load_and_predict_matches_sklearn_pipeline(bundle: Path, signing_key, gb_models, prefer_native: bool) -> None:
    model = load_model_bundle(bundle, public_key=_pub(signing_key), prefer_native=prefer_native)
    assert isinstance(model, LoadedModel)
    assert model.sha256 == hashlib.sha256((bundle / "manifest.json").read_bytes()).hexdigest()
    assert model.hold_threshold == 55 and model.anomaly_threshold == 0.6
    xs, ys = gb_models.calibration
    rows = gb_models.x[:40]
    expected_p = np.interp(gb_models.classifier.predict_proba(rows)[:, 1], xs, ys)
    expected_anomaly = -gb_models.anomaly.score_samples(rows)
    for row, p, a in zip(rows, expected_p, expected_anomaly, strict=True):
        out = model.predict(FeatureVector(values=tuple(float(v) for v in row)))
        assert abs(out.probability - p) <= 1e-12
        assert abs(out.anomaly_score - a) <= 1e-12
        assert tuple(out.contributions) == FEATURE_NAMES
    probabilities, anomaly = model.predict_batch(rows)
    assert float(np.max(np.abs(probabilities - expected_p))) <= 1e-12
    assert float(np.max(np.abs(anomaly - expected_anomaly))) <= 1e-12


def test_load_current_model(tmp_path: Path, gb_models, signing_key) -> None:
    models = tmp_path / "models"
    settings = settings_for_tests(model_dir=models, model_public_key=_pub(signing_key))
    assert load_current_model(settings) is None  # nothing deployed yet (directory absent)
    support.make_bundle(models, gb_models, signing_key, model_id="gb-first-01")
    assert load_current_model(settings).model_id == "gb-first-01"
    support.make_bundle(models, gb_models, signing_key, model_id="gb-second-02", make_current=False)
    assert load_current_model(settings).model_id == "gb-first-01"
    support.make_bundle(models, gb_models, signing_key, model_id="gb-third-03")
    assert load_current_model(settings).model_id == "gb-third-03"
    with pytest.raises(ConfigurationError):
        load_current_model(settings_for_tests(model_dir=models))  # deployed model, no verification key


def test_rules_only_bundle_without_anomaly(tmp_path: Path, rf_models, signing_key) -> None:
    path = support.make_bundle(tmp_path / "m", rf_models, signing_key, model_id="rf-test-01", with_anomaly=False)
    model = load_model_bundle(path, public_key=_pub(signing_key))
    assert model.anomaly is None and model.anomaly_threshold is None
    out = model.predict(support.vector())
    assert out.anomaly_score is None and 0.0 <= out.probability <= 1.0
    assert json.loads((path / "manifest.json").read_bytes())["anomaly"] is None


def test_predict_rejects_foreign_vectors(bundle: Path, signing_key) -> None:
    model = load_model_bundle(bundle, public_key=_pub(signing_key))
    foreign = FeatureVector(schema_hash="0" * 64, values=(0.0,) * len(FEATURE_NAMES))
    with pytest.raises(IntegrityFailure):
        model.predict(foreign)
    with pytest.raises(TypeError):
        model.predict((0.0,) * len(FEATURE_NAMES))  # type: ignore[arg-type]


# ---------------------------------------------------------------------------------------------------
# Tampering and supply-chain attacks
# ---------------------------------------------------------------------------------------------------

@pytest.mark.security
@pytest.mark.parametrize("name", ["classifier.pctree", "anomaly.pctree"])
def test_flipped_model_byte_is_detected(bundle: Path, signing_key, name: str) -> None:
    _flip(bundle / name)
    with pytest.raises(IntegrityFailure) as info:
        load_model_bundle(bundle, public_key=_pub(signing_key))
    assert "SHA-256" in info.value.detail


@pytest.mark.security
def test_flipped_manifest_or_signature_is_detected(bundle: Path, signing_key) -> None:
    pristine = {name: (bundle / name).read_bytes() for name in ("manifest.json", "manifest.sig")}
    _flip(bundle / "manifest.json", offset=40)
    with pytest.raises(IntegrityFailure):
        load_model_bundle(bundle, public_key=_pub(signing_key))
    (bundle / "manifest.json").write_bytes(pristine["manifest.json"])
    signature = bytearray(base64.b64decode(pristine["manifest.sig"]))
    signature[5] ^= 0x80
    (bundle / "manifest.sig").write_bytes(base64.b64encode(bytes(signature)) + b"\n")
    with pytest.raises(IntegrityFailure) as info:
        load_model_bundle(bundle, public_key=_pub(signing_key))
    assert "signature" in info.value.detail
    for bad in (b"not base64!\n", b"", base64.b64encode(b"x" * 63) + b"\n", pristine["manifest.sig"] + b"\n"):
        (bundle / "manifest.sig").write_bytes(bad)
        with pytest.raises(IntegrityFailure):
            load_model_bundle(bundle, public_key=_pub(signing_key))


@pytest.mark.security
def test_wrong_key_and_domain_separation(bundle: Path, signing_key) -> None:
    with pytest.raises(IntegrityFailure):
        load_model_bundle(bundle, public_key=_pub(Ed25519PrivateKey.generate()))
    with pytest.raises(ConfigurationError):
        load_model_bundle(bundle, public_key=b"\x00" * 31)
    data = (bundle / "manifest.json").read_bytes()  # a valid signature for another purpose must not verify
    (bundle / "manifest.sig").write_bytes(base64.b64encode(sign(signing_key, b"PAYCHECK-APPROVAL-V1", data)))
    with pytest.raises(IntegrityFailure):
        load_model_bundle(bundle, public_key=_pub(signing_key))


SIGNED_BUT_INVALID = {
    "schema_hash": (lambda m: m.update(feature_schema_hash="0" * 64), "feature_schema_hash"),
    "feature_names_reordered": (lambda m: m.update(feature_names=m["feature_names"][::-1]), "feature_names"),
    "model_id_mismatch": (lambda m: m.update(model_id="gb-other-0001"), "directory"),
    "model_id_traversal": (lambda m: m.update(model_id="../gb-test-0001"), "model_id"),
    "format": (lambda m: m.update(format="PCTREE/2"), "format"),
    "extra_key": (lambda m: m.update(extra="1"), "keys"),
    "missing_key": (lambda m: m.pop("metrics"), "keys"),
    "hold_bool": (lambda m: m.update(hold_threshold=True), "hold_threshold"),
    "hold_range": (lambda m: m.update(hold_threshold=101), "hold_threshold"),
    "anomaly_threshold_range": (lambda m: m["anomaly"].update(threshold="1.5"), "threshold"),
    "anomaly_threshold_nan": (lambda m: m["anomaly"].update(threshold="nan"), "threshold"),
    "classifier_path": (lambda m: m["classifier"].update(file="../classifier.pctree"), "unexpected file"),
    "classifier_kind": (lambda m: m["classifier"].update(kind="iforest"), "kind"),
    "classifier_kind_mismatch": (lambda m: m["classifier"].update(kind="rf"), "kind does not match"),
    "sha_uppercase": (lambda m: m["classifier"].update(sha256=m["classifier"]["sha256"].upper()), "sha256"),
    "created_naive": (lambda m: m.update(created_at="2026-11-25T13:00:00"), "created_at"),
    "metrics_non_string": (lambda m: m["metrics"].update(test_recall=1), "metrics"),
    "metrics_control_chars": (lambda m: m["metrics"].update(note="a\nb"), "metrics"),
}


@pytest.mark.security
@pytest.mark.parametrize("case", SIGNED_BUT_INVALID, ids=list(SIGNED_BUT_INVALID))
def test_signed_but_invalid_manifest_is_refused(bundle: Path, signing_key, case: str) -> None:
    mutate, fragment = SIGNED_BUT_INVALID[case]
    _resign(bundle, signing_key, mutate=mutate)
    with pytest.raises(IntegrityFailure) as info:
        load_model_bundle(bundle, public_key=_pub(signing_key))
    assert fragment in info.value.detail


@pytest.mark.security
@pytest.mark.parametrize(
    ("raw", "fragment"),
    [
        (lambda d: json.dumps(json.loads(d), indent=2).encode(), "canonical"),
        (lambda d: d.replace(b'"hold_threshold":55', b'"hold_threshold":55,"hold_threshold":0'), "duplicate"),
        (lambda d: d.replace(b'"hold_threshold":55', b'"hold_threshold":55.0'), "float"),
        (lambda d: d.replace(b'"hold_threshold":55', b'"hold_threshold":NaN'), "float"),
        (lambda d: b"\xff" + d, "UTF-8"),
        (lambda d: b"[" * 100000 + b"]" * 100000, "JSON"),
    ],
    ids=["pretty_printed", "duplicate_key", "float", "nan", "not_utf8", "deep_nesting"],
)
def test_non_canonical_signed_manifest_is_refused(bundle: Path, signing_key, raw, fragment: str) -> None:
    _resign(bundle, signing_key, raw=raw((bundle / "manifest.json").read_bytes()))
    with pytest.raises(IntegrityFailure) as info:
        load_model_bundle(bundle, public_key=_pub(signing_key))
    assert fragment in info.value.detail


@pytest.mark.security
def test_signed_hash_of_malformed_model_is_refused(bundle: Path, signing_key) -> None:
    """Even a correctly hashed *and* signed model file is parsed with the full hardening rules."""
    malicious = (support.CORPUS_DIR / "malformed" / "node_child_before_parent_cycle.pctree").read_bytes()
    (bundle / "classifier.pctree").write_bytes(malicious)
    _resign(bundle, signing_key, mutate=lambda m: m["classifier"].update(sha256=hashlib.sha256(malicious).hexdigest()))
    with pytest.raises(IntegrityFailure) as info:
        load_model_bundle(bundle, public_key=_pub(signing_key))
    assert "PCTREE/1 validation" in info.value.detail
    assert "node" not in str(info.value)  # the public message never carries details


@pytest.mark.security
def test_symlinks_fifos_and_oversized_files_are_refused(bundle: Path, signing_key, tmp_path: Path) -> None:
    pub = _pub(signing_key)
    real = bundle / "classifier.pctree"
    stash = tmp_path / "classifier.copy"
    shutil.copy(real, stash)
    real.unlink()
    os.symlink(stash, real)
    with pytest.raises(IntegrityFailure) as info:
        load_model_bundle(bundle, public_key=pub)
    assert "opened safely" in info.value.detail
    real.unlink()
    os.mkfifo(real)  # would block a naive open(); must be refused immediately
    with pytest.raises(IntegrityFailure) as info:
        load_model_bundle(bundle, public_key=pub)
    assert "regular file" in info.value.detail
    real.unlink()
    shutil.copy(stash, real)
    (bundle / "manifest.json").write_bytes(b" " * (1024 * 1024 + 1))
    with pytest.raises(IntegrityFailure) as info:
        load_model_bundle(bundle, public_key=pub)
    assert "size limit" in info.value.detail
    linked = bundle.parent / "gb-link-0001"
    os.symlink(bundle, linked)
    with pytest.raises(IntegrityFailure) as info:
        load_model_bundle(linked, public_key=pub)
    assert "symlinks" in info.value.detail


@pytest.mark.security
@pytest.mark.parametrize(
    "content",
    [b"../gb-test-0001\n", b"../../etc\n", b"gb-test-0001/../x\n", b"/abs/path\n", b"\n", b"", b"GB-TEST-0001\n",
     b"gb-test-0001\n\n", b"gb-test-0001 \n", b"a" * 65 + b"\n", b"ab\n", b"-leading-dash\n", "gb-tést\n".encode(),
     b"gb-test-0001\x00\n"],
    ids=lambda c: repr(c)[:24],
)
def test_current_file_cannot_traverse(bundle: Path, signing_key, content: bytes) -> None:
    (bundle.parent / "CURRENT").write_bytes(content)
    settings = settings_for_tests(model_dir=bundle.parent, model_public_key=_pub(signing_key))
    with pytest.raises(IntegrityFailure) as info:
        load_current_model(settings)
    assert "CURRENT" in info.value.detail


@pytest.mark.security
def test_current_symlink_and_dangling_reference(bundle: Path, signing_key, tmp_path: Path) -> None:
    root = bundle.parent
    settings = settings_for_tests(model_dir=root, model_public_key=_pub(signing_key))
    target = tmp_path / "elsewhere"
    target.write_text("gb-test-0001\n")
    (root / "CURRENT").unlink()
    os.symlink(target, root / "CURRENT")
    with pytest.raises(IntegrityFailure):
        load_current_model(settings)
    (root / "CURRENT").unlink()
    (root / "CURRENT").write_text("gb-missing-0001\n")
    with pytest.raises(IntegrityFailure) as info:
        load_current_model(settings)
    assert "does not exist" in info.value.detail


@pytest.mark.security
def test_renamed_bundle_copy_is_refused(bundle: Path, signing_key) -> None:
    copy = bundle.parent / "gb-renamed-0001"
    shutil.copytree(bundle, copy)
    with pytest.raises(IntegrityFailure) as info:
        load_model_bundle(copy, public_key=_pub(signing_key))
    assert "directory" in info.value.detail


# ---------------------------------------------------------------------------------------------------
# Export-side validation and key handling
# ---------------------------------------------------------------------------------------------------


def test_export_refuses_overwrite_and_bad_arguments(bundle: Path, gb_models, signing_key) -> None:
    root = bundle.parent
    with pytest.raises(FileExistsError):
        support.make_bundle(root, gb_models, signing_key, model_id="gb-test-0001")
    assert not [p for p in root.iterdir() if p.name.startswith(".")]
    bad = [
        dict(model_id="../escape"), dict(model_id="UPPER-case"), dict(hold_threshold=101), dict(hold_threshold=True),
        dict(anomaly_threshold=1.5), dict(anomaly_threshold=float("nan")),
    ]
    for kwargs in bad:
        with pytest.raises(ExportError):
            support.make_bundle(root, gb_models, signing_key, **{"model_id": "gb-ok-0002", **kwargs})
    with pytest.raises(ExportError, match="requires an anomaly model"):
        export_module.export_bundle(root, classifier=gb_models.classifier, calibration=None, anomaly=None,
                                    anomaly_threshold=0.5, hold_threshold=50, metrics={}, training={},
                                    signing_key=signing_key)
    with pytest.raises(ExportError):
        export_module.export_bundle(root, classifier=gb_models.classifier, calibration=None, anomaly=None,
                                    anomaly_threshold=None, hold_threshold=50, metrics={"k": 1}, training={},
                                    signing_key=signing_key)
    from datetime import datetime

    with pytest.raises(ExportError, match="timezone"):
        export_module.export_bundle(root, classifier=gb_models.classifier, calibration=None, anomaly=None,
                                    anomaly_threshold=None, hold_threshold=50, metrics={}, training={},
                                    signing_key=signing_key, created_at=datetime(2026, 1, 1))
    assert (root / "CURRENT").read_text() == "gb-test-0001\n"


def test_signing_key_files(tmp_path: Path, capsys) -> None:
    key = generate_model_signing_key()
    path = tmp_path / "model-signing.pem"
    save_signing_key(key, path)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert public_key_b64(load_signing_key(path)) == public_key_b64(key)
    with pytest.raises(FileExistsError):
        save_signing_key(key, path)  # never overwrites
    path.chmod(0o644)
    with pytest.raises(ConfigurationError):
        load_signing_key(path)
    path.chmod(0o600)
    link = tmp_path / "link.pem"
    os.symlink(path, link)
    with pytest.raises(ConfigurationError):
        load_signing_key(link)
    encrypted = tmp_path / "encrypted.pem"
    save_signing_key(key, encrypted, passphrase=b"correct horse battery staple")
    assert b"ENCRYPTED" in encrypted.read_bytes()
    with pytest.raises(ConfigurationError):
        load_signing_key(encrypted)
    assert public_key_b64(load_signing_key(encrypted, passphrase=b"correct horse battery staple")) == public_key_b64(key)
    assert export_module.main(["keygen", "--out", str(tmp_path / "cli.pem")]) == 0
    printed = capsys.readouterr()
    assert printed.out.startswith("PAYCHECK_MODEL_PUBLIC_KEY=") and "PRIVATE" not in printed.out + printed.err
    assert len(base64.b64decode(printed.out.strip().split("=", 1)[1])) == 32


@pytest.mark.security
def test_signed_manifest_with_giant_integer_is_refused(bundle: Path, signing_key) -> None:
    data = (bundle / "manifest.json").read_bytes().replace(b'"hold_threshold":55', b'"hold_threshold":' + b"9" * 5000)
    _resign(bundle, signing_key, raw=data)
    with pytest.raises(IntegrityFailure):
        load_model_bundle(bundle, public_key=_pub(signing_key))


@pytest.mark.security
def test_rollback_protection_allow_list(tmp_path: Path, gb_models, signing_key) -> None:
    models = tmp_path / "models"
    pub = _pub(signing_key)
    old = support.make_bundle(models, gb_models, signing_key, model_id="gb-old-0001")
    new = support.make_bundle(models, gb_models, signing_key, model_id="gb-new-0002")  # CURRENT -> new
    old_digest = hashlib.sha256((old / "manifest.json").read_bytes()).hexdigest()
    new_digest = hashlib.sha256((new / "manifest.json").read_bytes()).hexdigest()
    pinned = settings_for_tests(model_dir=models, model_public_key=pub, model_allowed_sha256=(new_digest.upper(),))
    assert load_current_model(pinned).model_id == "gb-new-0002"  # entries are normalised (case, whitespace)
    (models / "CURRENT").write_text("gb-old-0001\n")  # an attacker rolls CURRENT back to an older signed bundle
    with pytest.raises(IntegrityFailure) as info:
        load_current_model(pinned)
    assert "model_allowed_sha256" in info.value.detail and old_digest[:16] in info.value.detail
    # Without an allow-list the rollback succeeds by design (CURRENT is unsigned); model_sha256 is audited.
    assert load_current_model(settings_for_tests(model_dir=models, model_public_key=pub)).model_id == "gb-old-0001"
    both = settings_for_tests(model_dir=models, model_public_key=pub, model_allowed_sha256=(old_digest, f" {new_digest} "))
    assert load_current_model(both).model_id == "gb-old-0001"
    with pytest.raises(IntegrityFailure):
        load_model_bundle(old, public_key=pub, allowed_sha256=(new_digest,))
    assert load_model_bundle(old, public_key=pub, allowed_sha256=[old_digest]).model_id == "gb-old-0001"


@pytest.mark.security
@pytest.mark.parametrize("bad", [("not-a-digest",), ("0" * 63,), ("0" * 65,), ("g" * 64,), ("",)])
def test_malformed_allow_list_is_a_configuration_error(tmp_path: Path, signing_key, bad) -> None:
    empty = settings_for_tests(model_dir=tmp_path / "none", model_public_key=_pub(signing_key), model_allowed_sha256=bad)
    with pytest.raises(ConfigurationError):
        load_current_model(empty)  # validated even before any model is deployed
    with pytest.raises(ConfigurationError):
        load_model_bundle(tmp_path / "none", public_key=_pub(signing_key), allowed_sha256=bad)


def test_bare_string_allow_list_is_refused(tmp_path: Path, signing_key) -> None:
    with pytest.raises(ConfigurationError):  # iterating a str yields characters, never valid digests
        load_model_bundle(tmp_path, public_key=_pub(signing_key), allowed_sha256="0" * 64)


def test_prefer_native_scorer_setting_is_honoured(tmp_path: Path, gb_models, signing_key) -> None:
    models = tmp_path / "models"
    support.make_bundle(models, gb_models, signing_key, model_id="gb-pref-0001")
    python_only = settings_for_tests(model_dir=models, model_public_key=_pub(signing_key), prefer_native_scorer=False)
    model = load_current_model(python_only)
    assert model.scorer_kind == "python"
    assert isinstance(model, LoadedModel) and model.manifest.model_id == "gb-pref-0001"
