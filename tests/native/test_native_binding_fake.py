"""Drive the ctypes binding with a stand-in library, so the coverage job does not need the .so."""

from __future__ import annotations

import ctypes
from pathlib import Path
from types import SimpleNamespace

import numpy as np
import pytest

from paycheck.ml import native as native_module
from paycheck.ml.native import NativeError, NativeLibrary
from paycheck.ml.pyscorer import ModelOutputError


def _call(body):
    def wrapper(*args: object, **kwargs: object) -> object:
        return body(*args, **kwargs)

    return wrapper


def _library(predict_status: int = 0, version: bytes = b"pctree/1 mock", load_handle: int = 7) -> SimpleNamespace:
    def predict(_handle: object, _row: object, _count: object, raw_p: object, final_p: object) -> int:
        ctypes.cast(raw_p, ctypes.POINTER(ctypes.c_double))[0] = 0.2
        ctypes.cast(final_p, ctypes.POINTER(ctypes.c_double))[0] = 0.4
        return predict_status

    def contributions(_handle: object, _row: object, _count: object, _out: object, bias_p: object) -> int:
        ctypes.cast(bias_p, ctypes.POINTER(ctypes.c_double))[0] = 0.1
        return predict_status

    def batch(_handle: object, _data: object, rows: int, _count: object, out: object) -> int:
        view = ctypes.cast(out, ctypes.POINTER(ctypes.c_double))
        for index in range(rows):
            view[index] = 0.3
        return predict_status

    def count_load(*args: object) -> int:
        err = args[3]
        err.value = b"rejected"  # type: ignore[attr-defined]
        return 0

    return SimpleNamespace(
        pc_version=_call(lambda: version),
        pc_model_num_features=_call(lambda _handle: 2),
        pc_model_kind=_call(lambda _handle: 1),
        pc_model_free=_call(lambda _handle: None),
        pc_model_load_with_schema=_call(lambda *_args: load_handle),
        pc_model_load=_call(count_load),
        pc_model_predict=_call(predict),
        pc_model_contributions=_call(contributions),
        pc_model_predict_batch=_call(batch),
    )


def _open(monkeypatch, library: SimpleNamespace, tmp_path: Path) -> NativeLibrary:
    directory = tmp_path / "lib"
    directory.mkdir(parents=True)
    directory.chmod(0o755)
    path = directory / "libpaycheck_scorer.so"
    path.write_bytes(b"not an ELF object\n")
    path.chmod(0o755)
    monkeypatch.setattr(native_module, "_dlopen_descriptor", lambda _fd: library)
    return NativeLibrary(path)


def test_a_stand_in_library_scores_and_then_refuses_a_closed_model(monkeypatch, tmp_path: Path) -> None:
    library = _open(monkeypatch, _library(), tmp_path)
    assert library.version.startswith(native_module.ABI_PREFIX)
    model = library.load_model(b"model-text", feature_names=["amount", "age"])
    assert model.kind == "gb" and model.n_features == 2
    assert model.predict([0.0, 1.0]) == (0.2, 0.4)
    contributions, bias = model.contributions([0.0, 1.0])
    assert bias == 0.1 and contributions.shape == (2,)
    assert list(model.predict_batch([[0.0, 1.0], [0.2, 0.3]])) == [0.3, 0.3]
    assert list(model.predict_batch(np.zeros((0, 2)))) == []
    model.close()
    model.close()
    with pytest.raises(NativeError, match="closed"):
        model.predict([0.0, 1.0])
    fresh = _open(monkeypatch, _library(), tmp_path / "shape").load_model(b"model-text", feature_names=["amount", "age"])
    with pytest.raises(ValueError, match="shape"):
        fresh.predict([0.0])


def test_the_binding_reports_parser_and_status_failures(monkeypatch, tmp_path: Path) -> None:
    library = _open(monkeypatch, _library(), tmp_path)
    with pytest.raises(TypeError, match="bytes"):
        library.load_model("not-bytes", feature_names=["a"])  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="feature_names"):
        library.load_model(b"model")
    with pytest.raises(NativeError, match="rejected"):
        library.load_model(b"model", n_features=2)
    with pytest.raises(NativeError, match="ABI"):
        _open(monkeypatch, _library(version=b"other"), tmp_path / "abi")

    finite = _open(monkeypatch, _library(predict_status=native_module.PC_ERR_NON_FINITE), tmp_path / "finite")
    model = finite.load_model(b"model", feature_names=["a", "b"])
    with pytest.raises(ValueError, match="finite"):
        model.predict([0.0, 1.0])
    output = _open(monkeypatch, _library(predict_status=native_module.PC_ERR_NON_FINITE_OUTPUT), tmp_path / "output")
    model = output.load_model(b"model", feature_names=["a", "b"])
    with pytest.raises(ModelOutputError):
        model.contributions([0.0, 1.0])
    unknown = _open(monkeypatch, _library(predict_status=-99), tmp_path / "unknown")
    model = unknown.load_model(b"model", feature_names=["a", "b"])
    with pytest.raises(NativeError, match="unknown native scorer status"):
        model.predict_batch([[0.0, 1.0]])
