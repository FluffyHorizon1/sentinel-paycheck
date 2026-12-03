"""load_library's non-policy failures, which the trust-policy tests do not raise."""

from __future__ import annotations

import logging
import os
from pathlib import Path

from paycheck.ml import native as native_module
from paycheck.ml.native import LibraryRefused, NativeError, default_library_path


def test_default_library_path_honours_the_environment(monkeypatch) -> None:
    monkeypatch.setenv(native_module.ENV_VAR, "/opt/paycheck/lib/libpaycheck_scorer.so")
    assert default_library_path() == Path("/opt/paycheck/lib/libpaycheck_scorer.so")
    monkeypatch.delenv(native_module.ENV_VAR)
    assert default_library_path().name == "libpaycheck_scorer.so"


def test_load_library_logs_a_load_failure_that_is_not_a_policy_refusal(tmp_path: Path, monkeypatch, caplog) -> None:
    target = tmp_path / "libpaycheck_scorer.so"
    target.write_bytes(b"not a library")

    def refuse(_path: object) -> None:
        raise OSError("exec format")

    monkeypatch.setattr(native_module, "NativeLibrary", refuse)
    native_module._cache.pop(os.fspath(target), None)
    try:
        with caplog.at_level(logging.INFO, logger="paycheck.ml.native"):
            assert native_module.load_library(target) is None
            assert native_module.load_library(target) is None
        assert [record.getMessage() for record in caplog.records if record.name == "paycheck.ml.native"] == [
            "native scorer unavailable: library could not be loaded (OSError); using the Python scorer"]
    finally:
        native_module._cache.pop(os.fspath(target), None)


def test_load_library_names_nativeerror_and_attributeerror(tmp_path: Path, monkeypatch, caplog) -> None:
    target = tmp_path / "other.so"
    target.write_bytes(b"x")

    def broken(_path: object) -> None:
        raise NativeError("abi")

    monkeypatch.setattr(native_module, "NativeLibrary", broken)
    native_module._cache.pop(os.fspath(target), None)
    try:
        with caplog.at_level(logging.INFO, logger="paycheck.ml.native"):
            assert native_module.load_library(target) is None
        assert "NativeError" in caplog.text
    finally:
        native_module._cache.pop(os.fspath(target), None)

    other = tmp_path / "attr.so"
    other.write_bytes(b"x")

    def missing(_path: object) -> None:
        raise AttributeError("pc_version")

    monkeypatch.setattr(native_module, "NativeLibrary", missing)
    native_module._cache.pop(os.fspath(other), None)
    try:
        caplog.clear()
        with caplog.at_level(logging.INFO, logger="paycheck.ml.native"):
            assert native_module.load_library(other) is None
        assert "AttributeError" in caplog.text
    finally:
        native_module._cache.pop(os.fspath(other), None)


def test_a_policy_refusal_is_still_a_native_error() -> None:
    assert issubclass(LibraryRefused, NativeError)
