"""Disable the Pillow feature named by CVE-2026-137940.

Pillow's ImageMath integer divide and modulo (``DIV_I`` / ``MOD_I`` in ``_imagingmath.c``) trap with
``SIGFPE`` on ``INT32_MIN`` divided or modulo ``-1``. Mode ``I`` (signed 32-bit) is produced from a TIFF
with ``SampleFormat=2`` and ``BitsPerSample=32``. OSV records the range as introduced ``0``, last affected
``13.0.0``, and no release is fixed (GHSA-rr9w-vmjp-9cg9).

The parser never calls ImageMath. This installs two input-boundary limits so a later caller cannot reach
the trap on an upload: the TIFF opener is unregistered, and ``ImageMath.unsafe_eval`` / ``lambda_eval`` refuse.
"""

from __future__ import annotations

from typing import Any, NoReturn, cast

from PIL import Image, ImageMath

_SAVED: dict[str, object] | None = None
# Pillow 13 exposes unsafe_eval (the old eval) and lambda_eval. Both reach DIV_I / MOD_I.
_IMAGEMATH_ENTRYPOINTS = ("unsafe_eval", "lambda_eval")


def _refuse_imagemath(*_args: object, **_kwargs: object) -> NoReturn:
    raise RuntimeError("ImageMath is disabled (CVE-2026-137940)")


def install_pillow_limits() -> None:
    """Unregister TIFF and refuse ImageMath. Idempotent; safe to call before every decode."""
    global _SAVED

    Image.init()
    if _SAVED is None:
        save_all = getattr(Image, "SAVE_ALL", None)
        _SAVED = {
            "open": Image.OPEN.get("TIFF"),
            "registered": "TIFF" in Image.ID,
            "extension": {ext: fmt for ext, fmt in Image.EXTENSION.items() if fmt == "TIFF"},
            "mime": Image.MIME.get("TIFF"),
            "save": Image.SAVE.get("TIFF"),
            "save_all": save_all.get("TIFF") if isinstance(save_all, dict) else None,
            "entrypoints": {name: getattr(ImageMath, name) for name in _IMAGEMATH_ENTRYPOINTS},
        }
    Image.OPEN.pop("TIFF", None)
    while "TIFF" in Image.ID:
        Image.ID.remove("TIFF")
    Image.EXTENSION = {ext: fmt for ext, fmt in Image.EXTENSION.items() if fmt != "TIFF"}
    Image.MIME = {fmt: mime for fmt, mime in Image.MIME.items() if fmt != "TIFF"}
    Image.SAVE.pop("TIFF", None)
    save_all = getattr(Image, "SAVE_ALL", None)
    if isinstance(save_all, dict):
        save_all.pop("TIFF", None)
    for name in _IMAGEMATH_ENTRYPOINTS:
        setattr(ImageMath, name, _refuse_imagemath)


def restore_pillow_limits() -> None:
    """Put back the TIFF opener and ImageMath. Tests use this so one case does not change later ones."""
    global _SAVED
    saved = _SAVED
    if saved is None:
        return

    opener = saved["open"]
    if isinstance(opener, tuple) and saved["registered"] is True:
        Image.register_open("TIFF", cast(Any, opener[0]), cast(Any, opener[1]))
    extension = saved["extension"]
    if isinstance(extension, dict):
        for ext, fmt in extension.items():
            Image.register_extension(str(fmt), str(ext))
    mime = saved["mime"]
    if isinstance(mime, str):
        Image.register_mime("TIFF", mime)
    save = saved["save"]
    if save is not None:
        Image.register_save("TIFF", cast(Any, save))
    save_all = saved["save_all"]
    if save_all is not None:
        Image.register_save_all("TIFF", cast(Any, save_all))
    entrypoints = saved["entrypoints"]
    if isinstance(entrypoints, dict):
        for name, function in entrypoints.items():
            setattr(ImageMath, name, function)
    _SAVED = None
