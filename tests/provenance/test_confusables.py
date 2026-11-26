"""UTS #39 data provenance and the exact skeleton (review finding B10).

* The vendored ``confusables.txt`` is byte-for-byte the pinned file (SHA-256), and the generated module is exactly
  what the generator derives from it - so the runtime table "matches the pinned source" by construction.
* :func:`uts39_skeleton` reproduces ICU's spoof checker (an independent implementation with independently compiled
  Unicode data) for every assigned code point and for random strings, whenever an ICU whose Unicode version equals
  Python's is installed (ICU 74 on the build host; skipped otherwise - the digest checks above always run).
"""

from __future__ import annotations

import ctypes
import ctypes.util
import hashlib
import itertools
import random
import re
import unicodedata
from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from paycheck.provenance import confusables_build, confusables_data
from paycheck.provenance.confusables import (
    ASCII_SOURCES,
    DEFAULT_IGNORABLE_RANGES,
    is_default_ignorable,
    prototype,
    uts39_skeleton,
)

SOURCE = Path(__file__).resolve().parent / "data" / "confusables-13.0.0.txt.gz"  # verbatim file, gzip-compressed
PINNED = "96f2500ec78fd96f11561d4b40237435dfece70303b1db3c0974138a333aa206"  # see paycheck/provenance/confusables.py
MODULE = Path(confusables_data.__file__)


def test_vendored_source_is_the_pinned_file() -> None:
    data = confusables_build.read_source(SOURCE)
    assert hashlib.sha256(data).hexdigest() == PINNED == confusables_build.PINNED_SHA256 == confusables_data.SOURCE_SHA256
    assert len(data) == confusables_data.SOURCE_SIZE == 718_282
    head = data.decode("utf-8-sig").splitlines()[:8]
    assert head[0] == "# confusables.txt" and "# Version: 13.0.0" in head and "# \u00a9 2020 Unicode\u00ae, Inc." in head


def test_generated_module_is_exactly_what_the_source_yields() -> None:
    source = confusables_build.parse_confusables(confusables_build.read_source(SOURCE))
    assert MODULE.read_text(encoding="utf-8") == confusables_build.render_data_module(source)
    assert source.mappings == confusables_data.PROTOTYPES and len(source.mappings) == confusables_data.MAPPING_COUNT == 6311
    assert (confusables_data.UNICODE_VERSION, confusables_data.SOURCE_DATE) == ("13.0.0", "2020-02-13, 01:38:49 GMT")


def test_generated_module_carries_the_unicode_licence_notice() -> None:
    text = MODULE.read_text(encoding="utf-8")
    for phrase in ("UNICODE LICENSE V3", "COPYRIGHT AND PERMISSION NOTICE", "Copyright (c) 2020 Unicode, Inc.",
                   "this copyright and permission notice appear with all copies", "SPDX-License-Identifier: Unicode-3.0"):
        assert phrase in text, phrase  # fmt: skip


def test_check_command(tmp_path: Path) -> None:
    assert confusables_build.main(["check"]) == 0
    tampered = tmp_path / "confusables.txt"
    tampered.write_bytes(confusables_build.read_source(SOURCE).replace(b"0251 ;\t0061 ;", b"0251 ;\t0062 ;"))  # alpha -> b
    assert confusables_build.main(["check", "--source", str(tampered)]) == 2  # digest no longer pinned
    stale = tmp_path / "confusables_data.py"
    stale.write_text(MODULE.read_text(encoding="utf-8").replace('0x0251: "a"', '0x0251: "b"'), encoding="utf-8")
    assert confusables_build.main(["check", "--output", str(stale)]) == 1  # hand-edited module is detected
    corrupt = tmp_path / "confusables.txt.gz"
    corrupt.write_bytes(SOURCE.read_bytes()[:-64])  # truncated gzip stream
    assert confusables_build.main(["check", "--source", str(corrupt)]) == 2


_GOOD = confusables_build.read_source(SOURCE)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda b: b.replace(b"\n", b"\r\n"),
        lambda b: b.replace(b"# confusables.txt", b"# something.txt", 1),
        lambda b: b.replace(b"# Version: 13.0.0", b"# Version: 13"),
        lambda b: b.replace(b"05AD ;\t0596 ;\tMA", b"05AD ;\t0596 ;\tSA", 1),  # unknown table type
        lambda b: b.replace(b"05AD ;\t0596 ;", b"05AD ;\t05AD ;", 1),  # maps to itself
        lambda b: b.replace(b"05AE ;\t0598 ;", b"05AD ;\t0598 ;", 1),  # duplicate source
        lambda b: b.replace(b"05AD ;\t0596 ;", b"D800 ;\t0596 ;", 1),  # surrogate
        lambda b: b.replace(b"# total: 6311", b"# total: 6312"),
        lambda b: b.replace(b"0251 ;\t0061 ;", b"0251 ;\t006D ;"),  # a prototype that is itself a source (m)
        lambda b: b[:-2000],  # truncated
        lambda b: b"\xff" + b,
    ],
    ids=["crlf", "header", "version", "type", "self-map", "duplicate", "surrogate", "total", "not-idempotent",
         "truncated", "not-utf8"],
)  # fmt: skip
def test_parser_rejects_anything_but_a_verbatim_file(mutate) -> None:
    with pytest.raises(ValueError):
        confusables_build.parse_confusables(mutate(_GOOD))


def test_ascii_sources_are_the_documented_ones() -> None:
    # paycheck.provenance.lookalike relies on this: in an LDH label UTS #39 maps only m, 0 and 1.
    assert frozenset('"%01I`m|') == ASCII_SOURCES
    assert (prototype("m"), prototype("0"), prototype("1")) == ("rn", "O", "l")


@pytest.mark.parametrize(
    ("text", "expected"),
    [  # every expectation was produced by ICU 74.2's uspoof_getSkeleton
        ("acme", "acrne"), ("0", "O"), ("1", "l"), ("\u025b", "\ua793"), ("\u03b5", "\ua793"), ("a\u200bb", "ab"),
        ("x\ufe0fy", "xy"), ("\u1d1c", "u"), ("\u028b", "u"), ("\u026a", "i"), ("\u0430\u0441\u043c\u0435", "ac\u028de"),
        ("\u00e9", "e\u0301"), ("\u0440\u0430\u0443\u0440\u0430\u04cf", "paypai"), ("\u0431", "6"), ("\u0491", "r'"),
        ("\u00df", "\u00df"), ("", ""),
    ],
)  # fmt: skip
def test_skeleton_vectors(text: str, expected: str) -> None:
    assert uts39_skeleton(text) == expected


def test_default_ignorables_are_removed_before_mapping() -> None:
    assert uts39_skeleton("\u00adac\u200dme\U000e0041") == uts39_skeleton("acme")
    assert prototype("\u3164") == ""  # HANGUL FILLER: confusables.txt 13.0.0 maps it, but it is ignorable first
    assert uts39_skeleton("ac\u0301me", map_ascii=False) == "ac\u0301me"  # ASCII left to the caller, marks kept


def test_default_ignorable_ranges_are_consistent_with_unicodedata() -> None:
    """Offline cross-check of the transcription: Default_Ignorable_Code_Point contains every format character
    (gc=Cf) except the prepended concatenation marks, the interlinear annotation controls and the Egyptian
    hieroglyph format controls, which DerivedCoreProperties.txt excludes by definition."""
    excluded = {0x0600, 0x0601, 0x0602, 0x0603, 0x0604, 0x0605, 0x06DD, 0x070F, 0x0890, 0x0891, 0x08E2, 0xFFF9, 0xFFFA,
                0xFFFB, 0x110BD, 0x110CD, *range(0x13430, 0x13440)}  # fmt: skip
    for code in range(0x110000):
        if 0xD800 <= code <= 0xDFFF:
            continue
        char = chr(code)
        if unicodedata.category(char) == "Cf":
            assert is_default_ignorable(char) == (code not in excluded), hex(code)
    assert sum(high - low + 1 for low, high in DEFAULT_IGNORABLE_RANGES) == 4174
    assert all(a[1] < b[0] for a, b in itertools.pairwise(DEFAULT_IGNORABLE_RANGES))


@settings(max_examples=400, deadline=None, database=None, derandomize=True, suppress_health_check=[HealthCheck.too_slow])
@given(text=st.text(max_size=80))
def test_skeleton_is_total_and_linear(text: str) -> None:
    out = uts39_skeleton(text)
    assert isinstance(out, str) and len(out) <= 18 * max(1, len(unicodedata.normalize("NFD", text)))
    assert uts39_skeleton(text, map_ascii=False) is not None


# --------------------------------------------------------------------------------------------------- ICU oracle


def _icu() -> tuple[object, object] | None:
    """(skeleton, has_binary_property) from the system ICU via ctypes, if its Unicode version equals Python's."""
    name = ctypes.util.find_library("icui18n")
    match = re.search(r"\.so\.(\d+)", name or "")
    if not name or not match:
        return None
    suffix = f"_{match.group(1)}"
    try:
        i18n, common = ctypes.CDLL(name), ctypes.CDLL(name.replace("icui18n", "icuuc"))
        open_checker = getattr(i18n, "uspoof_open" + suffix)
        get_skeleton = getattr(i18n, "uspoof_getSkeletonUTF8" + suffix)
        version = getattr(common, "u_getUnicodeVersion" + suffix)
        has_property = getattr(common, "u_hasBinaryProperty" + suffix)
    except (OSError, AttributeError):
        return None
    digits = (ctypes.c_uint8 * 4)()
    version(digits)
    if ".".join(map(str, digits[:3])) != unicodedata.unidata_version:
        return None  # different Unicode data: differences would not mean anything
    open_checker.restype, open_checker.argtypes = ctypes.c_void_p, [ctypes.POINTER(ctypes.c_int)]
    get_skeleton.restype = ctypes.c_int32
    get_skeleton.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_char_p, ctypes.c_int32, ctypes.c_char_p,
                             ctypes.c_int32, ctypes.POINTER(ctypes.c_int)]  # fmt: skip
    has_property.restype, has_property.argtypes = ctypes.c_int8, [ctypes.c_int32, ctypes.c_int]
    status = ctypes.c_int(0)
    checker = open_checker(ctypes.byref(status))
    if status.value > 0 or not checker:
        return None
    buffer = ctypes.create_string_buffer(4096)

    def skeleton(text: str) -> str:
        raw, error = text.encode("utf-8"), ctypes.c_int(0)
        length = get_skeleton(checker, 0, raw, len(raw), buffer, len(buffer), ctypes.byref(error))
        assert error.value <= 0
        return buffer.raw[:length].decode("utf-8")

    return skeleton, lambda code: bool(has_property(code, 5))  # UCHAR_DEFAULT_IGNORABLE_CODE_POINT


ICU = _icu()
needs_icu = pytest.mark.skipif(ICU is None, reason="no ICU with this Python's Unicode version (verification oracle)")


@needs_icu
def test_matches_icu_for_every_assigned_code_point() -> None:
    icu_skeleton, _ = ICU  # type: ignore[misc]
    differences = [
        code
        for code in range(0x110000)
        if not 0xD800 <= code <= 0xDFFF
        and unicodedata.category(chr(code)) != "Cn"
        and icu_skeleton(chr(code)) != uts39_skeleton(chr(code))
    ]
    assert differences == []


@needs_icu
def test_matches_icu_on_random_strings() -> None:
    icu_skeleton, _ = ICU  # type: ignore[misc]
    pool = [*confusables_data.PROTOTYPES, 0x300, 0x301, 0x308, 0x327, 0x338, 0x200D, 0xFE0F, 0xAD, *range(0x61, 0x7B)]
    rng = random.Random(20261125)
    for _ in range(5000):
        text = "".join(chr(rng.choice(pool)) for _ in range(rng.randint(1, 12)))
        assert icu_skeleton(text) == uts39_skeleton(text), [hex(ord(c)) for c in text]


@needs_icu
def test_default_ignorable_ranges_match_icu() -> None:
    _, has_property = ICU  # type: ignore[misc]
    for code in range(0x110000):
        assert has_property(code) == is_default_ignorable(chr(code)), hex(code)


# --- data-version comparison (`confusables_build compare`) ---------------------------------------------------------


def _pinned_source() -> confusables_build.ConfusablesSource:
    return confusables_build.load_pinned(confusables_build.DEFAULT_SOURCE, PINNED)


def test_compare_finds_nothing_the_pinned_release_knows_and_we_miss() -> None:
    """Against the pinned release itself the deployed keys can only know *more* (the added prototypes), never less."""
    assert confusables_build.domain_key_differences(_pinned_source()) == []
    assert confusables_build.main(["compare"]) == 0  # the command, over every code point


def test_compare_reports_a_look_alike_that_only_a_newer_release_knows() -> None:
    """A release that maps one more letter to an ASCII look-alike: the comparison must name exactly that code point
    (and its capital, which case-folds to it) - this is how the 46 Unicode 17.0.0 entries were found."""
    from dataclasses import replace

    from paycheck.provenance import lookalike

    pinned = _pinned_source()
    code = next(c for c in range(0xA722, 0xA7FF)  # Latin Extended-D: a letter the pinned data leaves alone
                if c not in pinned.mappings and unicodedata.category(chr(c)) == "Ll"
                and lookalike.skeleton(chr(c)) == chr(c))
    newer = replace(pinned, version="99.0.0", mappings={**pinned.mappings, code: "o"})
    missed = confusables_build.domain_key_differences(newer)
    assert (code, chr(code), "o") in missed
    assert {chr(c).casefold() for c, _, _ in missed} == {chr(code)}
    # ... and an entry for it closes the gap, exactly as DOMAIN_PROTOTYPES' later groups do.
    lookalike.DOMAIN_PROTOTYPES[code] = "o"
    try:
        assert confusables_build.domain_key_differences(newer) == []
    finally:
        del lookalike.DOMAIN_PROTOTYPES[code]
        lookalike.skeleton.cache_clear()


def test_compare_ignores_changes_between_non_ascii_keys() -> None:
    """Only keys that are plain LDH can make a label match an ASCII supplier domain; other changes are not reported."""
    from dataclasses import replace

    pinned = _pinned_source()
    newer = replace(pinned, version="99.0.0", mappings={**pinned.mappings, 0xA723: "\u03bb"})  # -> Greek lambda
    assert confusables_build.domain_key_differences(newer, code_points=[0xA722, 0xA723]) == []
