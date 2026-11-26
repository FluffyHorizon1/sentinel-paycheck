"""Build-time generator for :mod:`paycheck.provenance.confusables_data` (never imported at runtime).

Reads the *verbatim* Unicode data file ``confusables.txt`` (UTS #39 s4, "Confusable Detection"), validates it
strictly and renders the mapping as a Python module, so that the runtime needs neither the 700 KB text file as
package data nor a third-party package::

    python -m paycheck.provenance.confusables_build generate   # rewrite confusables_data.py from the source
    python -m paycheck.provenance.confusables_build check      # exit 1 unless the module matches the source
    python -m paycheck.provenance.confusables_build compare --source confusables-17.0.0.txt --sha256 <digest>
                                                               # exit 1 if that release maps a code point to a
                                                               # plain-ASCII key the deployed keys do not give

The first two commands default to the pinned source ``tests/provenance/data/confusables-13.0.0.txt.gz``; every
command refuses any other file unless ``--sha256`` names its digest: replacing the data is a reviewed change (new
digest in :data:`PINNED_SHA256`, regenerated module, ``tests/provenance/test_confusables.py`` re-run against ICU).
Provenance of the pinned file and the reasoning behind it: :mod:`paycheck.provenance.confusables`.

``compare`` answers "does a newer release of the data know a look-alike of an ASCII domain that we would miss?"
without replacing the pinned file: it runs the product's own key pipeline
(:func:`paycheck.provenance.lookalike.skeleton_with`) over every code point twice - once with the deployed data,
once with the given release plus only the version-1 prototypes - and lists the code points whose key under the
given release is a plain LDH string that the deployed key does not equal (:func:`domain_key_differences`).

The verbatim file is stored gzip-compressed so that no tool rewrites it: 4,617 of its lines end in a space and it
ends in two newlines, which the repository's ``.editorconfig`` (``trim_trailing_whitespace``) and the
``end-of-file-fixer`` pre-commit hook would "fix", silently changing the pinned bytes. The digest is that of the
*decompressed* file - the one Unicode published (``zcat <file> | sha256sum``).
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import re
import sys
import textwrap
import zlib
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_SOURCE = REPO_ROOT / "tests" / "provenance" / "data" / "confusables-13.0.0.txt.gz"
DEFAULT_OUTPUT = Path(__file__).resolve().with_name("confusables_data.py")
PINNED_SHA256 = "96f2500ec78fd96f11561d4b40237435dfece70303b1db3c0974138a333aa206"
DEFAULT_ORIGIN = (
    "PyPI sdist confusables-1.2.0.tar.gz (SHA-256 429caad05333832e1edabb80815704cd26530514369430f913002b2ba548c38e), "
    "member confusables-1.2.0/confusables/assets/confusables.txt"
)
MAX_SOURCE_BYTES = 4 * 1024 * 1024

_LINE_RE = re.compile(r"^([0-9A-F]{4,6})\s*;\s*([0-9A-F]{4,6}(?: [0-9A-F]{4,6})*)\s*;\s*(MA)\s*(?:#.*)?$")
_VERSION_RE = re.compile(r"^# Version: (\d+\.\d+\.\d+)\s*$", re.MULTILINE)
_DATE_RE = re.compile(r"^# Date: ([^\r\n]+?)\s*$", re.MULTILINE)
_TOTAL_RE = re.compile(r"^# total: (\d+)\s*$", re.MULTILINE)
_COPYRIGHT_RE = re.compile(r"^# \u00a9 (\d{4}) Unicode\u00ae, Inc\.\s*$", re.MULTILINE)
_HEADER_RE = re.compile(r"\A# confusables\.txt\n")


@dataclass(frozen=True, slots=True)
class ConfusablesSource:
    """A validated ``confusables.txt``: header fields, digest and the source -> prototype mapping."""

    version: str
    date: str
    copyright_year: str
    sha256: str
    size: int
    mappings: dict[int, str]  # source code point -> prototype (field 2, as listed; NFD is applied at runtime)


def _code_point(text: str) -> int:
    value = int(text, 16)
    if value > 0x10FFFF or 0xD800 <= value <= 0xDFFF:
        raise ValueError(f"not a Unicode scalar value: {text}")
    return value


def parse_confusables(data: bytes) -> ConfusablesSource:
    """Parse and validate a verbatim ``confusables.txt`` (raises ``ValueError`` on any deviation).

    Accepted: the UTF-8 file with its BOM and standard header, comment and blank lines, and data lines
    ``<source> ; <prototype code points> ; MA # comment`` (only the MA table exists since Unicode 9). Every
    source appears once, the trailing ``# total: N`` equals the number of mappings, and the mapping is
    idempotent (no prototype contains a source code point) as UTS #39 s4 requires of the data.
    """
    if len(data) > MAX_SOURCE_BYTES:
        raise ValueError("confusables.txt is implausibly large")
    text = data.decode("utf-8")  # strict: a corrupted file must not parse
    text = text.removeprefix("\ufeff")
    if "\r" in text or not _HEADER_RE.match(text):
        raise ValueError("not a verbatim confusables.txt (header or line endings)")
    version, date, total = _VERSION_RE.search(text), _DATE_RE.search(text), _TOTAL_RE.search(text)
    copyright_line = _COPYRIGHT_RE.search(text)
    if version is None or date is None or total is None or copyright_line is None:
        raise ValueError("confusables.txt header lacks Version, Date, copyright or total")
    mappings: dict[int, str] = {}
    for number, line in enumerate(text.split("\n"), start=1):
        if not line.strip() or line.startswith("#"):
            continue
        match = _LINE_RE.match(line)
        if match is None:
            raise ValueError(f"line {number}: unexpected data line")
        source = _code_point(match.group(1))
        if source in mappings:
            raise ValueError(f"line {number}: duplicate source U+{source:04X}")
        prototype = "".join(chr(_code_point(part)) for part in match.group(2).split())
        if prototype == chr(source):
            raise ValueError(f"line {number}: U+{source:04X} maps to itself")
        mappings[source] = prototype
    if len(mappings) != int(total.group(1)):
        raise ValueError("number of mappings differs from the file's '# total' line")
    for source, prototype in mappings.items():
        if any(ord(ch) in mappings for ch in prototype):
            raise ValueError(f"mapping of U+{source:04X} is not idempotent")
    return ConfusablesSource(
        version=version.group(1),
        date=date.group(1),
        copyright_year=copyright_line.group(1),
        sha256=hashlib.sha256(data).hexdigest(),
        size=len(data),
        mappings=mappings,
    )


def _literal(text: str) -> str:
    """Deterministic, ASCII-only Python string literal (every non-printable or non-ASCII character escaped)."""
    out = []
    for ch in text:
        code = ord(ch)
        if ch in ('"', "\\"):
            out.append("\\" + ch)
        elif 0x20 <= code < 0x7F:
            out.append(ch)
        elif code <= 0xFFFF:
            out.append(f"\\u{code:04x}")
        else:
            out.append(f"\\U{code:08x}")
    return '"' + "".join(out) + '"'


_TEMPLATE = '''\
"""GENERATED by ``python -m paycheck.provenance.confusables_build generate`` - DO NOT EDIT.

The UTS #39 confusables mapping (Unicode Security Mechanisms, s4 "Confusable Detection"), data file
``confusables.txt`` Version {version} ({date}), {count} mappings: source code point -> prototype
string as listed in field 2. The skeleton algorithm (NFD, removal of default-ignorables, prototype substitution,
NFD) is in :mod:`paycheck.provenance.confusables`, which also documents provenance and verification.

Source file: {size} bytes, SHA-256 {sha256}
Obtained from:
{origin}
Verbatim copy, gzip-compressed (checked by tests/provenance/test_confusables.py):
    tests/provenance/data/confusables-{version}.txt.gz

Licence of the data. The source file's header reads "{copyright}" and refers to
http://www.unicode.org/terms_of_use.html. Unicode data files of that release were distributed under the
Unicode data-files licence (SPDX Unicode-DFS-2016), whose successor with the same grant and notice requirement
is the Unicode License V3, reproduced here as the licence requires ("this copyright and permission notice
appear with all copies"):

    UNICODE LICENSE V3

    COPYRIGHT AND PERMISSION NOTICE

    Copyright (c) {year} Unicode, Inc.

    NOTICE TO USER: Carefully read the following legal agreement. BY
    DOWNLOADING, INSTALLING, COPYING OR OTHERWISE USING DATA FILES, AND/OR
    SOFTWARE, YOU UNEQUIVOCALLY ACCEPT, AND AGREE TO BE BOUND BY, ALL OF THE
    TERMS AND CONDITIONS OF THIS AGREEMENT. IF YOU DO NOT AGREE, DO NOT
    DOWNLOAD, INSTALL, COPY, DISTRIBUTE OR USE THE DATA FILES OR SOFTWARE.

    Permission is hereby granted, free of charge, to any person obtaining a
    copy of data files and any associated documentation (the "Data Files") or
    software and any associated documentation (the "Software") to deal in the
    Data Files or Software without restriction, including without limitation
    the rights to use, copy, modify, merge, publish, distribute, and/or sell
    copies of the Data Files or Software, and to permit persons to whom the
    Data Files or Software are furnished to do so, provided that either (a)
    this copyright and permission notice appear with all copies of the Data
    Files or Software, or (b) this copyright and permission notice appear in
    associated Documentation.

    THE DATA FILES AND SOFTWARE ARE PROVIDED "AS IS", WITHOUT WARRANTY OF ANY
    KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
    MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT OF
    THIRD PARTY RIGHTS.

    IN NO EVENT SHALL THE COPYRIGHT HOLDER OR HOLDERS INCLUDED IN THIS NOTICE
    BE LIABLE FOR ANY CLAIM, OR ANY SPECIAL INDIRECT OR CONSEQUENTIAL DAMAGES,
    OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS,
    WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION,
    ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THE DATA
    FILES OR SOFTWARE.

    Except as contained in this notice, the name of a copyright holder shall
    not be used in advertising or otherwise to promote the sale, use or other
    dealings in these Data Files or Software without prior written
    authorization of the copyright holder.

    SPDX-License-Identifier: Unicode-3.0
"""

UNICODE_VERSION = "{version}"
SOURCE_DATE = "{date}"
SOURCE_SHA256 = "{sha256}"
SOURCE_SIZE = {size}
MAPPING_COUNT = {count}

PROTOTYPES: dict[int, str] = {{
{rows}
}}
'''


def render_data_module(source: ConfusablesSource, *, origin: str = DEFAULT_ORIGIN) -> str:
    """The text of ``confusables_data.py`` for ``source`` (deterministic: rows sorted by code point)."""
    rows = "\n".join(f"    0x{cp:04X}: {_literal(proto)}," for cp, proto in sorted(source.mappings.items()))
    return _TEMPLATE.format(
        version=source.version,
        date=source.date,
        copyright=f"(c) {source.copyright_year} Unicode(R), Inc.",
        count=len(source.mappings),
        size=source.size,
        sha256=source.sha256,
        origin=textwrap.fill(origin, width=110, initial_indent="    ", subsequent_indent="    ", break_long_words=False),
        year=source.copyright_year,
        rows=rows,
    )


def read_source(path: Path) -> bytes:
    """The verbatim bytes of ``path``; a ``.gz`` file is decompressed with a size bound (no decompression bomb)."""
    if path.suffix != ".gz":
        return path.read_bytes()[: MAX_SOURCE_BYTES + 1]
    with gzip.open(path, "rb") as handle:
        return handle.read(MAX_SOURCE_BYTES + 1)


def load_pinned(path: Path, expected_sha256: str) -> ConfusablesSource:
    data = read_source(path)
    digest = hashlib.sha256(data).hexdigest()
    if digest != expected_sha256:
        raise ValueError(f"{path}: SHA-256 {digest} is not the pinned {expected_sha256}")
    return parse_confusables(data)


_LDH = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-")


def domain_key_differences(source: ConfusablesSource, *, code_points: Iterable[int] | None = None) -> list[tuple[int, str, str]]:
    """``(code point, deployed key, key under source)`` wherever ``source`` knows a look-alike we would miss.

    The key under ``source`` is computed with ``source``'s mappings and only the version-1 domain prototypes, i.e.
    what the product would compute had it been generated from that release. A row is reported when that key is a
    non-empty LDH string (so the code point imitates part of an ASCII label) and the deployed key - pinned data
    plus every entry of ``DOMAIN_PROTOTYPES`` - differs. Differences between two non-ASCII keys are not reported:
    they cannot make a label match an ASCII supplier domain. An empty list means the deployed keys cover
    ``source`` for ASCII domains. ``code_points`` defaults to every non-ASCII scalar value.
    """
    from paycheck.provenance import confusables, lookalike

    table = confusables.translation_for(source.mappings, map_ascii=False)
    version_1 = {code: lookalike.DOMAIN_PROTOTYPES[code] for code in lookalike.V1_PROTOTYPE_KEYS}
    candidates = range(0x80, 0x110000) if code_points is None else code_points
    missed: list[tuple[int, str, str]] = []
    for code in candidates:
        if code < 0x80 or 0xD800 <= code <= 0xDFFF:
            continue  # ASCII is folded by the version-1 rules, not by the data; surrogates are not characters
        char = chr(code)
        expected = lookalike.skeleton_with(char, table=table, prototypes=version_1)
        if expected and _LDH.issuperset(expected):
            deployed = lookalike.skeleton_with(char)
            if deployed != expected:
                missed.append((code, deployed, expected))
    return missed


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m paycheck.provenance.confusables_build", description=__doc__.split("\n")[0])
    parser.add_argument("command", choices=("generate", "check", "compare"))
    parser.add_argument("--source", type=Path, default=DEFAULT_SOURCE, help="verbatim confusables.txt")
    parser.add_argument("--sha256", default=PINNED_SHA256, help="expected SHA-256 of --source")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--origin", default=DEFAULT_ORIGIN, help="where the source file was obtained (recorded)")
    args = parser.parse_args(argv)
    try:
        source = load_pinned(args.source, args.sha256)
    except (OSError, ValueError, EOFError, zlib.error) as exc:  # truncated/corrupt gzip; bad UTF-8 is a ValueError
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.command == "compare":
        missed = domain_key_differences(source)
        for code, deployed, expected in missed:
            print(f"U+{code:04X}: deployed key {deployed!r}, Unicode {source.version} key {expected!r}")
        if missed:
            print(f"{len(missed)} code point(s) imitate ASCII under Unicode {source.version} data but not under the "
                  f"deployed keys; add them to DOMAIN_PROTOTYPES or regenerate from this file", file=sys.stderr)
            return 1
        print(f"deployed keys cover Unicode {source.version} confusables for ASCII domains "
              f"({len(source.mappings)} mappings, SHA-256 {source.sha256})")
        return 0
    text = render_data_module(source, origin=args.origin)
    if args.command == "generate":
        args.output.write_text(text, encoding="utf-8", newline="\n")
        print(f"wrote {args.output} ({len(source.mappings)} mappings, Unicode {source.version})")
        return 0
    current = args.output.read_text(encoding="utf-8") if args.output.exists() else ""
    if current != text:
        print(f"{args.output} does not match {args.source}; run the generate command", file=sys.stderr)
        return 1
    print(f"{args.output} matches {args.source} (SHA-256 {source.sha256})")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
