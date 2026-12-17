"""Release hygiene: every declaration of the PayCheck application version must agree.

The version is declared in ten places (pyproject, the package ``__version__``, the console's package.json and its
lockfile, both Dockerfile ``PAYCHECK_VERSION`` ARGs, the Compose defaults, the e2e overlay's seed image,
deploy/README.md and README.md). A version bump that misses one of them ships images, OpenAPI metadata or docs that
disagree about what is running. This test reads each file as text so it needs no build, network or database.

Deliberately excluded: ``native/CMakeLists.txt`` declares ``project(paycheck_scorer VERSION 1.0.0)``. That is the
native scorer library's own version (its C ABI and ``.pctree`` loader), versioned independently of the application
and bumped only when the library's interface changes, so it is not expected to match.
"""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SEMVER = r"\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?"


def _read(relative: str) -> str:
    return (ROOT / relative).read_text(encoding="utf-8")


def _all(pattern: str, relative: str) -> list[str]:
    found = re.findall(pattern, _read(relative), flags=re.MULTILINE)
    assert found, f"no version declaration matched {pattern!r} in {relative}"
    return found


def _declarations() -> dict[str, list[str]]:
    lock = json.loads(_read("frontend/package-lock.json"))
    return {
        "pyproject.toml [project].version": [tomllib.loads(_read("pyproject.toml"))["project"]["version"]],
        "paycheck/__init__.py __version__": _all(rf'^__version__ = "({SEMVER})"$', "paycheck/__init__.py"),
        "frontend/package.json version": [json.loads(_read("frontend/package.json"))["version"]],
        "frontend/package-lock.json version": [lock["version"], lock["packages"][""]["version"]],
        "deploy/Dockerfile.api ARG PAYCHECK_VERSION": _all(rf"^ARG PAYCHECK_VERSION=({SEMVER})$", "deploy/Dockerfile.api"),
        "deploy/Dockerfile.parser ARG PAYCHECK_VERSION": _all(
            rf"^ARG PAYCHECK_VERSION=({SEMVER})$", "deploy/Dockerfile.parser"
        ),
        "deploy/docker-compose.yml ${PAYCHECK_VERSION:-…}": _all(
            rf"\$\{{PAYCHECK_VERSION:-({SEMVER})\}}", "deploy/docker-compose.yml"
        ),
        "deploy/docker-compose.e2e.yml ${PAYCHECK_VERSION:-…}": _all(
            rf"\$\{{PAYCHECK_VERSION:-({SEMVER})\}}", "deploy/docker-compose.e2e.yml"
        ),
        "deploy/README.md PAYCHECK_VERSION row": _all(rf"^\| `PAYCHECK_VERSION` \| `({SEMVER})` \|", "deploy/README.md"),
        "README.md 'version X.Y.Z'": _all(rf"\bversion ({SEMVER})\.", "README.md"),
    }


def test_all_version_declarations_agree() -> None:
    declarations = _declarations()
    expected = declarations["pyproject.toml [project].version"][0]
    mismatches = {where: values for where, values in declarations.items() if any(v != expected for v in values)}
    assert not mismatches, f"version declarations disagree with pyproject.toml ({expected}): {mismatches}"


def test_compose_declares_the_version_in_every_expected_place() -> None:
    # Two build args and three image tags; a new service should not silently skip the shared default.
    # The e2e overlay's seed image is a sixth default (#108). CI sets PAYCHECK_VERSION, so only this
    # check notices a drift in the file.
    declarations = _declarations()
    assert len(declarations["deploy/docker-compose.yml ${PAYCHECK_VERSION:-…}"]) == 5
    assert len(declarations["deploy/docker-compose.e2e.yml ${PAYCHECK_VERSION:-…}"]) == 1
