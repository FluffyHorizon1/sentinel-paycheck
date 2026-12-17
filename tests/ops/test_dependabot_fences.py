"""Dependabot must not open ungrouped runtime-major updates (#42).

Minor and patch updates on the current line stay open. Python 3.13+ is fenced with a version
floor because Dependabot classifies 3.12 → 3.15 as a minor update of the 3.x tag, so
``version-update:semver-major`` alone would not stop it.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

pytestmark = pytest.mark.security

ROOT = Path(__file__).resolve().parents[2]
CONFIG = yaml.safe_load((ROOT / ".github" / "dependabot.yml").read_text(encoding="utf-8"))

RUNTIME_IMAGES = ("python", "node", "postgres", "nginx")
SEMVER_MAJOR = "version-update:semver-major"
# Floors sit strictly above the lines the Dockerfiles and compose file pin today.
VERSION_FLOORS = {"python": ">= 3.13", "node": ">= 23", "postgres": ">= 17"}


def _ecosystem(name: str) -> dict:
    matches = [entry for entry in CONFIG["updates"] if entry["package-ecosystem"] == name]
    assert len(matches) == 1, name
    return matches[0]


def _ignores(entry: dict, dependency: str) -> list[dict]:
    return [rule for rule in entry.get("ignore", []) if rule.get("dependency-name") == dependency]


@pytest.mark.parametrize("ecosystem", ["docker", "docker-compose"])
def test_runtime_images_ignore_semver_major_on_both_container_ecosystems(ecosystem: str) -> None:
    entry = _ecosystem(ecosystem)
    for name in RUNTIME_IMAGES:
        kinds = [kind for rule in _ignores(entry, name) for kind in rule.get("update-types", [])]
        assert SEMVER_MAJOR in kinds, f"{ecosystem}: {name} does not ignore {SEMVER_MAJOR}"


@pytest.mark.parametrize("ecosystem", ["docker", "docker-compose"])
def test_runtime_minor_and_patch_updates_are_not_ignored(ecosystem: str) -> None:
    entry = _ecosystem(ecosystem)
    blocked = {"version-update:semver-minor", "version-update:semver-patch"}
    for name in RUNTIME_IMAGES:
        kinds = {kind for rule in _ignores(entry, name) for kind in rule.get("update-types", [])}
        assert kinds.isdisjoint(blocked), f"{ecosystem}: {name} blocks minor or patch updates ({kinds})"
        for rule in _ignores(entry, name):
            for version in rule.get("versions", []):
                assert version in VERSION_FLOORS.values(), (
                    f"{ecosystem}: {name} version ignore {version!r} is not one of the major floors"
                )


@pytest.mark.parametrize("ecosystem", ["docker", "docker-compose"])
def test_python_node_and_postgres_keep_the_version_floor(ecosystem: str) -> None:
    entry = _ecosystem(ecosystem)
    for name, floor in VERSION_FLOORS.items():
        versions = [version for rule in _ignores(entry, name) for version in rule.get("versions", [])]
        assert floor in versions, f"{ecosystem}: {name} is missing the {floor} floor"


def test_types_node_and_react_router_majors_are_fenced_and_patches_are_not() -> None:
    npm = _ecosystem("npm")
    for name in ("@types/node", "react-router"):
        kinds = {kind for rule in _ignores(npm, name) for kind in rule.get("update-types", [])}
        assert SEMVER_MAJOR in kinds, name
        assert "version-update:semver-minor" not in kinds, name
        assert "version-update:semver-patch" not in kinds, name
        assert all("versions" not in rule for rule in _ignores(npm, name)), name


def test_scikit_learn_minor_and_major_updates_wait_for_export_reverification() -> None:
    """1.10 changes the gradient-boosting bundle. Re-verify before lifting this (#129)."""
    pip = _ecosystem("pip")
    kinds = {kind for rule in _ignores(pip, "scikit-learn") for kind in rule.get("update-types", [])}
    assert kinds == {"version-update:semver-major", "version-update:semver-minor"}
    assert all("versions" not in rule for rule in _ignores(pip, "scikit-learn"))


def test_grouped_updates_are_minor_and_patch_only() -> None:
    for ecosystem in ("pip", "npm"):
        groups = _ecosystem(ecosystem)["groups"]
        assert groups, ecosystem
        for name, group in groups.items():
            assert group.get("update-types") == ["minor", "patch"], f"{ecosystem}.{name}"


def test_contributing_states_the_major_upgrade_rule_and_accepts_react_router_8() -> None:
    text = (ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")
    assert "A **major upgrade** needs a plan issue" in text
    assert "#24-#28" in text
    assert "react-router" in text
    assert "8.x is the accepted line" in text
    assert "Minor and patch updates are not majors" in text
