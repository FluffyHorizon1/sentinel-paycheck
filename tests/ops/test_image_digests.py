"""Registry base images are pinned by tag and manifest-list digest (#43).

A tag can be re-pushed. ``tag@sha256:<digest>`` keeps the name readable and fixes the bytes.
Dependabot's docker and docker-compose ecosystems update the tag and the digest together.
``FROM scratch`` and an earlier stage (``FROM python-deps``) are not registry pulls. Images this
repository builds (``sentinel-paycheck-*``) are not registry pulls either. The CI service
container is out of this check: ``ci.yml`` keeps it on a patch tag on purpose.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

pytestmark = pytest.mark.security

ROOT = Path(__file__).resolve().parents[2]
DOCKERFILES = sorted((ROOT / "deploy").glob("Dockerfile.*"))
COMPOSE_FILES = sorted((ROOT / "deploy").glob("docker-compose*.yml"))

FROM_LINE = re.compile(r"^FROM\s+(?P<image>\S+)(?:\s+AS\s+\S+)?\s*$", re.IGNORECASE)
PINNED = re.compile(r"^[a-z0-9][a-z0-9._/-]*:[A-Za-z0-9][A-Za-z0-9._-]*@sha256:[0-9a-f]{64}$")


def _registry_from_images(dockerfile: Path) -> list[tuple[int, str]]:
    images = []
    for number, line in enumerate(dockerfile.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = FROM_LINE.match(stripped)
        if match is None:
            continue
        image = match.group("image")
        if image == "scratch" or ":" not in image:
            continue
        images.append((number, image))
    return images


def test_there_are_dockerfiles_and_compose_files_to_check() -> None:
    assert DOCKERFILES, "no Dockerfiles found"
    assert COMPOSE_FILES, "no compose files found"


@pytest.mark.parametrize("dockerfile", DOCKERFILES, ids=lambda path: path.name)
def test_every_registry_from_keeps_its_tag_and_digest(dockerfile: Path) -> None:
    images = _registry_from_images(dockerfile)
    assert images, f"{dockerfile.name} has no registry FROM line"
    for number, image in images:
        assert PINNED.match(image), f"{dockerfile.name}:{number}: {image} is not tag@sha256:<digest>"


@pytest.mark.parametrize("compose_file", COMPOSE_FILES, ids=lambda path: path.name)
def test_every_registry_compose_image_keeps_its_tag_and_digest(compose_file: Path) -> None:
    document = yaml.safe_load(compose_file.read_text(encoding="utf-8"))
    services = document.get("services") or {}
    registry = []
    for name, service in services.items():
        image = service.get("image")
        if not isinstance(image, str):
            continue
        if image.startswith("sentinel-paycheck-"):
            assert "@sha256:" not in image, f"{compose_file.name}: {name} is built here and must not be digest-pinned"
            continue
        registry.append((name, image))
    if compose_file.name == "docker-compose.yml":
        assert registry, "the base compose file should pull postgres and nginx"
    for name, image in registry:
        assert PINNED.match(image), f"{compose_file.name}: {name} image {image} is not tag@sha256:<digest>"
