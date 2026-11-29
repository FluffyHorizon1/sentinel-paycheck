"""Staging Compose should bind-mount only the fixture files the API reads at runtime."""

from __future__ import annotations

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
COMPOSE = yaml.safe_load((ROOT / "deploy" / "docker-compose.yml").read_text(encoding="utf-8"))

# Paths set on the staging API service (PAYCHECK_DNS_FIXTURE_PATH / PAYCHECK_DOMAIN_REGISTRY_PATH).
REQUIRED_FIXTURE_MOUNTS = {
    ("../data/fixtures/dns_zone.json", "/app/data/fixtures/dns_zone.json"),
    ("../data/fixtures/domain_registry.json", "/app/data/fixtures/domain_registry.json"),
}


def test_api_bind_mounts_only_the_fixture_files_it_reads() -> None:
    volumes = COMPOSE["services"]["api"]["volumes"]
    fixture_mounts = []
    for volume in volumes:
        assert isinstance(volume, dict), volume
        source = str(volume.get("source", ""))
        target = str(volume.get("target", ""))
        assert "keys" not in Path(source).parts and "keys" not in Path(target).parts
        if "fixtures" not in source and "fixtures" not in target:
            continue
        assert volume.get("type") == "bind"
        assert volume.get("read_only") is True
        fixture_mounts.append((source, target))
    assert set(fixture_mounts) == REQUIRED_FIXTURE_MOUNTS
    assert fixture_mounts  # the API does mount the two fixture files
