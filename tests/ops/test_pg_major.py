"""The database entrypoint refuses a data directory created by a newer PostgreSQL major.

Issue #38. PostgreSQL cannot start a cluster initialised by a newer major, and an image tag
change is not a migration. ``deploy/postgres/check-pg-major.sh`` is sourced by the entrypoint.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "deploy" / "postgres" / "check-pg-major.sh"


def _check(data_dir: Path, image_major: int) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            "sh",
            "-c",
            '. "$1"; check_pg_data_major "$2" "$3"',
            "check-pg-major",
            str(SCRIPT),
            str(data_dir),
            str(image_major),
        ],
        check=False,
        capture_output=True,
        text=True,
    )


def test_a_new_volume_with_no_version_file_is_left_for_initdb(tmp_path: Path) -> None:
    result = _check(tmp_path, 16)
    assert result.returncode == 0
    assert result.stderr == ""


def test_the_same_major_is_accepted(tmp_path: Path) -> None:
    (tmp_path / "PG_VERSION").write_text("16\n", encoding="ascii")
    result = _check(tmp_path, 16)
    assert result.returncode == 0
    assert result.stderr == ""


def test_an_older_major_is_not_this_checks_refusal(tmp_path: Path) -> None:
    (tmp_path / "PG_VERSION").write_text("15\n", encoding="ascii")
    result = _check(tmp_path, 16)
    assert result.returncode == 0


def test_a_newer_major_is_refused_with_a_dump_restore_instruction(tmp_path: Path) -> None:
    (tmp_path / "PG_VERSION").write_text("19\n", encoding="ascii")
    result = _check(tmp_path, 16)
    assert result.returncode == 1
    assert "PostgreSQL 19" in result.stderr
    assert "this image is 16" in result.stderr
    assert "pg_dump" in result.stderr
    assert "not an image tag change" in result.stderr


def test_whitespace_around_the_major_is_ignored(tmp_path: Path) -> None:
    (tmp_path / "PG_VERSION").write_text(" 19 \n", encoding="ascii")
    result = _check(tmp_path, 16)
    assert result.returncode == 1
    assert "PostgreSQL 19" in result.stderr


def test_a_non_numeric_version_file_is_refused(tmp_path: Path) -> None:
    (tmp_path / "PG_VERSION").write_text("19beta\n", encoding="ascii")
    result = _check(tmp_path, 16)
    assert result.returncode == 1
    assert "not a PostgreSQL major version" in result.stderr


def test_an_empty_version_file_is_refused(tmp_path: Path) -> None:
    (tmp_path / "PG_VERSION").write_text("\n", encoding="ascii")
    result = _check(tmp_path, 16)
    assert result.returncode == 1
    assert "not a PostgreSQL major version" in result.stderr
