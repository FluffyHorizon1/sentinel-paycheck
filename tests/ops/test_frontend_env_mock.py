"""frontend/.env.mock is tracked mock flags only, and every other env file stays ignored.

Playwright mock mode and `vite --mode mock` read VITE_USE_MOCKS from frontend/.env.mock. The root
gitignore ignores .env and .env.*, then re-includes this one path. A credential, token, password, or
any assignment that is not a VITE_*MOCK* flag fails the build.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.security

ROOT = Path(__file__).resolve().parents[2]
ENV_MOCK = ROOT / "frontend" / ".env.mock"

# Name contains MOCK, value is a short on/off flag. Not a place for a secret.
_FLAG = re.compile(r"^VITE_[A-Z0-9_]*MOCK[A-Z0-9_]*=(?:0|1|true|false|on|off)$")
# An assignment whose name is a credential, wherever it sits (including a comment).
_SECRET_ASSIGNMENT = re.compile(
    r"(?i)\b(?:password|passwd|secret|token|api[_-]?key|private[_-]?key|credential|authorization|bearer)\b\s*[:=]\s*\S+"
)
# Inside a flag name, "_" is a word character, so a word-boundary search misses MOCK_PASSWORD.
_SECRET_NAME = re.compile(
    r"(?i)password|passwd|secret|token|apikey|api_key|api-key|private_key|private-key|credential|authorization|bearer|(^|_)key($|_)"
)
_KEY_MATERIAL = re.compile(
    r"(?i)(?:-----BEGIN |AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk_live_|xox[baprs]-)"
)

# Paths that must stay ignored. `.env.example` is the other, pre-existing re-include and is not in this list.
_STILL_IGNORED = (
    ".env",
    ".env.local",
    ".env.production",
    ".env.development",
    ".env.mock",
    "deploy/.env",
    "deploy/.env.mock",
    "frontend/.env",
    "frontend/.env.local",
    "frontend/.env.production",
    "frontend/.env.development",
    "frontend/.env.mock.local",
)


def mock_env_problems(text: str) -> list[str]:
    """Return why `text` is not a safe mock-flag file. Empty means it is safe."""
    problems: list[str] = []
    if _SECRET_ASSIGNMENT.search(text):
        problems.append("looks like a key, token, or password assignment")
    if _KEY_MATERIAL.search(text):
        problems.append("looks like key material")
    saw_flag = False
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if _FLAG.fullmatch(line) is None:
            problems.append(f"line {number} is not a VITE_*MOCK* flag")
            continue
        name = line.split("=", 1)[0]
        if _SECRET_NAME.search(name):
            problems.append(f"line {number} looks like a key, token, or password")
            continue
        saw_flag = True
    if not saw_flag:
        problems.append("no VITE_*MOCK* flag")
    return problems


def _is_ignored(path: str) -> bool:
    completed = subprocess.run(
        ["git", "check-ignore", "--no-index", "-q", path],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
    )
    return completed.returncode == 0


def test_committed_env_mock_is_mock_flags_only() -> None:
    text = ENV_MOCK.read_text(encoding="utf-8")
    assert "must never hold credentials" in text
    assert mock_env_problems(text) == []
    assert "VITE_USE_MOCKS=1" in {line.strip() for line in text.splitlines()}


@pytest.mark.parametrize(
    "text",
    [
        "",
        "VITE_API_URL=http://127.0.0.1:8000\n",
        "VITE_USE_MOCKS=1\nPASSWORD=hunter2\n",
        "VITE_USE_MOCKS=1\nAPI_TOKEN=abcd\n",
        "VITE_MOCK_PASSWORD=1\n",
        "VITE_USE_MOCKS=sk_live_not_a_flag\n",
        "# password=hunter2\nVITE_USE_MOCKS=1\n",
        "VITE_USE_MOCKS=1\n# bearer: eyJhbGciOi.payload.sig\n",
        "DB_PASSWORD=paycheck\n",
        "VITE_USE_MOCKS=\"1\"\n",
    ],
)
def test_env_mock_guard_rejects_secrets_and_non_mock_flags(text: str) -> None:
    assert mock_env_problems(text) != []


def test_env_mock_guard_accepts_extra_mock_flags() -> None:
    text = "# This file must never hold credentials.\nVITE_USE_MOCKS=1\nVITE_EXTRA_MOCK=true\n"
    assert mock_env_problems(text) == []


def test_gitignore_reincludes_only_frontend_env_mock() -> None:
    assert not _is_ignored("frontend/.env.mock")
    assert not _is_ignored(".env.example")
    still_visible = [path for path in _STILL_IGNORED if not _is_ignored(path)]
    assert still_visible == []
