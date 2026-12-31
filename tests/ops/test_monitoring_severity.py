"""OPERATIONS §9 states a severity on every signal. It is not inferred from the word "any" (#109)."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OPERATIONS = (ROOT / "docs" / "OPERATIONS.md").read_text(encoding="utf-8")
SEVERITIES = {"urgent", "routine", "none"}


def _section_nine() -> str:
    start = OPERATIONS.index("## 9. Monitoring")
    end = OPERATIONS.index("### 9.1")
    return OPERATIONS[start:end]


def _signal_rows() -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    for line in _section_nine().splitlines():
        if not line.startswith("|") or line.startswith("| Signal ") or line.startswith("|---"):
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        assert len(cells) == 5, line
        signal, severity = cells[0], cells[4]
        assert severity in SEVERITIES, signal
        rows.append((signal, severity))
    return rows


def test_every_signal_has_one_explicit_severity() -> None:
    rows = _signal_rows()
    assert len(rows) == 32
    assert len({signal for signal, _ in rows}) == 32


def test_severity_is_not_decided_by_searching_for_the_word_any() -> None:
    rules = OPERATIONS.split("### 9.1", 1)[1]
    assert "When the table says" not in rules
    assert "**any**, **critical**, or **high**" not in rules
    by_signal = dict(_signal_rows())
    # These Alert-when cells contain "any" or a near-synonym and are routine, not urgent.
    # Match the start of the Signal cell so a later row that mentions the same action is not included.
    routine_prefixes = (
        "`access.denied`",
        "`callback.invalidated`",
        "`invoice.analysis_failed`",
        "`auth.recovery_code.redeemed`",
        "Invoices held with the reason `CALLBACK_NUMBER_RECENTLY_CHANGED`",
    )
    for prefix in routine_prefixes:
        matches = [severity for signal, severity in by_signal.items() if signal.startswith(prefix)]
        assert matches == ["routine"], prefix
    health = [severity for signal, severity in by_signal.items() if signal.startswith("`/api/health`")]
    assert health == ["urgent"]
    exit_4 = [severity for signal, severity in by_signal.items() if "exit 4" in signal]
    assert exit_4 == ["none"]
