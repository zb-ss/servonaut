"""The theme preview draws fixed sample rows, never a name that could be the user's server."""

from __future__ import annotations

import pytest
from rich.cells import cell_len

from servonaut.screens.settings.panels import appearance
from servonaut.screens.settings.panels.appearance import _preview_content
from servonaut.styles.themes import SERVONAUT_THEMES


def test_the_preview_shows_sample_rows_not_real_looking_server_names() -> None:
    text = _preview_content(SERVONAUT_THEMES[0]).plain
    assert "sample-1" in text and "sample-2" in text
    # Names a fleet or a demo run would show must not appear in a sample.
    for name in ("app-1", "db-1", "web-1", "bastion-1"):
        assert name not in text


def test_the_sample_table_lines_up_with_longer_words(monkeypatch: pytest.MonkeyPatch) -> None:
    """A translation may be longer than the English word, or drawn in wide characters."""
    longer = {"State": "Zustand jetzt", "running": "wird ausgeführt", "Name": "名前", "stopped": "停止"}
    monkeypatch.setattr(appearance, "tr", lambda text, **_: longer.get(text, text))
    monkeypatch.setattr(appearance, "trc", lambda _, text, **__: longer.get(text, text))
    lines = _preview_content(SERVONAUT_THEMES[0]).plain.split("\n")
    first = next(i for i, line in enumerate(lines) if "名前" in line)
    header, *rows = lines[first:first + 3]

    def start(line: str, word: str) -> int:
        return cell_len(line[:line.index(word)])

    assert len({cell_len(line) for line in (header, *rows)}) == 1
    assert start(header, "Zustand") == start(rows[0], "wird") == start(rows[1], "停止")
    assert start(header, "Provider") == start(rows[0], "AWS") == start(rows[1], "AWS")


def test_the_layout_limits_follow_the_button_labels() -> None:
    """They are measured, so a longer translation takes the short labels in time."""
    assert (appearance.COMPACT_ACTIONS_MAX_WIDTH, appearance.HEADER_ROW_MIN_WIDTH) == (64, 120)
