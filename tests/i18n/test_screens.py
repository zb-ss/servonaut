"""The converted screens, in English and in the test language."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[2]
_WARNING = (
    "This will connect over SSH to {} and run your default directory listings "
    "plus any matching keyword scan commands."
)


def _run_screens(home: Path, language: str | None) -> dict:
    env = {
        key: value for key, value in os.environ.items() if key != "SERVONAUT_LANGUAGE"
    }
    env.update(
        HOME=str(home), USERPROFILE=str(home),
        PYTHONPATH=os.pathsep.join([str(_ROOT / "src"), str(_ROOT)]),
    )
    if language:
        env["SERVONAUT_LANGUAGE"] = language
    completed = subprocess.run(
        [sys.executable, "-m", "tests.i18n._screens_child"],
        cwd=_ROOT, env=env, capture_output=True, text=True, timeout=120,
    )
    assert completed.returncode == 0, completed.stderr
    return json.loads(completed.stdout.splitlines()[-1])


def test_screens_show_exact_english_by_default(tmp_path: Path) -> None:
    shown = _run_screens(tmp_path, None)
    assert shown["copy_mode"] == {
        "buttons": ["Close", "Copy"],
        "statics": ["Select text with mouse | y Copy selection | Esc Close"],
        "titles": ["Copy mode"],
        "bindings": ["Close", "Copy"],
    }
    for key, servers in (("scan_1", "1 server"), ("scan_3", "3 servers")):
        assert shown[key] == {
            "buttons": ["Cancel", "Run scan"],
            "statics": ["Scan all running servers", _WARNING.format(servers)],
            "titles": [],
            "bindings": ["Cancel"],
        }
    assert shown["notices"] == [
        "Copied all content (1 line)",
        "Copied selection (1 line)",
        "Copied (via terminal)",
    ]
    assert shown["warnings"] == []


def test_every_text_on_the_screens_is_translated(tmp_path: Path) -> None:
    shown = _run_screens(tmp_path, "x-test")
    texts = list(shown["notices"])
    for key in ("copy_mode", "scan_1", "scan_3"):
        for group, found in shown[key].items():
            assert found or (group == "titles" and key != "copy_mode"), (key, group)
            texts.extend(found)
    assert len(shown["notices"]) == 3
    for text in texts:
        assert text.startswith("⟦") and text.endswith("⟧"), text
    assert shown["warnings"] == []
