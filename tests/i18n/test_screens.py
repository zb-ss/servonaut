"""The converted screens, in English and in the test language."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[2]
_WARNING = (
    "This will connect over SSH to {} and run your default directory listings "
    "plus any matching keyword scan commands."
)


def _run_child(module: str, home: Path, language: str | None) -> dict:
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
        [sys.executable, "-m", f"tests.i18n.{module}"],
        cwd=_ROOT, env=env, capture_output=True, text=True, timeout=120,
    )
    assert completed.returncode == 0, completed.stderr
    return json.loads(completed.stdout.splitlines()[-1])


def test_screens_show_exact_english_by_default(tmp_path: Path) -> None:
    shown = _run_child("_screens_child", tmp_path, None)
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
    shown = _run_child("_screens_child", tmp_path, "x-test")
    texts = list(shown["notices"])
    for key in ("copy_mode", "scan_1", "scan_3"):
        for group, found in shown[key].items():
            assert found or (group == "titles" and key != "copy_mode"), (key, group)
            texts.extend(found)
    assert len(shown["notices"]) == 3
    for text in texts:
        assert text.startswith("⟦") and text.endswith("⟧"), text
    assert shown["warnings"] == []


# A key hint on a button and the mark of a checkbox or radio button.
_MARKS = re.compile("▐.+?▌")


def _own_words(shown: dict) -> list[tuple[str, str]]:
    """Every text of the dialogs, without the values that come from outside."""
    texts = []
    for dialog, groups in shown["dialogs"].items():
        for text in (text for group in groups.values() for text in group):
            text = _MARKS.sub("", text).strip()
            if text and text not in shown["values"]:
                texts.append((dialog, text))
    return texts


def test_shared_dialogs_are_translated_completely(tmp_path: Path) -> None:
    shown = _run_child("_dialogs_child", tmp_path, "x-test")
    words = _own_words(shown)
    assert {dialog for dialog, _ in words} == set(shown["dialogs"])
    untranslated = [
        entry for entry in words if not (entry[1].startswith("⟦") and entry[1].endswith("⟧"))
    ]
    assert untranslated == []
    assert shown["warnings"] == []


def test_a_name_is_shown_as_it_is_inside_a_sentence(tmp_path: Path) -> None:
    shown = _run_child("_dialogs_child", tmp_path, None)
    dialogs = shown["dialogs"]
    assert "Stop web [bold]1[/bold] (AWS)?" in dialogs["power Stop"]["statics"][1]
    assert (
        "Acme shares memory for a server at the same private address or local name as one of "
        "yours. These repeat across networks, so it could be a different machine."
    ) in dialogs["same server"]["statics"]
    assert not any("⟦" in text for _, text in _own_words(shown))


def test_the_manual_keeps_its_shape_in_every_language(tmp_path: Path) -> None:
    english, translated = (
        _run_child("_dialogs_child", tmp_path, language) for language in (None, "x-test")
    )
    for shown in (english, translated):
        assert len(shown["topics"]) > 10
        assert [topic for topic, found in shown["topics"].items() if not found] == []
    assert english["manual"]["table"] >= 9
    assert translated["manual"] == english["manual"]
