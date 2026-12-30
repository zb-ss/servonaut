"""The converted screens, in English and in the test language."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[2]
_WARNING = (
    "This will connect over SSH to {} and run your default directory listings "
    "plus any matching keyword scan commands."
)


def _run_child(module: str, home: Path, language: str | None, *arguments: str) -> dict:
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
        [sys.executable, "-m", f"tests.i18n.{module}", *arguments],
        cwd=_ROOT, env=env, capture_output=True, text=True, timeout=240,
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
_MARKS = re.compile(r"▐.+?▌|\[[X ]\]|\([● ]\)")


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


_TRANSLATED = re.compile("⟦[^⟦⟧]*⟧")
# An example in an empty field: a path, an address, a host or an id, never a plain word.
_EXAMPLE = re.compile(r"\S*[/~.:=_\d-]\S*|EUR|en|auto|Servonaut")
# The Azure page is a preview and not converted yet.
_PAGES_NOT_CONVERTED = {"azure"}


def _untranslated(text: str, values: list[str]) -> str:
    """What is left of *text* without its translated parts, key hints and known values."""
    left = _MARKS.sub("", text)
    while _TRANSLATED.search(left):
        left = _TRANSLATED.sub("", left)
    for value in sorted(values, key=len, reverse=True):
        left = left.replace(value, "")
    return left.strip() if any(char.isalpha() for char in left) else ""


@pytest.fixture(scope="module")
def translated_settings(tmp_path_factory: pytest.TempPathFactory) -> dict:
    """Every settings page in the test language; mounting them all takes seconds."""
    return _run_child("_settings_child", tmp_path_factory.mktemp("settings"), "x-test")


def test_settings_pages_are_translated_completely(translated_settings: dict) -> None:
    shown = translated_settings
    assert len(shown["pages"]) > 20
    # The version appears once the page has read its state: the pages are checked loaded.
    assert any("2.0.0rc1" in text for text in shown["pages"]["updates"]["statics"])
    pages = {
        **{page: groups for page, groups in shown["pages"].items() if page not in _PAGES_NOT_CONVERTED},
        "navigation": shown["navigation"], "discard": shown["discard"],
    }
    left = [
        (page, _untranslated(text, shown["values"]))
        for page, groups in pages.items() for group, texts in groups.items() for text in texts
        if not (group == "placeholders" and _EXAMPLE.fullmatch(text))
    ]
    assert [entry for entry in left if entry[1]] == []
    assert shown["warnings"] == []


def test_settings_search_finds_a_page_by_its_translated_words(
    tmp_path: Path, translated_settings: dict,
) -> None:
    english = _run_child("_settings_child", tmp_path, None)
    translated = translated_settings
    assert english["keywords"]["ip_ban"] == [
        "ip", "ban", "waf", "security", "group", "nacl", "block",
    ]
    for shown in (english, translated):
        assert shown["unfound"] == []
    for page, words in english["keywords"].items():
        assert len(translated["keywords"][page]) == len(words), page
        assert translated["keywords"][page] != words, page


def _left_in_english(shown: dict) -> list[tuple[str, str]]:
    """The texts of a child's screens that are neither translated nor known data."""
    # An ordinary word such as "Pending" is only accepted as a cell or as one part of
    # a line ("Kind: Pending"). Alone in a text it may be a forgotten translation.
    words = {word for word in shown["service_words"] if word.isalpha()}
    names = [word for word in shown["service_words"] if word not in words]

    def left_over(group: str, text: str) -> str:
        if group not in ("cells", "statics", "logs"):
            return _untranslated(text, shown["values"])
        rest = _untranslated(text, shown["values"] + names)
        if group == "statics" and text in words:
            return rest
        parts = (part.strip() for part in re.split(r"\n|·|:|  ", rest))
        return "|".join(part for part in parts if part not in words and any(map(str.isalpha, part)))

    left = [
        (name, left_over(group, text))
        for name, groups in shown["dialogs"].items() for group, texts in groups.items() for text in texts
        if not (group == "placeholders" and _EXAMPLE.fullmatch(text))
    ]
    return [entry for entry in left if entry[1]]


_CODE = re.compile(r'`[^`]*`|"[^"]*"|\S*[/:_@=$<>\d-]\S*')
_ENGLISH = re.compile(r"(?<![^\s(⟦])[A-Za-z]{3,}(?=[.,;:!?)]*(?:\s|⟧|$))")


# Keys, commands, product names and codes that stay the same inside a sentence, by child.
_KNOWN_INSIDE = {
    "_vault_child": {"AttributeError", "local"},
    "_hetzner_child": {"hetzner", "servonaut"},
    "_hetzner_dialogs_child": {"rollback"},
    "_cloud_child": {"Enter", "Name", "debian", "ubuntu", "ovh", "Public", "Cloud", "PERMIT", "TCP", "icmp",
                     "udp", "enabled"},
    "_team_ai_child": {"Ollama"},
    "_chat_child": {"servonaut"},
    # Key names (esc) and commands quoted in a sentence: tail -f, ssh -o, pip install.
    "_fleet_child": {"esc", "Esc", "tail", "ssh", "pip", "install"},
}


def _english_inside(shown: dict) -> set[str]:
    """English words inside the translated texts: a word that was put into a sentence as a value."""
    known = sorted({*shown["values"], *shown["service_words"]}, key=len, reverse=True)
    found: set[str] = set()
    for groups in shown["dialogs"].values():
        for text in (text for texts in groups.values() for text in texts):
            for value in known:
                text = text.replace(value, "0")
            for part in _inside(_CODE.sub("", text)):
                found.update(_ENGLISH.findall(part))
    return found


def _inside(text: str) -> list[str]:
    """The translated parts of *text*, each with the parts inside it."""
    parts, start, depth = [], 0, 0
    for place, char in enumerate(text):
        if char == "⟦":
            start, depth = (start if depth else place), depth + 1
        elif char == "⟧" and depth:
            depth -= 1
            if not depth:
                parts.append(text[start:place + 1])
    return parts


# The child process ends itself after 240 seconds (see _run_child).
@pytest.mark.timeout(250)
@pytest.mark.parametrize(("child", "screens"), [
    ("_vault_child", 40), ("_memory_child", 35), ("_hetzner_child", 25), ("_hetzner_dialogs_child", 130),
    ("_cloud_child aws1", 15), ("_cloud_child aws2", 15), ("_cloud_child ovh1", 15), ("_cloud_child ovh2", 15),
    ("_cloud_child ovh3", 15), ("_cloud_child ovh4", 15), ("_team_ai_child teams1", 50),
    ("_team_ai_child teams2", 50), ("_team_ai_child teams3", 25), ("_team_ai_child ai", 30), ("_chat_child", 65),
    ("_fleet_child list_loading", 6), ("_fleet_child list_outcomes", 7), ("_fleet_child list_selected", 9),
    ("_fleet_child list_filters", 15), ("_fleet_child server_pages", 20), ("_fleet_child server_dialogs", 13),
    ("_fleet_child server_actions", 4), ("_fleet_child tools", 22), ("_fleet_child scan_roots", 6),
    ("_fleet_child findings", 15), ("_fleet_child account", 13), ("_fleet_child bug_report", 9),
    ("_fleet_child drift", 12), ("_fleet_child app", 1),
])
def test_screens_of_an_area_are_translated_completely(tmp_path: Path, child: str, screens: int) -> None:
    module, *arguments = child.split()
    shown = _run_child(module, tmp_path, "x-test", *arguments)
    assert len(shown["dialogs"]) > screens
    assert _left_in_english(shown) == []
    assert _english_inside(shown) <= _KNOWN_INSIDE.get(module, set())
    assert shown["warnings"] == []


def test_the_server_list_picks_the_same_servers_in_every_language(tmp_path: Path) -> None:
    """Stored values pick the same servers everywhere; the search takes the words on screen as well."""
    english = _run_child("_fleet_rows_child", tmp_path, None)
    translated = _run_child("_fleet_rows_child", tmp_path, "x-test")
    assert translated["labels"] != english["labels"]
    assert translated["same"] == english["same"]
    assert any(english["same"]["filters"]) and all(english["by_shown_word"])
    assert all(translated["by_shown_word"])
