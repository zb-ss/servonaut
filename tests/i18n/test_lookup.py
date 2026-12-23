"""``tr``, ``trn``, ``trc`` and catalogue loading."""

from __future__ import annotations

import logging
import sys
import types
from pathlib import Path

import pytest
from rich.cells import cell_len
from textual.content import Content

from servonaut.i18n import (
    TEST_LANGUAGE, active_language, install_language, tr, trc, trn,
)
from servonaut.i18n import _lookup
from tests.i18n._mo import THREE_FORMS, mo_bytes, write_catalogue

_LOGGER = "servonaut.i18n._lookup"


def _install(tmp_path: Path, messages: dict[str, str], plural_forms: str | None = None) -> None:
    write_catalogue(tmp_path, "xx", mo_bytes(messages, plural_forms))
    assert install_language("xx", tmp_path)


class _Trap:
    def __getattr__(self, name: str) -> str:
        raise AssertionError(f"attribute {name} was read")

    def __getitem__(self, key: object) -> str:
        raise AssertionError("item was read")

    def __str__(self) -> str:
        return "trap"


def test_english_fills_values_once_and_keeps_other_braces() -> None:
    assert tr("Plain text") == "Plain text"
    assert tr("Hello {name}", name="{other}", other="x") == "Hello {other}"
    assert tr("{{name}} is {name}", name="web-1") == "{name} is web-1"
    assert tr("Set {{}}") == "Set {}"
    assert tr("Missing {value}") == "Missing {value}"
    assert tr("Markup [bold]{name}[/]", name="[red]") == "Markup [bold][red][/]"


@pytest.mark.parametrize("template", [
    "{server.__class__}", "{server[0]}", "{server!r}", "{server:>10}", "{0}", "{}",
])
def test_only_plain_names_are_filled(template: str) -> None:
    assert tr(template, server=_Trap()) == template


def test_english_plural_and_context() -> None:
    assert trn("{count} line", "{count} lines", count=1) == "1 line"
    assert trn("{count} line", "{count} lines", count=0) == "0 lines"
    assert trn("One line", "{count} lines", count=2) == "2 lines"
    assert trc("verb", "Copy {name}", name="it") == "Copy it"


def test_catalogue_translations_and_context(tmp_path: Path) -> None:
    _install(tmp_path, {
        "Hello {name}": "Hallo {name}",
        "Open": "Offen",
        "verb\x04Open": "Öffnen",
    })
    assert active_language() == "xx"
    assert tr("Hello {name}", name="web-1") == "Hallo web-1"
    assert tr("Open") == "Offen"
    assert trc("verb", "Open") == "Öffnen"
    assert trc("adjective", "Open") == "Open"
    assert tr("Not in the catalogue") == "Not in the catalogue"
    assert tr("") == ""


@pytest.mark.parametrize(("count", "expected"), [
    (1, "1 plik"), (2, "2 pliki"), (5, "5 plików"), (21, "21 plik"), (22, "22 pliki"),
])
def test_three_form_plural_rule(tmp_path: Path, count: int, expected: str) -> None:
    _install(tmp_path, {
        "{count} file\x00{count} files": "{count} plik\x00{count} pliki\x00{count} plików",
    }, THREE_FORMS)
    assert trn("{count} file", "{count} files", count=count) == expected


def test_a_plural_form_may_omit_the_count(tmp_path: Path) -> None:
    _install(tmp_path, {"{count} file\x00{count} files": "ein File\x00{count} Files"})
    assert trn("{count} file", "{count} files", count=1) == "ein File"


@pytest.mark.parametrize("translation", [
    "Hallo {server.__class__}", "Hallo {0}", "Hallo {nom}", "Hallo {name} {extra}", "Hallo",
])
def test_wrong_placeholders_fall_back_and_warn_once(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, translation: str,
) -> None:
    _install(tmp_path, {"Hello {name}": translation})
    caplog.clear()  # a late-installation warning depends on what ran before
    with caplog.at_level(logging.WARNING, logger=_LOGGER):
        for _ in range(2):
            assert tr("Hello {name}", name="secret-value") == "Hello secret-value"
    assert len(caplog.records) == 1
    assert "secret-value" not in caplog.text


@pytest.mark.parametrize("forms", [
    "{count} Datei\x00{other} Dateien", "{count} Datei {x}\x00Dateien {x}",
])
def test_wrong_plural_placeholders_fall_back(tmp_path: Path, forms: str) -> None:
    _install(tmp_path, {"{count} file\x00{count} files": forms})
    assert trn("{count} file", "{count} files", count=2) == "2 files"


def test_plural_missing_a_name_falls_back(tmp_path: Path) -> None:
    _install(tmp_path, {"{name}: {count} file\x00{name}: {count} files": "a\x00b"})
    assert trn("{name}: {count} file", "{name}: {count} files", count=1, name="n") == "n: 1 file"


def test_plural_rule_that_fails_when_run(tmp_path: Path) -> None:
    _install(
        tmp_path, {"{count} file\x00{count} files": "a\x00b"},
        "nplurals=2; plural=n/0;",
    )
    assert trn("{count} file", "{count} files", count=2) == "2 files"


def _corrupt_offsets() -> bytes:
    data = mo_bytes({"Open": "Offen"})
    return data[:28] + b"\xff" * 16 + data[44:]


@pytest.mark.parametrize("content", [
    b"", b"not a catalogue", mo_bytes({"Open": "Offen"})[:30], _corrupt_offsets(),
    mo_bytes({}, "nplurals=2; plural=__import__('os');"),
    mo_bytes({}, "nplurals=2;"),
    mo_bytes({}, "nplurals=2; plural=" + "(" * 5000 + "n" + ")" * 5000 + ";"),
    mo_bytes({"Open": "Offen"}).replace(b"charset=UTF-8", b"charset=NOPE!"),
    mo_bytes({"Open": "Offen"}).replace(b"charset=UTF-8", b"charset=UTF-7"),
    mo_bytes({"Open": "Offen"}).replace(b"charset=UTF-8", b"x-header=none"),
])
def test_broken_catalogue_stays_english(tmp_path: Path, content: bytes) -> None:
    write_catalogue(tmp_path, "xx", content)
    assert install_language("xx", tmp_path) is False
    assert active_language() == "en"
    assert tr("Open") == "Open"


def test_running_out_of_memory_stays_english(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    def exhausted(stream: object) -> None:
        raise MemoryError

    write_catalogue(tmp_path, "xx", mo_bytes({"Open": "Offen"}))
    monkeypatch.setattr(_lookup.gettext, "GNUTranslations", exhausted)
    assert install_language("xx", tmp_path) is False
    assert active_language() == "en"


def test_missing_and_oversized_catalogues(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert install_language("xx", tmp_path) is False
    write_catalogue(tmp_path, "xx", mo_bytes({"Open": "Offen"}))
    monkeypatch.setattr(_lookup, "MAX_CATALOGUE_BYTES", 10)
    assert install_language("xx", tmp_path) is False
    assert active_language() == "en"


@pytest.mark.parametrize("code", [
    "../xx", "..", "a/b", "a\\b", "", "xx\n", "x" * 40, "/etc", ".hidden",
])
def test_codes_that_could_leave_the_directory_are_refused(tmp_path: Path, code: str) -> None:
    root = tmp_path / "catalogues"
    root.mkdir()
    write_catalogue(tmp_path, "xx", mo_bytes({"Open": "Offen"}))
    assert install_language(code, root) is False
    assert active_language() == "en"


def test_english_resets(tmp_path: Path) -> None:
    _install(tmp_path, {"Open": "Offen"})
    assert install_language("en")
    assert tr("Open") == "Open"


@pytest.mark.parametrize("module", [
    "servonaut.app", "servonaut.screens.sample", "servonaut.widgets.sample",
])
def test_late_installation_warns(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, module: str,
) -> None:
    monkeypatch.setitem(sys.modules, module, types.ModuleType(module))
    with caplog.at_level(logging.WARNING, logger=_LOGGER):
        install_language(TEST_LANGUAGE)
    assert "already read in English" in caplog.text


def test_test_language_keeps_the_parts_that_must_not_change() -> None:
    install_language(TEST_LANGUAGE)
    source = (
        "Press [bold]y[/bold] or \\[x] to run `ls -la` on [$text-muted]{name}[/]\n"
        "{{literal}} [link=\"https://example.com/a\"]docs[/link]"
    )
    result = tr(source, name="web-1")
    assert result.startswith("⟦") and result.endswith("⟧")
    for kept in (
        "[bold]", "[/bold]", "\\[", "`ls -la`", "[$text-muted]web-1[/]", "\n",
        '[link="https://example.com/a"]', "[/link]", "[/]",
    ):
        assert kept in result
    assert "Press" not in result and "docs" not in result
    # Doubled braces become literal ones around ordinary, translated text.
    assert "{ļ" in result and "{{" not in result


def test_test_language_is_longer_and_one_cell_wide() -> None:
    install_language(TEST_LANGUAGE)
    letters = "abcdefghijklmnopqrstuvwxyz ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    result = tr(letters)
    assert 1.35 * len(letters) <= len(result) <= 1.45 * len(letters) + 2
    assert all(cell_len(char) == 1 for char in result)
    assert trn("{count} line", "{count} lines", count=2).startswith("⟦2 ")
    assert trc("verb", "Copy").startswith("⟦")


_STYLED = "[bold]y[/bold] Copy"


@pytest.mark.parametrize(("english", "translation"), [
    (_STYLED, "[bold]y[/fett] Kopieren"),
    (_STYLED, "[link=https://example.com]y[/link] Kopieren"),
    (_STYLED, "[@click=app.quit]y[/] Kopieren"),
    (_STYLED, "[Bold]y[/Bold] Kopieren"),
    (_STYLED, "y Kopieren"),
    (_STYLED, "\\[bold]y[/bold] Kopieren"),
    (_STYLED, "[bold y Kopieren"),
    (_STYLED, "[bold]y[/bold] [\u0663% bold]Kopieren"),
    (_STYLED, "[bold]y[/bold] [\uff11 bold]Kopieren"),
    (_STYLED, "[bold]y[/bold] \\\\[@click=app.quit]Kopieren"),
    (_STYLED, "[bold]y[/bold] Kopieren \x1b]0;x\x07"),
    (_STYLED, "[bold]y[/bold] Kopieren\rx"),
    (_STYLED, "[bold]y[/bold] \u202eKopieren"),
    (_STYLED, "[bold]y[/bold] Kopieren\u2028x"),
    (_STYLED, "[bold]y[/bold] https://example.com"),
    (_STYLED, "[bold]y[/bold] Kopieren $server"),
    ("[link=https://example.com]docs[/link]", "[/link]Doku[link=https://example.com]"),
    ("Delete {server}", "\\{server} l\u00f6schen"),
    (_STYLED, "[bold]y[/bold] [bold Kopieren"),
    ("[bold]a[/bold] [italic]b[/italic]", "[bold][italic]x[/bold][/bold]"),
    ("[bold]a[/bold] [italic]b[/italic]", "[/bold]x[bold] [italic]y[/italic]"),
    ("Copy", "[bold]Kopieren[/bold]"),
    ("Copy", "[@click=app.quit]Kopieren[/]"),
])
def test_damaged_or_added_markup_falls_back(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, english: str, translation: str,
) -> None:
    _install(tmp_path, {english: translation})
    caplog.clear()
    with caplog.at_level(logging.WARNING, logger=_LOGGER):
        for _ in range(2):
            result = tr(english, server="web-1")
    assert result == english.replace("{server}", "web-1")
    assert len(caplog.records) == 1
    if "://" not in english:  # that English only renders with Rich
        Content.from_markup(result)


@pytest.mark.parametrize(("english", "translation"), [
    (_STYLED, "Kopieren [bold]y[/bold]"),
    ("[bold]a[/bold] [italic]b[/italic]", "[italic]B[/italic] [bold]A[/bold]"),
    ("[b]a[/b] [$text-muted]b[/]", "[$text-muted]B[/] [b]A[/b]"),
    ("\\[x] stays [bold]{name}[/]", "[bold]{name}[/] bleibt \\[x]"),
    (_STYLED, "[bold]y[/bold] Kopie\u200cren\nzweite Zeile"),
    ("[link=https://example.com]docs[/link]", "[link=https://example.com]Doku[/link]"),
])
def test_the_same_tags_in_another_order_are_accepted(
    tmp_path: Path, english: str, translation: str,
) -> None:
    _install(tmp_path, {english: translation})
    result = tr(english, name="web-1")
    assert result == translation.replace("{name}", "web-1")
    if "://" not in english:  # English that does not parse sets no parse demand
        Content.from_markup(result)


@pytest.mark.parametrize(("forms", "accepted"), [
    ("[b]{count}[/b] Datei\x00[b]{count}[/b] Dateien", True),
    ("{count} Datei\x00{count} Dateien", False),
    ("[b]{count}[/x] Datei\x00[b]{count}[/x] Dateien", False),
    ("[@click=app.quit]{count}[/] Datei\x00[@click=app.quit]{count}[/] Dateien", False),
])
def test_plural_markup(tmp_path: Path, forms: str, accepted: bool) -> None:
    one, many = "[b]{count}[/b] file", "[b]{count}[/b] files"
    _install(tmp_path, {f"{one}\x00{many}": forms})
    result = trn(one, many, count=2)
    assert result == ("[b]2[/b] Dateien" if accepted else "[b]2[/b] files")
    Content.from_markup(result)


def test_crossed_tags_are_refused_under_the_markup_backstop(tmp_path: Path) -> None:
    """The app's safe parser never raises, so the verdict must not rely on it."""
    from servonaut.utils import markup_backstop

    english = "[bold]a[/bold] [italic]b[/italic]"
    was_installed = markup_backstop.installed()
    markup_backstop.install()
    try:
        _install(tmp_path, {english: "[/bold]x[bold] [italic]y[/italic]"})
        _lookup.is_usable.cache_clear()
        assert tr(english) == english
    finally:
        if not was_installed:
            markup_backstop.uninstall()
