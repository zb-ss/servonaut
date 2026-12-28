"""The translation files, and the script that keeps them in step with the source."""

from __future__ import annotations

import gettext
import io
from pathlib import Path

import pytest

from scripts import translations
from servonaut.i18n import install_language, tr, trc, trn

_SOURCE = '''
from servonaut.i18n import tr, trc, trn

# TRANSLATORS: a place,
# not a verb.
A = tr("Home")
B = tr("Stop {server}", server=f"[{A}]")
C = trn("{count} key", "{count} keys", count=2)
D = trc("verb", "Open")
E = trc("state", "Open")
'''


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    package = tmp_path / "package"
    (package / "screens").mkdir(parents=True)
    (package / "screens" / "one.py").write_text(_SOURCE, encoding="utf-8")
    monkeypatch.setattr(translations, "TRANSLATIONS", tmp_path / "translations")
    monkeypatch.setattr(translations, "CATALOGUES", package / "locale")
    monkeypatch.setattr(translations, "PACKAGE", package)
    return tmp_path


def _translate(project: Path, replacements: dict[str, str]) -> None:
    path = project / "translations" / "de.po"
    text = path.read_text(encoding="utf-8")
    for before, after in replacements.items():
        assert text.count(before) == 1, before
        text = text.replace(before, after)
    path.write_text(text, encoding="utf-8")


@pytest.mark.parametrize("language", translations.languages())
def test_shipped_translations_can_be_shown(language: str) -> None:
    """The app shows English for a translation it refuses, without an error."""
    file = translations.read(translations.TRANSLATIONS / f"{language}.po", language)
    assert translations.problems(file) == []
    assert not [message.id for message in translations.texts(file) if message.fuzzy]


@pytest.mark.parametrize("language", translations.languages())
def test_the_compiled_catalogue_matches_its_file(language: str) -> None:
    """Editing the .po alone changes nothing on screen: run the script's ``update``."""
    file = translations.read(translations.TRANSLATIONS / f"{language}.po", language)
    shipped = translations.catalogue_path(language).read_bytes()
    assert translations.same_content(shipped, translations.compiled(file))
    assert install_language(language)


def test_every_shipped_catalogue_has_a_file() -> None:
    shipped = {path.parts[-3] for path in translations.CATALOGUES.glob("*/LC_MESSAGES/*.mo")}
    assert shipped == set(translations.languages())


def test_a_new_language_has_every_text_with_its_place_and_note(project: Path) -> None:
    translations.main(["update", "de"])
    text = (project / "translations" / "de.po").read_text(encoding="utf-8")
    for expected in (
        '#. a place, not a verb.\n#: screens/one.py\nmsgid "Home"',
        'msgid "Stop {server}"',
        'msgid "{count} key"\nmsgid_plural "{count} keys"\nmsgstr[0] ""\nmsgstr[1] ""',
        'msgctxt "verb"\nmsgid "Open"',
        'msgctxt "state"\nmsgid "Open"',
    ):
        assert expected in text
    # Neither a date, which would change the file on every run, nor an address.
    assert "Date" not in text and "@" not in text


def test_translations_reach_the_app_and_unfinished_ones_stay_english(project: Path) -> None:
    translations.main(["update", "de"])
    _translate(project, {
        'msgid "Stop {server}"\nmsgstr ""': 'msgid "Stop {server}"\nmsgstr "{server} stoppen"',
        'msgstr[0] ""\nmsgstr[1] ""': 'msgstr[0] "{count} Schlüssel"\nmsgstr[1] ""',
        'msgctxt "verb"\nmsgid "Open"\nmsgstr ""': 'msgctxt "verb"\nmsgid "Open"\nmsgstr "Öffnen"',
    })
    assert translations.main(["update"]) == 0
    assert install_language("de", project / "package" / "locale")
    assert tr("Stop {server}", server="web-1") == "web-1 stoppen"
    assert (trc("verb", "Open"), trc("state", "Open")) == ("Öffnen", "Open")
    assert trn("{count} key", "{count} keys", count=1) == "1 key"
    assert tr("Home") == "Home"


def test_an_update_keeps_translations_and_drops_unused_texts(project: Path) -> None:
    translations.main(["update", "de"])
    _translate(project, {'msgid "Home"\nmsgstr ""': 'msgid "Home"\nmsgstr "Start"'})
    source = project / "package" / "screens" / "one.py"
    source.write_text('tr("Home")\ntr("New")\n', encoding="utf-8")
    translations.main(["update"])
    file = translations.read(project / "translations" / "de.po", "de")
    assert {message.id: message.string for message in translations.texts(file)} == {
        "Home": "Start", "New": "",
    }
    before = (project / "translations" / "de.po").read_bytes()
    translations.main(["update"])
    assert (project / "translations" / "de.po").read_bytes() == before


def test_a_text_that_became_a_plural_starts_again(project: Path) -> None:
    source = project / "package" / "screens" / "one.py"
    source.write_text('tr("{count} key", count=1)\n', encoding="utf-8")
    translations.main(["update", "de"])
    _translate(project, {'msgid "{count} key"\nmsgstr ""': 'msgid "{count} key"\nmsgstr "{count} Taste"'})
    source.write_text('trn("{count} key", "{count} keys", count=1)\n', encoding="utf-8")
    translations.main(["update"])
    file = translations.read(project / "translations" / "de.po", "de")
    assert [message.string for message in translations.texts(file)] == [("", "")]


def test_a_broken_translation_is_named(project: Path, capsys: pytest.CaptureFixture[str]) -> None:
    translations.main(["update", "de"])
    _translate(project, {'msgid "Stop {server}"\nmsgstr ""': 'msgid "Stop {server}"\nmsgstr "Stoppen"'})
    assert translations.main(["check"]) == 1
    assert "'Stoppen' for 'Stop {server}'" in capsys.readouterr().out


def test_the_compiled_catalogue_has_a_charset_and_plural_rule(project: Path) -> None:
    catalogue = translations.update("de")
    header = gettext.GNUTranslations(io.BytesIO(translations.compiled(catalogue))).info()
    assert header["content-type"] == "text/plain; charset=utf-8"
    assert header["plural-forms"].startswith("nplurals=2;")
