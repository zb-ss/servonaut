#!/usr/bin/env python3
"""Keep the translations of the interface in step with the source.

    python scripts/translations.py update [LANGUAGE ...]
    python scripts/translations.py check [LANGUAGE ...]

``update`` collects every text from the source, carries the existing
translations over to ``translations/<language>.po`` and compiles the catalogue
the app loads. To start a language, name it: ``update fr``. ``check`` reports
broken translations and how many texts are still missing; a missing text is
shown in English, so it is not an error.

Needs Babel, which is part of the ``test`` extra.
"""

from __future__ import annotations

import argparse
import contextlib
import gettext
import io
import sys
from collections.abc import Iterator
from pathlib import Path

from babel.messages.catalog import Catalog, Message
from babel.messages.extract import extract_from_dir
from babel.messages.mofile import write_mo
from babel.messages.pofile import read_po, write_po

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "src" / "servonaut"
TRANSLATIONS = ROOT / "translations"
CATALOGUES = PACKAGE / "locale"

sys.path.insert(0, str(ROOT / "src"))

from servonaut.i18n._verdict import is_usable  # noqa: E402

_KEYWORDS = {"tr": None, "trn": (1, 2), "trc": ((1, "c"), 2)}
_NOTE = "TRANSLATORS:"


class _Catalogue(Catalog):
    """A catalogue whose header has no dates and no addresses.

    A date would change both files on every run, also when no text changed.
    """

    mime_headers = property(lambda self: [
        ("Project-Id-Version", "Servonaut"),
        ("Language", str(self.locale_identifier)),
        ("Plural-Forms", self.plural_forms),
        ("MIME-Version", "1.0"),
        ("Content-Type", "text/plain; charset=utf-8"),
        ("Content-Transfer-Encoding", "8bit"),
    ])


def languages() -> list[str]:
    """Return the codes of the languages that have a translation file."""
    return sorted(path.stem for path in TRANSLATIONS.glob("*.po"))


def catalogue_path(language: str) -> Path:
    """Return where the app looks for the compiled catalogue."""
    return CATALOGUES / language / "LC_MESSAGES" / "servonaut.mo"


def collect(language: str) -> Catalog:
    """Return every text in the source, not translated yet."""
    catalogue = _Catalogue(
        locale=language, charset="utf-8", fuzzy=False,
        header_comment="# Texts of the Servonaut interface. See translations/README.md.",
    )
    found = extract_from_dir(
        PACKAGE, method_map=[("**.py", "python")], keywords=_KEYWORDS,
        comment_tags=(_NOTE,), strip_comment_tags=True,
    )
    # Babel warns about every f-string in a call, also when it is only a value.
    # That the text itself is a plain string is checked by tests/test_ui_text.py.
    with contextlib.redirect_stderr(io.StringIO()):
        found = sorted(found, key=lambda item: (item[0], item[1]))
    for file, line, message, comments, context in found:
        catalogue.add(
            message, locations=[(Path(file).as_posix(), line)],
            auto_comments=[" ".join(comments).strip()] if comments else (), context=context,
        )
    return catalogue


def read(path: Path, language: str) -> Catalog:
    """Read a translation file; one that does not exist yet has no texts."""
    if not path.exists():
        return Catalog(locale=language)
    with path.open("rb") as stream:
        return read_po(stream, locale=language, abort_invalid=True)


def carry_over(source: Catalog, old: Catalog) -> Catalog:
    """Put the translations of ``old`` into ``source``; texts no longer used are dropped."""
    for message in texts(source):
        known = old.get(message.id, message.context)
        # A text that became a plural, or stopped being one, starts again.
        if known is None or known.pluralizable != message.pluralizable or known.fuzzy:
            continue
        message.string = known.string
        message.user_comments = known.user_comments
    return source


def texts(catalogue: Catalog) -> Iterator[Message]:
    """Yield the messages without the header."""
    return (message for message in catalogue if message.id)


def is_translated(message: Message) -> bool:
    """Say whether every form of the message has a translation."""
    forms = message.string if message.pluralizable else (message.string,)
    return bool(forms) and all(forms)


def problems(catalogue: Catalog) -> list[str]:
    """Name the translations that the app would refuse to show."""
    refused = []
    for message in texts(catalogue):
        if not is_translated(message):
            continue
        if message.pluralizable:
            (one, many), forms, optional = message.id, message.string, frozenset({"count"})
        else:
            one = many = message.id
            forms, optional = (message.string,), frozenset()
        refused += [
            f"{form!r} for {one!r}: values, tags, brackets and backslashes must stay as they are"
            for form in forms if not is_usable(form, one, many, optional)
        ]
    return refused


def compiled(catalogue: Catalog) -> bytes:
    """Return the catalogue as the app reads it, without unfinished texts."""
    finished = _Catalogue(locale=catalogue.locale, charset="utf-8", fuzzy=False)
    for message in texts(catalogue):
        if is_translated(message) and not message.fuzzy:
            finished.add(message.id, message.string, context=message.context)
    stream = io.BytesIO()
    write_mo(stream, finished)
    return stream.getvalue()


def same_content(first: bytes, second: bytes) -> bool:
    """Compare two compiled catalogues by what they translate."""
    one, two = (gettext.GNUTranslations(io.BytesIO(data)) for data in (first, second))
    return one._catalog == two._catalog  # noqa: SLF001 - no public way to list the texts


def update(language: str) -> Catalog:
    """Refresh the translation file and the compiled catalogue of one language."""
    path = TRANSLATIONS / f"{language}.po"
    catalogue = carry_over(collect(language), read(path, language))
    path.parent.mkdir(exist_ok=True)
    with path.open("wb") as stream:
        write_po(stream, catalogue, width=0, include_lineno=False)
    target = catalogue_path(language)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(compiled(catalogue))
    return catalogue


def report(language: str, catalogue: Catalog) -> int:
    """Print the state of one language and return the number of problems."""
    found = problems(catalogue)
    total = sum(1 for _ in texts(catalogue))
    missing = sum(not is_translated(message) for message in texts(catalogue))
    print(f"{language}: {total - missing} of {total} texts translated, {len(found)} broken")
    for problem in found:
        print(f"  {problem}")
    return len(found)


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=("update", "check"))
    parser.add_argument("language", nargs="*", help="language codes (default: all)")
    options = parser.parse_args(arguments)
    broken = 0
    for language in options.language or languages():
        if options.command == "update":
            catalogue = update(language)
        else:
            path = TRANSLATIONS / f"{language}.po"
            catalogue = carry_over(collect(language), read(path, language))
        broken += report(language, catalogue)
    return 1 if broken else 0


if __name__ == "__main__":
    raise SystemExit(main())
