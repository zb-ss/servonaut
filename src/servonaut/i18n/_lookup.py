"""The installed language and the ``tr`` / ``trn`` / ``trc`` lookups.

The language is installed once, before the screens are imported, so class-level
tables and bindings can call these directly. Changing it needs a restart.

None of the functions escapes markup: callers escape outside values before
passing them in, exactly as they would when building the string themselves.
"""

from __future__ import annotations

import gettext
import io
import logging
import re
import struct
import sys
from pathlib import Path
from typing import Union

from ._fill import fill
from ._pseudo import TEST_LANGUAGE, PseudoCatalogue
from ._verdict import is_usable

logger = logging.getLogger(__name__)

ENGLISH = "en"
MAX_CATALOGUE_BYTES = 5 * 1024 * 1024
_DOMAIN = "servonaut"
_DEFAULT_CATALOGUES = Path(__file__).resolve().parent.parent / "locale"
_LANGUAGE_CODE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,31}")
# What gettext raises for a damaged file or a malformed plural rule.
_CATALOGUE_ERRORS = (
    OSError, ValueError, TypeError, LookupError, ArithmeticError,
    RecursionError, MemoryError, struct.error,
)

Catalogue = Union[gettext.GNUTranslations, PseudoCatalogue]

_language = ENGLISH
_catalogue: Catalogue | None = None
_warned: set[tuple[str, str]] = set()


def active_language() -> str:
    """Return the code of the installed language."""
    return _language


def install_language(code: str, catalogues: Path | None = None) -> bool:
    """Make ``code`` the language of the interface.

    Args:
        code: ``"en"``, ``TEST_LANGUAGE`` or the name of a catalogue directory.
        catalogues: Directory holding ``<code>/LC_MESSAGES/servonaut.mo``.

    Returns:
        False when the language could not be loaded; English is then active.
    """
    global _language, _catalogue
    _language, _catalogue = ENGLISH, None
    _warned.clear()
    if code == ENGLISH:
        return True
    if code == TEST_LANGUAGE:
        catalogue: Catalogue | None = PseudoCatalogue()
    else:
        catalogue = _load_catalogue(code, catalogues or _DEFAULT_CATALOGUES)
    if catalogue is None:
        return False
    _language, _catalogue = code, catalogue
    _warn_if_text_already_read()
    return True


def _load_catalogue(code: str, catalogues: Path) -> gettext.GNUTranslations | None:
    if not _LANGUAGE_CODE.fullmatch(code):
        logger.warning("Ignoring invalid language code; using English")
        return None
    path = Path(catalogues) / code / "LC_MESSAGES" / f"{_DOMAIN}.mo"
    try:
        # A pipe or device in place of the file would block the read.
        if not path.is_file():
            logger.warning("No catalogue for language %s; using English", code)
            return None
        with path.open("rb") as stream:
            data = stream.read(MAX_CATALOGUE_BYTES + 1)
        if len(data) > MAX_CATALOGUE_BYTES:
            logger.warning("Catalogue for language %s is too large; using English", code)
            return None
        catalogue = gettext.GNUTranslations(io.BytesIO(data))
        # Other encodings, UTF-7 for one, can hide control characters.
        if (catalogue.charset() or "").lower() not in ("utf-8", "utf8"):
            logger.warning("Catalogue for language %s is not UTF-8; using English", code)
            return None
        return catalogue
    except _CATALOGUE_ERRORS as exc:
        logger.warning(
            "Cannot read the catalogue for language %s (%s); using English",
            code, type(exc).__name__,
        )
        return None


def _warn_if_text_already_read() -> None:
    prefixes = ("servonaut.screens.", "servonaut.widgets.")
    if any(
        name == "servonaut.app" or name.startswith(prefixes)
        for name in list(sys.modules)
    ):
        logger.warning(
            "Language installed after interface modules were loaded; "
            "some text was already read in English"
        )


def tr(message: str, /, **values: object) -> str:
    """Translate ``message`` and fill its ``{name}`` placeholders.

    Values are inserted as ``str(value)`` and are not markup-escaped.
    """
    if _catalogue is None or not message:
        # gettext answers "" with the catalogue's header, hence the empty check.
        return fill(message, values) if values or "{" in message or "}" in message else message
    return fill(_checked(_catalogue.gettext(message), message, ""), values)


def trc(context: str, message: str, /, **values: object) -> str:
    """Translate a message that is unclear without its ``context``.

    Values are inserted as ``str(value)`` and are not markup-escaped.
    """
    if _catalogue is None or not message:
        return fill(message, values)
    return fill(_checked(_catalogue.pgettext(context, message), message, context), values)


def trn(one: str, many: str, /, *, count: int, **values: object) -> str:
    """Translate the plural form of a message for ``count``.

    ``{count}`` is available in both forms. Values are inserted as
    ``str(value)`` and are not markup-escaped.
    """
    values["count"] = count
    english = one if count == 1 else many
    if _catalogue is None:
        return fill(english, values)
    return fill(_checked_plural(_catalogue, one, many, count, english), values)


def _checked(translated: str, english: str, context: str) -> str:
    """Return the translation when it is safe to show in place of the English."""
    if translated == english or is_usable(translated, english, english):
        return translated
    _warn_once(context, english)
    return english


def _checked_plural(
    catalogue: Catalogue, one: str, many: str, count: int, english: str,
) -> str:
    try:
        translated = catalogue.ngettext(one, many, count)
    except _CATALOGUE_ERRORS:
        _warn_once("", one)
        return english
    # A plural form may leave the number out.
    if translated == english or is_usable(translated, one, many, frozenset({"count"})):
        return translated
    _warn_once("", one)
    return english


def _warn_once(context: str, message: str) -> None:
    if (context, message) in _warned:
        return
    _warned.add((context, message))
    logger.warning("Unusable %s translation of %r; showing English", _language, message)
