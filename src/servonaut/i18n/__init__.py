"""Translation of the text on screen, built on the standard ``gettext``."""

from __future__ import annotations

from ._lookup import active_language, install_language, tr, trc, trn
from ._pseudo import TEST_LANGUAGE
from ._startup import install_configured_language

__all__ = [
    "TEST_LANGUAGE",
    "active_language",
    "install_configured_language",
    "install_language",
    "tr",
    "trc",
    "trn",
]
