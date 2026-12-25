"""Titles a connector that nobody reviewed may not give itself."""

from __future__ import annotations

import re
import unicodedata
from typing import List, Optional

from servonaut.providers.descriptors import builtin_provider_names
from servonaut.utils.invisible_text import visible_text

# Words that say someone checked it, or that it comes with the app.
_CLAIMS = ("official", "verified", "reviewed", "certified", "servonaut")
_BETWEEN_WORDS = re.compile(r"[\W_]+")


def _words(text: str) -> List[str]:
    """*text* without case, accents, width or invisible characters, as words."""
    plain = unicodedata.normalize("NFKD", unicodedata.normalize("NFKC", text))
    plain = "".join(char for char in plain if unicodedata.category(char) != "Mn")
    return [word for word in _BETWEEN_WORDS.split(visible_text(plain.casefold())) if word]


def builtin_name_problem(title: str) -> Optional[str]:
    """Why *title* can't be used by any connector: it begins with a name of ours."""
    words = _words(title)
    names = {"".join(_words(name)) for name in builtin_provider_names()}
    # Joined, so that a name typed with spaces in it is still found.
    if any("".join(words[:count]) in names for count in range(1, len(words) + 1)):
        return f"The title {title!r} begins with the name of a provider of Servonaut."
    return None


def title_problem(title: str) -> Optional[str]:
    """Why *title*, which nobody reviewed, can't be used; None when it can.

    It may not claim a review or an origin, nor begin with the name of a
    provider the app has built in.
    """
    if any(claim in "".join(_words(title)) for claim in _CLAIMS):
        return f"The title {title!r} claims a review or an origin it does not have."
    return builtin_name_problem(title)
