"""Named placeholders for translatable messages.

Deliberately not ``str.format``: a translation is outside input, and format
strings can reach attributes and items of the objects they are given. Only
``{name}`` is replaced here, and ``{{`` / ``}}`` stand for literal braces.
"""

from __future__ import annotations

import re
from collections.abc import Mapping

PLACEHOLDER_PATTERN = r"\{([a-z_][a-z0-9_]*)\}"

# The doubled braces come first so "{{name}}" reads as literal text.
_TOKEN = re.compile(r"\{\{|\}\}|" + PLACEHOLDER_PATTERN)


def placeholder_names(template: str) -> frozenset[str]:
    """Return the placeholder names a message uses."""
    return frozenset(
        match.group(1) for match in _TOKEN.finditer(template) if match.group(1)
    )


def fill(template: str, values: Mapping[str, object]) -> str:
    """Insert ``str(value)`` for each known placeholder, in a single pass.

    Inserted text is never scanned again, and a placeholder without a value is
    left as it is.
    """
    if "{" not in template and "}" not in template:
        return template

    def replace(match: re.Match[str]) -> str:
        name = match.group(1)
        if name is None:
            return match.group(0)[0]
        return str(values[name]) if name in values else match.group(0)

    return _TOKEN.sub(replace, template)
