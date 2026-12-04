"""Tell a failure to load Servonaut's own code apart from the operation's own errors.

When the installation changes under a running process, or a dependency is
broken, a lazy import fails part-way through an operation. Wrapped as that
operation's error ("credential could not be verified"), it sends the user
looking in the wrong place.
"""

from __future__ import annotations

import zlib
from typing import Optional


def code_load_failure(error: BaseException) -> Optional[BaseException]:
    """The import or archive-read failure behind *error*, or None.

    Follows the chain of causes, because callers usually wrap the original.
    Covers imports (``ImportError``, including ``zipimport.ZipImportError``),
    reads of a compressed module archive (``zlib.error``) and codecs whose
    module could not be imported (``LookupError: unknown encoding``).
    """
    seen: set[int] = set()
    current: Optional[BaseException] = error
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        if isinstance(current, (ImportError, zlib.error)):
            return current
        if isinstance(current, LookupError) and str(current).startswith("unknown encoding"):
            return current
        if current.__cause__ is not None:
            current = current.__cause__
        else:
            # The context Python would print, unless "raise ... from None" hid it.
            current = None if current.__suppress_context__ else current.__context__
    return None


def code_load_failure_message(failure: BaseException) -> str:
    """A message naming the failure's kind, never its text (it can hold paths)."""
    kind = type(failure)
    detail = kind.__name__ if kind.__module__ == "builtins" else f"{kind.__module__}.{kind.__name__}"
    module = getattr(failure, "name", None)
    if isinstance(module, str) and module:
        detail = f"{detail}: {module}"
    return (
        f"Servonaut could not load part of its own code ({detail}). If it was "
        "just updated, restart it; an MCP server is restarted by reconnecting it."
    )
