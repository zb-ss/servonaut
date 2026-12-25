"""Keep what a connector sends out of the log.

The MCP library writes the message that failed its checks into the log, text
and all. Every record that library makes inside a connector session is
replaced by one sentence without content.

This is a record factory and not a logging filter: the library logs through
the root logger and loggers of its own, a filter covers only the one logger it
is added to, and a factory sees every record.

This module imports the standard library only.
"""

from __future__ import annotations

import contextlib
import contextvars
import importlib.util
import logging
import os
import threading
from typing import Any, Iterator, Optional

# Set inside a session; the tasks the session starts inherit it, so it holds
# on any thread and nowhere else (not for the app's own MCP server or client).
_IN_SESSION: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "servonaut_connector_session", default=False,
)
_INSTALL_LOCK = threading.Lock()
_installed = False


@contextlib.contextmanager
def connector_records() -> Iterator[None]:
    """What the MCP library logs in this block says nothing a connector sent."""
    _install()
    token = _IN_SESSION.set(True)
    try:
        yield
    finally:
        _IN_SESSION.reset(token)


def _library_folder() -> Optional[str]:
    """Where the ``mcp`` package is, found without importing it."""
    spec = importlib.util.find_spec("mcp")
    origin = spec.origin if spec is not None else None
    return os.path.normcase(os.path.dirname(origin)) + os.sep if origin else None


def _install() -> None:
    global _installed
    with _INSTALL_LOCK:
        if _installed:
            return
        folder = _library_folder()
        make_record = logging.getLogRecordFactory()

        def factory(*args: Any, **kwargs: Any) -> logging.LogRecord:
            record = make_record(*args, **kwargs)
            if _IN_SESSION.get() and _from_library(record.pathname, folder):
                _neutralise(record)
            return record

        logging.setLogRecordFactory(factory)
        _installed = True


def _from_library(pathname: str, folder: Optional[str]) -> bool:
    path = os.path.normcase(pathname)
    # A frozen build records paths from the package root: "mcp/shared/...".
    return path.startswith(f"mcp{os.sep}") or (folder is not None and path.startswith(folder))


def _neutralise(record: logging.LogRecord) -> None:
    """Keep where and what kind of problem it was, and nothing it quotes."""
    where = f"{record.module}:{record.lineno}"
    if record.exc_info and record.exc_info[0] is not None:
        where = f"{where}, {record.exc_info[0].__name__}"
    record.msg = (
        f"The MCP library had a problem with a connector ({where}). "
        "Its text is not logged."
    )
    record.args = ()
    record.exc_info = None
    record.exc_text = None
    record.stack_info = None
