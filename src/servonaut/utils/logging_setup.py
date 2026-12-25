"""Size-rotated file logging shared by every Servonaut process entry point."""

from __future__ import annotations

import logging
import logging.handlers
import sys
from pathlib import Path
from typing import Final

# Log rotation budget: 5 × 2 MB → ≤10 MB on disk, enough headroom for a
# debug session without surprising users on a small home partition.  Uses
# stdlib RotatingFileHandler so rotation works identically on Linux / macOS
# / Windows — no logrotate / launchd / Windows-service dependency.
_LOG_MAX_BYTES: Final = 2 * 1024 * 1024
_LOG_BACKUP_COUNT: Final = 5
_LOG_FORMAT: Final = "%(asctime)s %(levelname)-7s [%(name)s] %(message)s"
# httpx and httpcore log every request URL at INFO; some URLs carry tokens
# in their query string (the relay hub's subscriber token), so they stay at
# WARNING like the other chatty libraries. The MCP SDK's Streamable HTTP
# client logs each hosted call's session id and stream retries at INFO.
# google-auth logs the path of the file GOOGLE_APPLICATION_CREDENTIALS names
# at DEBUG. The level is set on its base logger: left unset, the library cuts
# that logger off at its first request and its warnings are lost.
_NOISY_LOGGERS: Final = (
    "botocore", "boto3", "urllib3", "textual", "httpx", "httpcore",
    "mcp.client.streamable_http", "google",
)
# The Azure sign-in libraries write tenant and client ids and request addresses
# at DEBUG, INFO and WARNING, so no level of theirs is safe to keep. A failed
# sign-in reaches the log through the app's own messages.
_SILENCED_LOGGERS: Final = ("azure", "msal", "msal_extensions")
_SILENT: Final = logging.CRITICAL + 1


def warn_stderr(message: str) -> None:
    """Send a startup warning without falling back to stdout."""
    if sys.stderr is not None:
        try:
            print(message, file=sys.stderr, flush=True)
        except (OSError, ValueError):
            pass


def configure_rotating_log(
    log_dir: Path,
    *,
    filename: str = "servonaut.log",
    debug: bool = False,
    warn_on_failure: bool = True,
) -> Path | None:
    """Route the root logger to a size-rotated file, and to stderr when debugging.

    Args:
        log_dir: Directory holding the log file; created when missing.
        filename: Log file name inside ``log_dir``.
        debug: If True, also log to stderr and use DEBUG level.
        warn_on_failure: Report unavailable file logging to stderr.

    Returns:
        Path to the active log file, or None if it could not be opened.
    """
    log_file = log_dir / filename
    handlers: list[logging.Handler] = []
    try:
        log_dir.mkdir(parents=True, exist_ok=True)
        handlers.append(logging.handlers.RotatingFileHandler(
            log_file,
            maxBytes=_LOG_MAX_BYTES,
            backupCount=_LOG_BACKUP_COUNT,
            encoding="utf-8",
        ))
    except OSError:
        log_file = None
        if warn_on_failure:
            warn_stderr("servonaut: Could not enable file logging.")
    if debug:
        handlers.append(logging.StreamHandler())
    if not handlers:
        handlers.append(logging.NullHandler())

    # basicConfig is a no-op if the root logger already has handlers (e.g.
    # when --mcp and --debug are both set and setup runs twice).
    # force=True ensures rotation is always wired, even on the second call.
    logging.basicConfig(
        level=logging.DEBUG if debug else logging.INFO,
        format=_LOG_FORMAT,
        handlers=handlers,
        force=True,
    )
    for name in _NOISY_LOGGERS:
        logging.getLogger(name).setLevel(logging.WARNING)
    for name in _SILENCED_LOGGERS:
        logging.getLogger(name).setLevel(_SILENT)
    return log_file
