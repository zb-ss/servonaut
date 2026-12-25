"""Fetch the key list and the index, and keep what the reader accepts.

One refresh reads the clock once, takes the key list first and the index only
with an accepted one, and one process does it at a time. A request leaves this
computer only through :meth:`MarketRefresh.refresh`, which a page or a command
calls, or through :meth:`MarketRefresh.maybe_refresh`, which does nothing
without a connector installed from the index.
"""

from __future__ import annotations

import hashlib
import logging
import threading
import time
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Callable, Optional, Tuple

from servonaut.connectors import download
from servonaut.connectors.limits import MarketLimits
from servonaut.connectors.market import reader
from servonaut.connectors.market.index_store import (
    STATE_NEWER,
    IndexStore,
    IndexWriter,
    NewerState,
)
from servonaut.connectors.market.model import FileResult, IndexView, ReaderSettings
from servonaut.utils.endpoints import (
    CONNECTORS_URL_ENV,
    EndpointOverrideError,
    endpoint_or_default,
)
from servonaut.utils.file_lock import FileLockTimeout

logger = logging.getLogger(__name__)

DISABLED = "disabled"  # market_enabled is off
NOT_OPEN = "not_open"  # this release trusts no key yet
BAD_ADDRESS = "bad_address"
BUSY = "busy"
STORE_FAILED = "store_failed"
_NOT_READ = FileResult("not_read")


@dataclass(frozen=True)
class Refreshed:
    """How a refresh ended.

    Attributes:
        error: "" when both files were accepted, else one name: an error of the
            format, one of :mod:`~servonaut.connectors.download`, or
            ``disabled``, ``not_open``, ``bad_address``, ``busy``,
            ``written_by_newer_version`` or ``store_failed``.
        warning: ``store_failed`` when both files were kept but the note of
            this refresh could not be.
        detail: With ``http_error`` the status, with ``unreachable`` why. Text
            from outside: clean it before showing it.
        view: The index accepted by this refresh. None also when another process
            did the refresh, with "" as the error if it went well: the caller
            then reads the store.
    """

    error: str = ""
    detail: str = ""
    keys: FileResult = _NOT_READ
    index: FileResult = _NOT_READ
    view: Optional[IndexView] = None
    warning: str = ""


def _if_none_match(data: bytes) -> str:
    # Made from our own bytes: an ETag kept from the server could differ for
    # every visitor and so recognise this computer again.
    return f'"{hashlib.md5(data, usedforsecurity=False).hexdigest()}"'


def base_url(settings: ReaderSettings) -> str:
    """Where files are fetched from. The address changes nothing about trust.

    Raises:
        EndpointOverrideError: ``SERVONAUT_CONNECTORS_URL`` is set to an address
            that is not used.
    """
    return endpoint_or_default(CONNECTORS_URL_ENV, settings.origin)


class MarketRefresh:
    """Refreshes of one store; safe to share between threads."""

    def __init__(
        self, store: IndexStore, settings: ReaderSettings, limits: MarketLimits,
        *, clock: Callable[[], float] = time.time,
    ) -> None:
        self._store = store
        self._settings = settings
        self._limits = limits
        self._clock = clock
        self._starting = threading.Lock()
        self._thread: Optional[threading.Thread] = None
        # When this process last tried and whether that failed: the store can't
        # say so when it can't be written.
        self._attempted: Optional[Tuple[int, bool]] = None

    def _closed(self) -> str:
        if not self._limits.market_enabled:
            return DISABLED
        return "" if self._settings.recovery_keys else NOT_OPEN

    def refresh(self) -> Refreshed:
        """Fetch both files now. Blocks: call it off the UI thread.

        Never raises for what a server, another process or the disk does; the
        result names it.
        """
        closed = self._closed()
        if closed:
            return Refreshed(closed)
        result = self._attempt()
        self._attempted = int(self._clock()), bool(result.error)
        return result

    def _attempt(self) -> Refreshed:
        try:
            base = base_url(self._settings)
        except EndpointOverrideError as exc:
            logger.warning("%s", exc)
            return Refreshed(BAD_ADDRESS)
        try:
            return self._one_at_a_time(base)
        except FileLockTimeout:
            return Refreshed(BUSY)
        except NewerState:
            return Refreshed(STATE_NEWER)
        except OSError as exc:
            logger.warning("The connector list could not be stored: %s", exc)
            return Refreshed(STORE_FAILED, exc.strerror or type(exc).__name__)

    def _one_at_a_time(self, base: str) -> Refreshed:
        """Refresh, or wait for the process that is at it and take its result."""
        before = self._store.attempts().count
        try:
            with self._store.writing(0) as writer:
                return self._run(writer, base)
        except FileLockTimeout:
            pass
        with self._store.writing(self._limits.market_fetch_deadline_seconds) as writer:
            attempts = self._store.attempts()
            if attempts.count == before:  # whoever held it did not refresh
                return self._run(writer, base)
        return Refreshed(attempts.last_error)

    def _run(self, writer: IndexWriter, base: str) -> Refreshed:
        now = int(self._clock())
        result = self._files(writer, base, now)
        try:
            writer.note_attempt(now, result.error)
        except OSError as exc:  # what was accepted stays accepted
            logger.warning("The refresh could not be noted: %s", exc)
            result = replace(result, warning=STORE_FAILED)
        if result.error:
            logger.info("Connector list from %s: %s", base, result.error)
        return result

    def _get(self, url: str, max_bytes: int, etag: str = "") -> download.Fetched:
        return download.fetch_bytes(
            url, max_bytes=max_bytes, etag=etag,
            deadline_seconds=self._limits.market_fetch_deadline_seconds,
            socket_timeout=self._limits.market_fetch_timeout_seconds,
        )

    def _files(self, writer: IndexWriter, base: str, now: int) -> Refreshed:
        try:
            served = self._get(f"{base}/keys.json", reader.KEYS_MAX_BYTES)
        except download.DownloadError as exc:
            return Refreshed(exc.code, exc.detail, FileResult("not_fetched", exc.code))
        keys = writer.accept_keys(served.data, now)
        if keys.result != "accepted":
            return Refreshed(keys.error, keys=keys)
        try:
            index, view = self._index(writer, base, now)
        except download.DownloadError as exc:
            failed = FileResult("not_fetched", exc.code)
            return Refreshed(exc.code, exc.detail, keys, failed)
        return Refreshed(index.error or "", keys=keys, index=index, view=view)

    def _index(
        self, writer: IndexWriter, base: str, now: int,
    ) -> Tuple[FileResult, Optional[IndexView]]:
        # Asked conditionally only for a copy that can be used: "not modified"
        # would otherwise keep one that can't.
        stored = self._store.index_bytes() if self._store.usable(now).view else None
        etag = _if_none_match(stored) if stored is not None else ""
        served = self._get(f"{base}/index.json", reader.INDEX_MAX_BYTES, etag)
        # "Not modified": the stored copy is read again as if it were fetched.
        data = stored if served.data is None else served.data
        return writer.accept_index(data, now)

    # -- in the background -------------------------------------------------------

    def _last_attempt(self) -> Optional[Tuple[int, bool]]:
        """The later of what the store and this process know."""
        stored = self._store.attempts()
        try:
            then = datetime.strptime(stored.last_attempt_at, "%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            return self._attempted
        seen = int(then.replace(tzinfo=timezone.utc).timestamp()), bool(stored.last_error)
        if self._attempted is not None and self._attempted[0] >= seen[0]:
            return self._attempted
        return seen

    def _is_due(self) -> bool:
        attempt = self._last_attempt()
        if attempt is None:
            return True
        then, failed = attempt
        wait = (
            self._limits.market_retry_seconds if failed
            else self._limits.market_refresh_seconds
        )
        age = self._clock() - then
        # A time ahead of the clock says nothing about how old the copy is.
        return age < 0 or age >= wait

    def _in_background(self) -> None:
        try:
            self.refresh()
        except Exception:  # the thread's boundary: nothing else would log it
            logger.exception("Refreshing the connector list failed")

    def maybe_refresh(
        self, has_index_install: Callable[[], bool],
    ) -> Optional[threading.Thread]:
        """Start a refresh if one is due, and return without waiting for it.

        Due means: a connector is installed from the index, and the last attempt
        is older than ``market_refresh_seconds``, or than
        ``market_retry_seconds`` when it failed. The thread is a daemon: it
        never holds the app at exit. Ending it midway is harmless, since the
        state is written last and the system drops the lock.

        Returns:
            The thread that is refreshing, or None when none is needed.
        """
        if self._closed() or not has_index_install():
            return None
        with self._starting:
            if self._thread is not None and self._thread.is_alive():
                return self._thread
            if not self._is_due():
                return None
            self._thread = threading.Thread(
                target=self._in_background, name="connector-list", daemon=True,
            )
            self._thread.start()
            return self._thread
