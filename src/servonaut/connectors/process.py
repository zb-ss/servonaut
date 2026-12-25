"""One connector process and its session, held open by one task.

The session is entered and left in that task, as the MCP client requires. All
of it runs on the host's event loop. The client is loaded only when a process
is first started.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
from pathlib import Path
from typing import TYPE_CHECKING, AsyncIterator, Callable, List, Optional

from servonaut.connectors.errors import ConnectorRefused, shown
from servonaut.connectors.launch import LaunchSpec
from servonaut.connectors.limits import HostLimits
from servonaut.connectors.transport import ProcessInfo, TransportLimits
from servonaut.providers.contract import ErrorCode, ProviderError
from servonaut.utils.file_lock import FileLockTimeout

if TYPE_CHECKING:
    from servonaut.connectors.session import ConnectorSession

logger = logging.getLogger(__name__)


def stderr_tail(info: ProcessInfo, limits: TransportLimits, secrets) -> List[str]:
    """The last lines of the error output, without the account's secrets."""
    lines = info.stderr.decode("utf-8", errors="replace").splitlines()
    if info.stderr_bytes > len(info.stderr):
        del lines[:1]  # its start was dropped, maybe in the middle of a secret
    cleaned = (shown(line, secrets) for line in lines[-limits.stderr_tail_lines:])
    # Cut after the secrets are out, so that no half of one is left.
    return [line[:limits.stderr_line_max_chars] for line in cleaned if line]


def _let_go(held, taking: "asyncio.Future") -> None:
    """Give back a hold that was taken after nobody waited for it any more."""
    if not taking.cancelled() and taking.exception() is None:
        held.__exit__(None, None, None)


@contextlib.asynccontextmanager
async def in_use(spec: LaunchSpec) -> AsyncIterator[None]:
    """Keep the release of *spec* from being removed while the block runs.

    Raises:
        ProviderError: The release is gone or can't be held.
    """
    ref = spec.release
    if ref is None:
        yield
        return
    from servonaut.connectors.install import releases

    held = releases.hold(ref.root, ref.family, ref.name)
    # In a thread: it may wait for a removal that is under way.
    taking = asyncio.ensure_future(asyncio.to_thread(held.__enter__))
    try:
        await asyncio.shield(taking)
    except asyncio.CancelledError:
        taking.add_done_callback(lambda done: _let_go(held, done))
        raise
    except (OSError, FileLockTimeout) as exc:
        logger.warning("Connector %s: its files can't be held: %s", spec.family, exc)
        raise ProviderError(
            ErrorCode.INVALID_SETTINGS,
            f"The installed files of {spec.manifest.title} can't be used. Try again; "
            "if it stays, remove the connector and install it again.",
        ) from None
    try:
        yield
    finally:
        held.__exit__(None, None, None)


class ConnectorProcess:
    """A process that is starting, running or ending.

    Attributes:
        ready: Gets the session, or why there is none.
        task: Done when the process is gone.
    """

    def __init__(
        self, spec: LaunchSpec, limits: HostLimits, supervisor: Path,
        on_failure: Callable[["ConnectorProcess"], None],
        on_gone: Callable[["ConnectorProcess"], None],
    ) -> None:
        loop = asyncio.get_running_loop()
        self.spec = spec
        self.info = ProcessInfo(on_end=self._ended)
        self.ready: "asyncio.Future[ConnectorSession]" = loop.create_future()
        # Read here too, or a start nobody waits for any more is logged as lost.
        self.ready.add_done_callback(lambda future: future.exception())
        self.slots = asyncio.Semaphore(limits.max_concurrent_calls)
        self.waiting = 0  # callers waiting for the start
        self.in_flight = 0
        self.replaced = False  # its account changed: nothing more is sent to it
        self.last_used = time.monotonic()
        self.idle_timer: Optional[asyncio.TimerHandle] = None
        self._limits = limits
        self._stop = asyncio.Event()
        self._failed = False
        self._on_failure = on_failure
        self.task = loop.create_task(self._run(supervisor))
        self.task.add_done_callback(lambda _task: on_gone(self))

    @property
    def title(self) -> str:
        return self.spec.manifest.title

    @property
    def stopping(self) -> bool:
        return self._stop.is_set()

    @property
    def idle(self) -> bool:
        running = self.ready.done() and not self.stopping
        return running and not self.in_flight and not self.waiting

    def fail(self) -> None:
        """Count one failure for this process, however many calls saw it."""
        if not self._failed:
            self._failed = True
            self._on_failure(self)

    def _ended(self) -> None:
        # While starting, the start fails by itself and says why.
        if self.ready.done() and not self.stopping:  # nobody asked for it
            self.fail()

    def stop(self) -> "asyncio.Task[None]":
        """Ask the process to end; the task that is done when it has."""
        if self.idle_timer is not None:
            self.idle_timer.cancel()
        first = not self._stop.is_set()
        # Set even when cancelling: a cancel can get lost in a finishing wait.
        self._stop.set()
        if first and not self.ready.done():
            self.task.cancel()
        return self.task

    async def _run(self, supervisor: Path) -> None:
        from servonaut.connectors.session import open_session  # loads ``mcp``

        for notice in self.spec.notices:
            logger.warning("Connector %s, account %r: %s", self.spec.family,
                           self.spec.account, notice)
        try:
            # The hold first and released last: the process ends inside it.
            async with in_use(self.spec), open_session(
                self.spec, self.spec.manifest, self._limits, self.info,
                supervisor=supervisor,
            ) as session:
                self.ready.set_result(session)
                await self._stop.wait()
        except (ProviderError, ConnectorRefused) as exc:
            self._report(exc)
        except Exception as exc:  # the runner must end, whatever the client raises
            logger.warning("Connector %s: %s", self.spec.family, type(exc).__name__)
            self._report(ProviderError(
                ErrorCode.PROVIDER_UNAVAILABLE, f"{self.title} stopped working.",
            ))
        finally:
            self._stop.set()
            if not self.ready.done():
                self.ready.set_exception(ProviderError(
                    ErrorCode.PROVIDER_UNAVAILABLE, f"{self.title} was stopped while starting.",
                ))
            if self._failed:
                self._log_failure()

    def _report(self, error: Exception) -> None:
        """A start that failed, or a session that broke."""
        logger.warning(
            "Connector %s, account %r: %s", self.spec.family, self.spec.account, error,
        )
        if not self.ready.done():
            self.ready.set_exception(error)
            if isinstance(error, ConnectorRefused):
                self._failed = True  # logged, but not a reason to wait and retry
                return
        self.fail()

    def _log_failure(self) -> None:
        for line in stderr_tail(self.info, self._limits.transport, self.spec.secrets):
            logger.warning("Connector %s wrote: %s", self.spec.family, line)
