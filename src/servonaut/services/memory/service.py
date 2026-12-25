"""MemoryService — orchestrator for server memory probing.

T1 scope: skeleton + ``build`` method that dispatches probers in parallel
and persists results through ``MemoryStore``.  Prober instantiation is
wired in T2 once the concrete prober classes exist.

T3 scope: ``get_summary`` and ``write_summary`` are fully implemented using
the deterministic :mod:`summariser` module.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import random
import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, TYPE_CHECKING

from .finding_rank import rank_findings
from .interfaces import MemoryServiceInterface, MemoryModuleMissingError, ModuleProberInterface, ModuleResult
from .provider import instance_provider
from .redaction import default_redactor, noop_redactor, scan_for_secrets
from servonaut.providers.rows import ssh_hints
from servonaut.services.connection_service import hinted_login
from servonaut.services.ssh_mux import DIRECT_OPTIONS, ControlMaster, multiplexing_supported
from .status import BUSY_BUILD_REASON, STOPPED_REASON, is_stopped_instance
from .store import MemoryStore, RecordLockTimeout, _validate_finding_id
from .team_merge import share_identity
from .summariser import build_summary_markdown
from servonaut.services.bw_key_notice import BW_KEY_UNAVAILABLE, bw_key_notice
from servonaut.services.shared_servers import is_shared_row
from servonaut.services.ssh_host_keys import (
    SSH_FAILURE_EXIT_CODE,
    HostKeyProblem,
    HostKeyTarget,
    detect_host_key_problem,
)
from servonaut.utils.ssh_names import SSHRefusal

# TYPE_CHECKING import for sync service (break circular dep at runtime)
if TYPE_CHECKING:
    from .sync_service import MemorySyncService as _MemorySyncService


# ---------------------------------------------------------------------------
# BuildReport — per-module success / failure surfaced by build_report().
# `build()` keeps returning the legacy dict so existing callers stay intact.
# MCP tools consume BuildReport to give agents actionable feedback instead of
# a silent empty dict when probes fail.
# ---------------------------------------------------------------------------

# ``BuildReport.overall_reason`` when ssh refused the host key. Nothing is
# persisted in that case: no output came from the real host.
HOST_KEY_BUILD_REASON = "host_key_verification_failed"

# ``BuildReport.overall_reason`` when no probe command reached the server
# (login refused, host unreachable, unusable vault key, no answer in time).
# Nothing is persisted: empty output would overwrite the stored snapshot.
SSH_FAILED_BUILD_REASON = "ssh_connection_failed"

# Shown when a single build is asked for a stopped or terminated server.
_STOPPED_MESSAGE = (
    "The server is stopped, so nothing was probed; the stored memory was kept."
)

#: ``ModuleBuildFailure.reason`` when the server's vault key cannot be used.
VAULT_CREDENTIAL_FAILURE = "vault_credential_unavailable"
BAD_SSH_NAME_FAILURE = "ssh_bad_name"
#: ``ModuleBuildFailure.reason`` when the Servonaut service rate-limited the
#: server's vault key lookup twice (after waiting for its Retry-After once).
VAULT_RATE_LIMITED = "vault_rate_limited"
#: ``ModuleBuildFailure.reason`` when no probe command answered in time.
SSH_NO_RESPONSE = "ssh_no_response"

# What each connection failure means. No host names: the text reaches MCP
# clients and hosted AI, and in demo mode the TUI.
_SSH_FAILURE_MESSAGES: Dict[str, str] = {
    "ssh_auth_failed": (
        "SSH refused the login. Check the server's SSH key, login user or vault binding."
    ),
    "ssh_unreachable": "The server could not be reached over SSH.",
    "ssh_failed": "SSH failed before any probe command ran.",
    SSH_NO_RESPONSE: "The server did not answer any probe command over SSH in time.",
    VAULT_RATE_LIMITED: (
        "The Servonaut service is limiting requests from this computer, so the server's vault "
        "key could not be fetched. Nothing is wrong with the setup: try again later."
    ),
}
_SNAPSHOT_KEPT = "Nothing was probed; the stored memory was kept."


_MULTIPLEX_ERROR_MARKERS = (
    "controlpath", "controlpersist", "controlmaster", "unix_listener", "mux_",
)


def _is_multiplex_error(diagnostics: str) -> bool:
    """Whether ssh's messages say it cannot share a connection here (not that the server failed)."""
    text = (diagnostics or "").lower()
    return any(marker in text for marker in _MULTIPLEX_ERROR_MARKERS)


def _jitter(limit: float) -> float:
    """A random extra pause of up to *limit* seconds (a seam for tests)."""
    return random.uniform(0.0, limit) if limit > 0 else 0.0


async def _wait(seconds: float) -> None:
    """Sleep *seconds* (a seam for tests)."""
    await asyncio.sleep(seconds)


@dataclass(frozen=True)
class SshConnectionProblem:
    """Why a runner's commands cannot reach the server (see ``_make_ssh_runner``)."""

    reason: str
    message: str


def _runner_connection_problem(runner: Any) -> Optional[SshConnectionProblem]:
    """Why none of *runner*'s commands reached the server, or None."""
    problem = getattr(runner, "connection_problem", None)
    if isinstance(problem, SshConnectionProblem):
        return problem
    started = getattr(runner, "commands_started", None)
    answered = getattr(runner, "commands_answered", None)
    if isinstance(started, int) and started > 0 and answered == 0:
        return SshConnectionProblem(SSH_NO_RESPONSE, _SSH_FAILURE_MESSAGES[SSH_NO_RESPONSE])
    return None


@dataclass
class ModuleBuildFailure:
    """A single module probe that did not yield a ModuleResult.

    Attributes:
        module: Prober name (``"os"``, ``"runtimes"``, …), or ``"ssh"``
            for a refused host key or a failed connection.
        reason: Machine-readable code: ``"timeout"`` | ``"exception"`` |
            ``"ssh_host_key_<kind>"`` | ``"ssh_auth_failed"`` |
            ``"ssh_unreachable"`` | ``"ssh_failed"`` | ``"ssh_no_response"`` |
            ``"vault_credential_unavailable"`` | ``"vault_rate_limited"``.
        message: Short human-readable detail (redacted exception message).
    """

    module: str
    reason: str
    message: str = ""


@dataclass
class BuildReport:
    """Outcome of a single ``build_report()`` invocation.

    Attributes:
        successes: ``module_name → ModuleResult`` for modules that were
            probed AND stored.
        failures: Per-module probe failures (timeouts, exceptions, a record
            another process kept busy).
        unsaved: ``module_name → ModuleResult`` for modules that were probed
            but not stored because their record stayed busy; nothing probed
            is lost to a caller that wants to show or retry them.
        overall_reason: Machine-readable code when ``successes`` is empty
            (``"opt_out"`` | ``"disabled"`` | ``"stopped"`` |
            ``"no_modules_matched"`` | ``"all_probers_failed"`` |
            ``"record_busy"`` | ``HOST_KEY_BUILD_REASON`` |
            ``SSH_FAILED_BUILD_REASON``); ``None`` on partial / full success.
    """

    successes: Dict[str, ModuleResult] = field(default_factory=dict)
    failures: List[ModuleBuildFailure] = field(default_factory=list)
    overall_reason: Optional[str] = None
    unsaved: Dict[str, ModuleResult] = field(default_factory=dict)

    @property
    def count(self) -> int:
        return len(self.successes)

    @property
    def has_any_success(self) -> bool:
        return bool(self.successes)

    @property
    def unsaved_message(self) -> Optional[str]:
        """Which probed modules were not stored, and what to do, or None."""
        if not self.unsaved:
            return None
        n = len(self.unsaved)
        noun = "module was" if n == 1 else "modules were"
        return (
            f"{n} {noun} probed but not saved: another Servonaut process was "
            "changing this server's memory. Run it again."
        )

    @property
    def unreached_message(self) -> Optional[str]:
        """Why no probe command reached the server, or None.

        Set for a refused host key, a failed SSH connection and a stopped
        server; nothing was stored in any of those cases.
        """
        unreached = (HOST_KEY_BUILD_REASON, SSH_FAILED_BUILD_REASON, STOPPED_REASON)
        if self.overall_reason in unreached and self.failures:
            return self.failures[0].message
        return None

if TYPE_CHECKING:
    from servonaut.services.interfaces import SSHServiceInterface, ConnectionServiceInterface

logger = logging.getLogger(__name__)

# Hard cap on parallel SSH sessions per ``build`` call.
_MAX_CONCURRENT_PROBES = 8

# Section header markers in drop order (least important first).
# Each entry is the Markdown heading prefix used in summariser.py output.
_DROP_ORDER = [
    "## Identity",
    "## Runtimes",
    "## Services",
    "## Web stack",
    "## Logs",
    "## Databases",
    "## Containers",
    "## Network",
    "## Git",
    "## Disk",
    "## Findings",
    "## Annotations",
    # "## Data quality" is intentionally absent — it is never dropped.
]


def _select_redactor(config: Any) -> Any:
    """Return the redactor callable appropriate for *config*.

    When ``config.redaction_enabled`` is True (the default) we return the
    production regex-based ``default_redactor``; otherwise we fall back to
    ``noop_redactor``.  A missing config object (test fixtures) also yields
    the noop so tests remain deterministic.
    """
    redaction_enabled = getattr(config, "redaction_enabled", False)
    return default_redactor if redaction_enabled else noop_redactor


def _truncate_summary(summary: str, char_cap: int) -> str:
    """Drop sections bottom-up until *summary* fits within *char_cap* chars.

    The strategy mirrors the section priority order in :mod:`summariser`:
    Identity is most informative, Data quality must always survive, everything
    in between is dropped starting from the least important (bottom) up.

    Args:
        summary: Full Markdown summary string.
        char_cap: Maximum character count for the result.

    Returns:
        Truncated summary string that is ≤ *char_cap* chars.
    """
    if len(summary) <= char_cap:
        return summary

    # Split on "\n\n" (the separator used between sections in summariser).
    # The first element is always the header line.
    parts = summary.split("\n\n")

    # Try dropping sections from the lowest-priority end first.
    for heading in reversed(_DROP_ORDER):
        # Find and remove the first part that starts with this heading.
        for i, part in enumerate(parts):
            if part.startswith(heading):
                parts.pop(i)
                break
        candidate = "\n\n".join(parts)
        if len(candidate) <= char_cap:
            return candidate

    # Last resort: hard truncate with a marker.
    joined = "\n\n".join(parts)
    return joined[:char_cap - 15] + "\n\n_(truncated)_"


class MemoryService(MemoryServiceInterface):
    """Orchestrates per-module probing and delegates persistence to MemoryStore.

    Args:
        store: ``MemoryStore`` instance for JSON I/O.  When ``None``, a default
            ``MemoryStore`` is created with ``noop_redactor`` pre-wired so the
            redaction seam is live for T9 to swap in a real implementation.
        config: ``MemoryConfig`` instance for TTL overrides and feature flags.
        probers: List of concrete ``ModuleProberInterface`` implementations.
            T2 injects these; T1 leaves the list empty by default.
        ssh_service: Optional SSH service for building remote runners.
        connection_service: Optional connection service for resolving SSH params.
    """

    # Class-level so a stand-in built without __init__ still works.
    _connection_rows: Any = None
    _bw_keys: Any = None

    def __init__(
        self,
        store: Optional[MemoryStore] = None,
        config: Any = None,  # MemoryConfig — kept as Any to avoid circular import at runtime
        probers: Optional[List[ModuleProberInterface]] = None,
        ssh_service: Optional["SSHServiceInterface"] = None,
        connection_service: Optional["ConnectionServiceInterface"] = None,
    ) -> None:
        # Default store wiring follows MemoryConfig.redaction_enabled: on by
        # default we inject the T9 regex library; when an operator flips the
        # flag off (or config is None in narrow test fixtures) we fall back to
        # ``noop_redactor`` so behaviour is deterministic. Callers supplying an
        # explicit ``store`` are respected as-is.
        self._store = (
            store if store is not None
            else MemoryStore(redactor=_select_redactor(config))
        )
        self._config = config
        wait = getattr(config, "record_lock_wait", None)
        if callable(wait):
            self._store.set_record_lock_wait(*wait())
        self._probers: List[ModuleProberInterface] = probers or []
        self._ssh_service = ssh_service
        self._connection_service = connection_service
        # A server's vault credential (see set_vault_runtime), applied on top
        # of the local connection by every SSH runner made here.
        self._vault_runtime: Any = None
        self._vault_leases: Any = None
        self._bw_keys: Any = None
        # Connection caps per bastion, shared by every build of this service.
        self._bastion_gates: Dict[tuple[str, int], asyncio.Semaphore] = {}
        # Asked per build for (team_rows, fleet_rows); see set_connection_rows.
        self._connection_rows: Any = None
        # Demo mode resolvers (identity until the app wires them): every
        # instance dict / id entering the public surface is mapped back to
        # the real record before probes, storage keys or the sync queue.
        self._resolve_instance: Callable[[Dict[str, Any]], Dict[str, Any]] = lambda inst: inst
        self._resolve_id: Callable[[str], str] = lambda instance_id: instance_id
        # Optional sync service hook — set after construction via set_sync_service()
        # to break circular dependency (MemoryService ↔ MemorySyncService).
        self._sync_service: Optional["_MemorySyncService"] = None

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    async def build(
        self,
        instance: Dict[str, Any],
        modules: Optional[List[str]] = None,
    ) -> Dict[str, ModuleResult]:
        """Probe *modules* for *instance* in parallel, persist results.

        Legacy API — returns only the successful modules.  New callers that
        need per-module failure reasons should use :meth:`build_report`.
        """
        instance = self._resolve_instance(instance)
        report = await self.build_report(instance, modules)
        return report.successes

    async def build_report(
        self,
        instance: Dict[str, Any],
        modules: Optional[List[str]] = None,
    ) -> BuildReport:
        """Probe *modules* for *instance* and return successes + failures.

        Unlike :meth:`build`, this method surfaces per-module failure reasons
        (timeouts, exceptions) so callers — especially MCP agents — can tell
        a user *why* a memory build produced zero modules.

        Args:
            instance: Instance dict (``id``, ``name``, ``provider``, etc.).
            modules: Module names to probe; ``None`` or ``["*"]`` probes all
                enabled modules.

        Returns:
            ``BuildReport`` with per-module successes, failures, and an
            ``overall_reason`` code when the report produced zero successes.
        """
        instance = self._resolve_instance(instance)
        instance_id = instance.get("id") or instance.get("name", "")
        provider = instance_provider(instance)
        name = instance.get("name", instance_id)

        if not self._config.enabled:
            logger.info("Memory is disabled in config; skipping build for %s", instance_id)
            return BuildReport(overall_reason="disabled")

        if self._config.is_instance_disabled(instance_id, name):
            logger.info("Memory disabled for instance %s via per_server_overrides", instance_id)
            return BuildReport(overall_reason="opt_out")

        if is_stopped_instance(instance):
            logger.info("Memory build for %s skipped: server is stopped", instance_id)
            return BuildReport(
                failures=[ModuleBuildFailure("provider", STOPPED_REASON, _STOPPED_MESSAGE)],
                overall_reason=STOPPED_REASON,
            )

        selected_probers = self._select_probers(modules)
        if not selected_probers:
            logger.debug("No probers to run for %s (modules=%s)", instance_id, modules)
            return BuildReport(overall_reason="no_modules_matched")

        # Bind instance to LogsProber (which uses a different probe path).
        for prober in selected_probers:
            if hasattr(prober, "set_instance"):
                prober.set_instance(instance)

        connection_rows = await self._load_connection_rows()
        for prober in selected_probers:
            if hasattr(prober, "set_connection_rows"):
                prober.set_connection_rows(*connection_rows)
        ssh_runner = self._make_ssh_runner(instance, connection_rows=connection_rows, multiplex=True)

        semaphore = asyncio.Semaphore(_MAX_CONCURRENT_PROBES)

        async def run_one(
            prober: ModuleProberInterface,
        ) -> tuple[str, Optional[ModuleResult], Optional[ModuleBuildFailure]]:
            module_name = prober.name
            if module_name in self._config.disabled_modules:
                logger.debug("Module %s is disabled in config", module_name)
                # Config-disabled is not a failure to surface — user opted out.
                return (module_name, None, None)
            async with semaphore:
                try:
                    result = await prober.probe(ssh_runner)
                    return (module_name, result, None)
                except asyncio.TimeoutError:
                    logger.warning("Prober %s timed out for %s", module_name, instance_id)
                    return (
                        module_name,
                        None,
                        ModuleBuildFailure(
                            module=module_name,
                            reason="timeout",
                            message="Prober exceeded its time budget.",
                        ),
                    )
                except Exception as exc:  # noqa: BLE001
                    logger.error(
                        "Prober %s failed for %s: %s", module_name, instance_id, exc
                    )
                    return (
                        module_name,
                        None,
                        ModuleBuildFailure(
                            module=module_name,
                            reason="exception",
                            message=str(exc)[:240],
                        ),
                    )

        try:
            # Connection preparation (vault lookup, Retry-After, bastion slot,
            # shared connection) has a budget of its own; the probers' command
            # clocks start only once it is done.
            prepare = getattr(ssh_runner, "prepare", None)
            if prepare is not None:
                await prepare()
            tasks = [run_one(p) for p in selected_probers]
            raw_results = await asyncio.gather(*tasks)
        finally:
            # Success, failure or cancellation: the shared connection ends with the build.
            await self._close_runner(ssh_runner)

        host_key_problem = getattr(ssh_runner, "host_key_problem", None)
        if isinstance(host_key_problem, HostKeyProblem):
            # Probers swallow runner errors into partial results; keep the
            # stored snapshot instead of overwriting it with empty output.
            return BuildReport(
                failures=[ModuleBuildFailure(
                    module="ssh",
                    reason=host_key_problem.reason_code,
                    # The report reaches MCP clients and hosted AI too.
                    message=host_key_problem.agent_message,
                )],
                overall_reason=HOST_KEY_BUILD_REASON,
            )

        connection_problem = _runner_connection_problem(ssh_runner)
        if connection_problem is not None:
            logger.warning(
                "Memory build for %s skipped: %s", instance_id, connection_problem.reason,
            )
            return BuildReport(
                failures=[ModuleBuildFailure(
                    module="ssh",
                    reason=connection_problem.reason,
                    message=f"{connection_problem.message} {_SNAPSHOT_KEPT}",
                )],
                overall_reason=SSH_FAILED_BUILD_REASON,
            )

        successes: Dict[str, ModuleResult] = {}
        unsaved: Dict[str, ModuleResult] = {}
        failures: List[ModuleBuildFailure] = []
        probed_modules: List[str] = []

        for _module_name, result, failure in raw_results:
            if failure is not None:
                failures.append(failure)
                continue
            if result is None:
                continue
            # Stamp probed_at if the prober didn't set it.
            if not result.probed_at:
                result.probed_at = datetime.now(tz=timezone.utc).isoformat()
            # The save may wait for a record another process holds: keep that
            # wait off the event loop, and let one busy module not cost the rest.
            try:
                await asyncio.to_thread(self._save_result, result, instance_id, provider)
            except RecordLockTimeout:
                result.partial = True
                unsaved[result.module] = result
                failures.append(ModuleBuildFailure(
                    module=result.module,
                    reason=BUSY_BUILD_REASON,
                    message=(
                        "Another Servonaut process was changing this server's memory, "
                        "so this result was not saved. Try again."
                    ),
                ))
                continue
            successes[result.module] = result
            self._enqueue_result(result, instance_id, provider, instance)
            probed_modules.append(result.module)

        if probed_modules:
            # The index has its own lock another process may hold: wait for it
            # off the event loop. The modules are stored already, so a busy
            # index only leaves the listing behind until the next write.
            try:
                await asyncio.to_thread(
                    self._index_build, instance, instance_id, name, provider, probed_modules
                )
            except RecordLockTimeout:
                logger.warning("Memory index not updated after a build: it was busy")

        overall_reason: Optional[str] = None
        if not successes and unsaved:
            overall_reason = BUSY_BUILD_REASON
        elif not successes and failures:
            overall_reason = "all_probers_failed"
        return BuildReport(
            successes=successes,
            failures=failures,
            overall_reason=overall_reason,
            unsaved=unsaved,
        )

    def _index_build(
        self,
        instance: Dict[str, Any],
        instance_id: str,
        name: str,
        provider: str,
        modules: List[str],
    ) -> None:
        """List *modules* of a build in the memory index (blocking: run off the loop)."""
        if is_shared_row(instance):
            # So a re-share can be matched to this entry, from any surface.
            self._store.set_share_identity(instance_id, share_identity(instance))
        self._store.update_index(
            instance_id=instance_id,
            name=name,
            provider=provider,
            modules=modules,
        )

    async def refresh(
        self,
        instance: Dict[str, Any],
        modules: Optional[List[str]] = None,
    ) -> Dict[str, ModuleResult]:
        """Re-probe stale (or all requested) modules for *instance*.

        For T1 this is identical to ``build``.  T2 may add staleness checks
        to skip fresh modules.
        """
        instance = self._resolve_instance(instance)
        return await self.build(instance, modules)

    async def refresh_report(
        self,
        instance: Dict[str, Any],
        modules: Optional[List[str]] = None,
    ) -> BuildReport:
        """Re-probe with full success/failure reporting (see ``build_report``)."""
        instance = self._resolve_instance(instance)
        return await self.build_report(instance, modules)

    def get(
        self,
        instance_id: str,
        module: str,
        provider: str = "custom",
    ) -> Optional[Dict[str, Any]]:
        """Return stored JSON dict for *module* on *instance_id*, or ``None``."""
        instance_id = self._resolve_id(instance_id)
        return self._store.get_module(instance_id, module, provider)

    async def get_summary(
        self,
        instance_meta: Dict[str, Any],
        max_tokens: int = 1500,
    ) -> str:
        """Return a token-efficient Markdown summary for *instance_meta*.

        Delegates to the deterministic :func:`build_summary_markdown` helper
        then applies a character cap with bottom-up section truncation so that
        the most important sections (Data quality, Annotations) survive.

        Args:
            instance_meta: Instance dict with ``id``, ``name``, ``provider``.
            max_tokens: Approximate upper bound; 1 token ≈ 4 chars.

        Returns:
            Markdown summary string, never exceeding ``max_tokens * 4`` chars.
        """
        instance_meta = self._resolve_instance(instance_meta)
        summary = build_summary_markdown(
            store=self._store,
            instance_meta=instance_meta,
            config=self._config,
        )
        char_cap = max_tokens * 4
        if len(summary) > char_cap:
            summary = _truncate_summary(summary, char_cap)
        return summary

    async def write_summary(
        self,
        instance_meta: Dict[str, Any],
    ) -> Path:
        """Write the deterministic summary to ``summary.md`` for *instance_meta*.

        Args:
            instance_meta: Instance dict with ``id``, ``name``, ``provider``.

        Returns:
            Path to the written ``summary.md`` file.
        """
        instance_meta = self._resolve_instance(instance_meta)
        summary = await self.get_summary(instance_meta)
        instance_id = instance_meta.get("id") or instance_meta.get("name", "")
        provider = instance_provider(instance_meta)
        return self._store.write_summary(instance_id, summary, provider=provider)

    def clear(
        self,
        instance_id: str,
        modules: Optional[List[str]] = None,
        provider: str = "custom",
    ) -> None:
        """Delete stored memory for *instance_id*."""
        instance_id = self._resolve_id(instance_id)
        self._store.clear(instance_id, modules, provider)

    def purge(self, instance_id: str) -> bool:
        """Delete every trace of *instance_id*'s local memory; whether there was any."""
        return self._store.purge(self._resolve_id(instance_id))

    async def pin(
        self,
        instance_id: str,
        module: str,
        field: str,
        value: Any,
        pinned_by: str,
        provider: str = "custom",
    ) -> None:
        """Pin a user-declared value for *field* in *module* for *instance_id*.

        Args:
            instance_id: Instance identifier.
            module: Module name, e.g. ``"os"``.
            field: Key to set inside ``data["declared"]``.
            value: Value to store.
            pinned_by: Username or agent identity that set the pin.
            provider: Provider slug for the storage sub-directory.

        Raises:
            MemoryModuleMissingError: If no stored data exists for *module*.
            ValueError: If *instance_id* or *module* fails safety validation.
        """
        instance_id = self._resolve_id(instance_id)
        from .store import _validate_module_name  # noqa: PLC0415
        _validate_module_name(module)
        data = self._store.get_module(instance_id, module, provider)
        if data is None:
            raise MemoryModuleMissingError(instance_id, module)
        if "declared" not in data or not isinstance(data["declared"], dict):
            data["declared"] = {}
        data["declared"][field] = {
            "value": value,
            "pinned_by": pinned_by,
            "at": datetime.now(timezone.utc).isoformat(),
        }
        self._store.save_module(instance_id, module, data, provider)
        logger.debug("Pinned field %s.%s for %s (by %s)", module, field, instance_id, pinned_by)

    def list_all(self) -> List[Dict[str, Any]]:
        """Return index entries for all instances that have memory."""
        index_entries = []
        for instance_id in self._store.list_instances():
            entry = self._store.get_index_entry(instance_id)
            if entry:
                index_entries.append({"instance_id": instance_id, **entry})
        return index_entries

    @property
    def snapshot_stale_seconds(self) -> int:
        """Server-level staleness threshold in seconds.

        Drives the fleet/instances "Stale" badge: a server's whole snapshot
        is considered stale once its newest probe is older than this. Reads
        ``MemoryConfig.snapshot_stale_seconds`` and falls back to the schema
        default when config is absent or holds a non-positive value.
        """
        from servonaut.config.schema import DEFAULT_SNAPSHOT_STALE_SECONDS

        val = getattr(self._config, "snapshot_stale_seconds", None)
        if isinstance(val, int) and not isinstance(val, bool) and val > 0:
            return val
        return DEFAULT_SNAPSHOT_STALE_SECONDS

    @property
    def first_connect_reprompt_seconds(self) -> int:
        """Re-prompt threshold for the first-connect "Build memory" banner.

        A server that already has memory is only re-prompted once its
        snapshot is older than this. Reads
        ``MemoryConfig.first_connect_reprompt_seconds`` with the schema
        default as a fallback.
        """
        from servonaut.config.schema import DEFAULT_FIRST_CONNECT_REPROMPT_SECONDS

        val = getattr(self._config, "first_connect_reprompt_seconds", None)
        if isinstance(val, int) and not isinstance(val, bool) and val > 0:
            return val
        return DEFAULT_FIRST_CONNECT_REPROMPT_SECONDS

    def stale_modules(self, instance_id: str, provider: str = "custom") -> List[str]:
        """Return list of module names that exist on disk AND are past their TTL (missing modules are NOT included).

        Delegates to ``MemoryStore.stale_modules`` using the service's own
        ``MemoryConfig`` so callers never need to pass config directly.

        Args:
            instance_id: Instance identifier.
            provider: Provider slug.

        Returns:
            List of stale module name strings.
        """
        instance_id = self._resolve_id(instance_id)
        return self._store.stale_modules(instance_id, self._config, provider)

    def get_all_modules(
        self, instance_id: str, provider: str = "custom"
    ) -> Dict[str, Dict[str, Any]]:
        """Return all stored modules for *instance_id* as ``{module: data}``.

        Args:
            instance_id: Instance identifier.
            provider: Provider slug.
        """
        instance_id = self._resolve_id(instance_id)
        return self._store.get_all_modules(instance_id, provider)

    def get_annotations_path(
        self, instance_id: str, provider: str = "custom"
    ) -> "Path":
        """Return the annotations file path for *instance_id* (may not exist yet).

        Args:
            instance_id: Instance identifier.
            provider: Provider slug.
        """
        instance_id = self._resolve_id(instance_id)
        return self._store.get_annotations_path(instance_id, provider)

    def read_annotations(self, instance_id: str, provider: str = "custom") -> str:
        """Return the annotations content for *instance_id*, or empty string if none.

        Public proxy so callers (screens, CLI, MCP) never reach into ``_store`` directly.

        Args:
            instance_id: Instance identifier.
            provider: Provider slug.
        """
        instance_id = self._resolve_id(instance_id)
        return self._store.read_annotations(instance_id, provider)

    def read_annotations_strict(self, instance_id: str, provider: str = "custom") -> str:
        """Like :meth:`read_annotations`, but an unreadable file raises (see the store)."""
        instance_id = self._resolve_id(instance_id)
        return self._store.read_annotations_strict(instance_id, provider)

    def annotations_fingerprint(self, instance_id: str, provider: str = "custom"):
        """Exact-bytes digest, size and modified time of the notes file, or ``None``.

        Public proxy so the sync layer never reaches into ``_store``.
        """
        instance_id = self._resolve_id(instance_id)
        return self._store.annotations_fingerprint(instance_id, provider)

    def write_annotations(
        self, instance_id: str, content: str, provider: str = "custom",
        *, modified_at: Optional[str] = None,
    ) -> Path:
        """Persist *content* as the annotations for *instance_id* and return the path.

        Public proxy so callers (screens, CLI, MCP) never reach into ``_store`` directly.

        Args:
            instance_id: Instance identifier.
            content: Raw annotation text to write.
            provider: Provider slug.
            modified_at: Record the notes' hash and this time in the same locked step.
        """
        instance_id = self._resolve_id(instance_id)
        return self._store.write_annotations(
            instance_id, content, provider, modified_at=modified_at
        )

    def annotation_lock(self, instance_id: str, *, wait: bool = True):
        """Hold the record lock of *instance_id* (see ``MemoryStore.annotation_lock``)."""
        return self._store.annotation_lock(self._resolve_id(instance_id), wait=wait)

    def write_annotations_if_unchanged(
        self, instance_id: str, expected_hash: str, content: str, provider: str = "custom",
        *, modified_at: Optional[str] = None,
    ) -> bool:
        """Write the notes only if they still hash to *expected_hash* (see the store)."""
        instance_id = self._resolve_id(instance_id)
        return self._store.write_annotations_if_unchanged(
            instance_id, expected_hash, content, provider, modified_at=modified_at
        )

    def write_annotation_draft(
        self, instance_id: str, content: str, provider: str = "custom"
    ) -> Path:
        """Keep *content* beside the notes as a private, uniquely named draft."""
        instance_id = self._resolve_id(instance_id)
        return self._store.write_annotation_draft(instance_id, content, provider)

    def get_annotations_meta(self, instance_id: str) -> Dict[str, Any]:
        """Return the annotations metadata dict for *instance_id*.

        Public proxy so callers (screens, CLI, MCP) never reach into ``_store`` directly.

        Args:
            instance_id: Instance identifier.
        """
        instance_id = self._resolve_id(instance_id)
        return self._store.get_annotations_meta(instance_id)

    def set_annotations_meta(
        self,
        instance_id: str,
        *,
        annotations_hash: Optional[str] = None,
        annotations_synced_at: Optional[str] = None,
        annotations_modified_at: Optional[str] = None,
    ) -> None:
        """Update annotations metadata fields for *instance_id*.

        Public proxy so callers (screens, CLI, MCP) never reach into ``_store`` directly.

        Args:
            instance_id: Instance identifier.
            annotations_hash: SHA-256 hex hash of annotations content (if any).
            annotations_synced_at: ISO-8601 timestamp of last successful sync.
            annotations_modified_at: ISO-8601 timestamp of last local modification.
        """
        instance_id = self._resolve_id(instance_id)
        self._store.set_annotations_meta(
            instance_id,
            annotations_hash=annotations_hash,
            annotations_synced_at=annotations_synced_at,
            annotations_modified_at=annotations_modified_at,
        )

    # ------------------------------------------------------------------
    # Findings: class-level constants
    # ------------------------------------------------------------------

    #: Soft cap on total findings (active + superseded) per instance before pruning.
    _FINDINGS_SOFT_CAP: int = 200

    #: Word-tokeniser for lexical scoring in recall_findings.
    _FINDING_WORD_RE: "re.Pattern[str]" = re.compile(r"[a-z0-9_]+")

    #: Valid source values for remember_finding.
    _VALID_SOURCES = frozenset({"ai_chat", "agent", "user"})

    # ------------------------------------------------------------------
    # Findings public proxies (Wave 2a delegations)
    # ------------------------------------------------------------------

    def list_findings(
        self,
        instance_id: str,
        provider: str = "custom",
        *,
        include_superseded: bool = False,
    ) -> List[Dict[str, Any]]:
        """Return all stored findings for *instance_id*.

        Public proxy so callers never reach into ``_store`` directly.

        Args:
            instance_id: Instance identifier.
            provider: Provider slug.
            include_superseded: When ``False`` (default), superseded findings
                are excluded.
        """
        instance_id = self._resolve_id(instance_id)
        return self._store.list_findings(
            instance_id, provider, include_superseded=include_superseded
        )

    def get_finding(
        self,
        instance_id: str,
        finding_id: str,
        provider: str = "custom",
    ) -> Optional[Dict[str, Any]]:
        """Return a single finding dict by ID, or ``None``.

        Public proxy so callers never reach into ``_store`` directly.

        Args:
            instance_id: Instance identifier.
            finding_id: Finding identifier.
            provider: Provider slug.
        """
        instance_id = self._resolve_id(instance_id)
        return self._store.get_finding(instance_id, finding_id, provider)

    def get_findings_meta(self, instance_id: str) -> Dict[str, Any]:
        """Return findings bookkeeping keys from the index for *instance_id*.

        Public proxy so callers never reach into ``_store`` directly.

        Args:
            instance_id: Instance identifier.
        """
        instance_id = self._resolve_id(instance_id)
        return self._store.get_findings_meta(instance_id)

    def set_findings_meta(self, instance_id: str, **kw: Any) -> None:
        """Update findings bookkeeping keys in the index for *instance_id*.

        Public proxy so callers never reach into ``_store`` directly.

        Args:
            instance_id: Instance identifier.
            **kw: Forwarded to ``MemoryStore.set_findings_meta``
                (``findings_count``, ``findings_synced_at``).
        """
        instance_id = self._resolve_id(instance_id)
        self._store.set_findings_meta(instance_id, **kw)

    # ------------------------------------------------------------------
    # Findings higher-level operations
    # ------------------------------------------------------------------

    def remember_finding(
        self,
        instance: Dict[str, Any],
        **fields: Any,
    ) -> Dict[str, Any]:
        """Record a finding and queue it for sync (see :meth:`store_finding`).

        For callers that already run where the sync queue lives. A caller that
        moves the blocking record transaction to a worker thread calls
        :meth:`store_finding` there and :meth:`enqueue_findings_for` on its loop.
        """
        result = self.store_finding(instance, **fields)
        if not result.get("refused"):
            self.enqueue_findings_for(instance)
        return result

    def store_finding(
        self,
        instance: Dict[str, Any],
        *,
        title: str,
        body: str,
        tags: Optional[List[str]] = None,
        confidence: float = 0.6,
        source: str = "ai_chat",
        supersede_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Record a new agent finding for *instance* in the local store.

        Takes the record lock but does not touch the sync queue.

        Args:
            instance: Instance dict (must contain ``id`` or ``name``).
            title: Short title string (required, non-empty after strip).
            body: Full finding text.
            tags: Optional list of tag strings; deduped, lowercased, max 12.
            confidence: Float in [0.0, 1.0]; clamped to that range.
            source: One of ``{"ai_chat", "agent", "user"}``; falls back to
                ``"ai_chat"`` when an invalid value is supplied.
            supersede_id: Optional ID of an existing finding to supersede.
                The referenced finding's ``superseded_by`` field is set to the
                new ID when the record exists; otherwise silently ignored.

        Returns:
            Dict with keys ``finding_id``, ``instance_id``, ``title``,
            ``auto_inject``, ``superseded``, ``secret_warning``, ``pruned``.
            When memory is disabled for the instance, returns
            ``{"refused": True, "reason": "memory_disabled"}``.

        Raises:
            ValueError: If *title* is empty after stripping.
        """
        instance = self._resolve_instance(instance)
        instance_id = instance.get("id") or instance.get("name", "")
        provider = instance_provider(instance)
        instance_name = instance.get("name", "")

        # Opt-out gate.
        if self.is_memory_disabled(instance_id, instance_name):
            return {"refused": True, "reason": "memory_disabled"}

        # --- Validate / normalise inputs ---
        confidence = max(0.0, min(1.0, float(confidence)))
        title = str(title).strip()
        if not title:
            raise ValueError("title must not be empty after stripping whitespace")
        body = str(body)
        if source not in self._VALID_SOURCES:
            source = "ai_chat"

        # Normalise tags: lowercase, strip, dedupe, max 12.
        if tags:
            seen: set = set()
            clean_tags: List[str] = []
            for t in tags:
                t_norm = str(t).strip().lower()
                if t_norm and t_norm not in seen:
                    seen.add(t_norm)
                    clean_tags.append(t_norm)
            tags = clean_tags[:12]
        else:
            tags = []

        # Generate finding ID: "f_" + first 26 chars of a UUID4 hex.
        fid = "f_" + uuid.uuid4().hex[:26]
        now_iso = datetime.now(timezone.utc).isoformat()

        # One locked step: another process may supersede or prune the same record.
        with self._store.annotation_lock(instance_id):
            # Handle supersede: if the referenced finding exists, mark it.
            effective_supersede: Optional[str] = None
            if supersede_id:
                try:
                    _validate_finding_id(supersede_id)
                    old_record = self._store.get_finding(instance_id, supersede_id, provider)
                    if old_record is not None:
                        old_record["superseded_by"] = fid
                        old_record["updated_at"] = now_iso
                        self._store.save_finding(instance_id, old_record, provider)
                        effective_supersede = supersede_id
                except ValueError:
                    pass  # invalid supersede_id — ignore silently

            # Secret scan (warn, never block — findings convention mirrors annotations).
            warnings = scan_for_secrets(body)

            # Build and persist record.
            record: Dict[str, Any] = {
                "id": fid,
                "instance_id": instance_id,
                "title": title,
                "body": body,
                "tags": tags,
                "confidence": confidence,
                "source": source,
                "created_at": now_iso,
                "updated_at": now_iso,
                "superseded_by": None,
            }
            self._store.save_finding(instance_id, record, provider)

            # Prune over-cap findings (never prunes the record just saved).
            pruned_ids = self._prune_findings(instance_id, provider, fid)

        # Update meta with fresh active count.
        active_count = len(
            self._store.list_findings(instance_id, provider, include_superseded=False)
        )
        try:
            self._store.set_findings_meta(instance_id, findings_count=active_count)
        except Exception as exc:
            logger.warning("set_findings_meta failed for %s: %s", instance_id, exc)

        auto_inject = confidence >= getattr(
            self._config, "findings_confidence_threshold", 0.6
        )

        return {
            "finding_id": fid,
            "instance_id": instance_id,
            "title": title,
            "auto_inject": auto_inject,
            "superseded": effective_supersede,
            "secret_warning": warnings,
            "pruned": pruned_ids,
        }

    def has_sync_service(self) -> bool:
        """Whether this process uploads memory itself (the app with Memory Sync set up)."""
        return self._sync_service is not None

    def findings_outbox(self) -> Any:
        """The shared record of servers whose saved findings await upload."""
        outbox = getattr(self, "_findings_outbox", None)
        if outbox is None:
            from servonaut.services.memory.findings_outbox import FindingsOutbox

            outbox = self._findings_outbox = FindingsOutbox()
        return outbox

    def set_findings_outbox(self, outbox: Any) -> None:
        """Use *outbox* instead of the default file (tests, a sandbox)."""
        self._findings_outbox = outbox

    def mark_findings_for_upload(self, instance: Dict[str, Any]) -> Optional[str]:
        """Note *instance* in the findings outbox; the new stamp, or None.

        File I/O under a lock shared with other processes: callers on an
        event loop run it in a worker thread, then queue with
        :meth:`enqueue_findings_for` on the loop.
        """
        instance = self._resolve_instance(instance)
        instance_id = instance.get("id") or instance.get("name", "")
        if self.is_memory_disabled(instance_id, instance.get("name", "")):
            return None
        return self.findings_outbox().add(
            instance_id, instance.get("name", ""), instance_provider(instance),
        )

    def enqueue_findings_for(
        self, instance: Dict[str, Any], *, stamp: Optional[str] = None, marked: bool = False,
    ) -> None:
        """Queue *instance*'s findings for sync (best-effort; never raises).

        The server is also noted in the findings outbox first, so the
        findings are uploaded by the next process that drains Memory Sync
        when this one cannot (no sync service here, or Memory Sync locked).
        With *marked* the caller already noted it
        (:meth:`mark_findings_for_upload`, off the event loop) under *stamp*.
        """
        instance = self._resolve_instance(instance)
        instance_id = instance.get("id") or instance.get("name", "")
        provider = instance_provider(instance)
        if not marked and not self.is_memory_disabled(instance_id, instance.get("name", "")):
            stamp = self.findings_outbox().add(instance_id, instance.get("name", ""), provider)
        if self._sync_service is None:
            return
        try:
            all_findings = self._store.list_findings(
                instance_id, provider, include_superseded=True
            )
            # Read after the stamp was written: this envelope is what the
            # outbox entry stands for, so it is not queued a second time.
            self._sync_service.enqueue_findings(instance, all_findings, outbox_stamp=stamp)
        except Exception as exc:
            logger.warning("sync enqueue_findings failed for %s: %s", instance_id, exc)

    def recall_findings(
        self,
        instance_id: str,
        *,
        instance_name: str = "",
        query: str = "",
        tags: Optional[List[str]] = None,
        limit: int = 10,
        include_superseded: bool = False,
        provider: str = "custom",
    ) -> List[Dict[str, Any]]:
        """Retrieve findings for *instance_id*, optionally filtered by query/tags.

        Args:
            instance_id: Instance identifier.
            instance_name: Instance name — required so the opt-out check covers
                name-keyed overrides (per the id-AND-name convention); an
                id-only check would leak findings for a server opted out by name.
            query: Free-text lexical search.  Tokens matched against title
                (weight 3), tags (weight 2), body (weight 1).
            tags: AND-filter: only findings whose tag set is a superset of the
                requested tags are returned.
            limit: Maximum findings returned; clamped to [1, 50].
            include_superseded: When ``True``, superseded findings are included.
            provider: Provider slug.

        Returns:
            Matching finding dicts.  When no query: newest-first.  When query:
            score-desc then newest-first.  Body text is set to ``""`` with
            ``_body_truncated=True`` once cumulative body chars exceed 12000.
            Returns ``[]`` when memory is disabled (by id OR name).
        """
        instance_id = self._resolve_id(instance_id)
        if self.is_memory_disabled(instance_id, instance_name):
            return []

        records = self._store.list_findings(
            instance_id, provider, include_superseded=include_superseded
        )

        ranked, _used = rank_findings(
            records,
            query=query,
            tags=tags,
            limit=limit,
            include_superseded=True,  # the store already applied include_superseded
        )
        return ranked

    def merge_findings(
        self,
        instance_id: str,
        incoming: List[Dict[str, Any]],
        provider: str = "custom",
    ) -> Dict[str, int]:
        """Merge *incoming* finding records into the local store.

        Last-writer-wins based on ``max(created_at, updated_at)``.  Ties keep
        the local record.  ``superseded_by`` is monotonic: once set on either
        side it is never unset on the merged record.

        Args:
            instance_id: Instance identifier.
            incoming: List of finding dicts (typically from cloud sync).
            provider: Provider slug.

        Returns:
            Dict with ``created``, ``updated``, ``skipped``,
            ``active_after`` (count of non-superseded findings after merge).
        """
        instance_id = self._resolve_id(instance_id)
        created = 0
        updated = 0
        skipped = 0

        # Read-compare-write per record, excluding other processes too.
        with self._store.annotation_lock(instance_id):
            for record in incoming:
                fid = record.get("id", "")
                try:
                    _validate_finding_id(fid)
                except (ValueError, TypeError):
                    skipped += 1
                    continue

                local = self._store.get_finding(instance_id, fid, provider)
                if local is None:
                    try:
                        self._store.save_finding(instance_id, dict(record), provider)
                        created += 1
                    except Exception as exc:
                        logger.warning(
                            "merge_findings: could not save %s for %s: %s",
                            fid, instance_id, exc,
                        )
                        skipped += 1
                    continue

                # Effective timestamp: max(created_at, updated_at).
                def _eff_ts(r: Dict[str, Any]) -> str:
                    return max(
                        r.get("created_at") or "",
                        r.get("updated_at") or "",
                    )

                local_ts = _eff_ts(local)
                incoming_ts = _eff_ts(record)

                if incoming_ts > local_ts:
                    # Incoming wins — but apply monotonic superseded_by from local.
                    merged = dict(record)
                    local_sup = local.get("superseded_by")
                    inc_sup = merged.get("superseded_by")
                    if local_sup and not inc_sup:
                        merged["superseded_by"] = local_sup
                    try:
                        self._store.save_finding(instance_id, merged, provider)
                        updated += 1
                    except Exception as exc:
                        logger.warning(
                            "merge_findings: could not save %s for %s: %s",
                            fid, instance_id, exc,
                        )
                        skipped += 1
                else:
                    # Local wins — still apply monotonic superseded_by from incoming.
                    inc_sup = record.get("superseded_by")
                    if inc_sup and not local.get("superseded_by"):
                        local["superseded_by"] = inc_sup
                        try:
                            self._store.save_finding(instance_id, local, provider)
                        except Exception as exc:
                            logger.warning(
                                "merge_findings: could not update superseded_by for %s: %s",
                                fid, exc,
                            )
                    skipped += 1

        active_after = len(
            self._store.list_findings(instance_id, provider, include_superseded=False)
        )
        return {
            "created": created,
            "updated": updated,
            "skipped": skipped,
            "active_after": active_after,
        }

    def update_index(
        self,
        instance_id: str,
        name: str,
        provider: str,
        modules: List[str],
        summary_tokens: int = 0,
        annotations_hash: str = "",
    ) -> None:
        """Upsert the index entry for *instance_id*.

        Public proxy so callers (CLI, MCP) never reach into ``_store`` directly.

        Args:
            instance_id: Instance identifier.
            name: Human-readable server name.
            provider: Provider label.
            modules: List of probed module names.
            summary_tokens: Approximate token count of the summary.
            annotations_hash: SHA-256 hex hash of annotations content (if any).
        """
        instance_id = self._resolve_id(instance_id)
        self._store.update_index(
            instance_id=instance_id,
            name=name,
            provider=provider,
            modules=modules,
            summary_tokens=summary_tokens,
            annotations_hash=annotations_hash,
        )

    def is_memory_disabled(self, instance_id: str, instance_name: str = "") -> bool:
        """Return True if memory is disabled for *instance_id* or *instance_name*.

        Checks both the global ``enabled`` flag and per-server overrides so
        callers (screens, CLI, MCP) never need to access ``_config`` directly.

        Args:
            instance_id: Unique instance identifier.
            instance_name: Human-readable name (optional second key to check).
        """
        if self._config is None:
            return False
        if not self._config.enabled:
            return True
        # Per-server overrides are keyed by the REAL id / name.
        resolved = self._resolve_instance({"id": instance_id, "name": instance_name})
        return self._config.is_instance_disabled(
            str(resolved.get("id") or instance_id),
            str(resolved.get("name") or instance_name),
        )

    def set_instance_resolver(
        self,
        instance_resolver: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]],
        instance_id_resolver: Optional[Callable[[str], str]],
    ) -> None:
        """Install the demo-mode resolvers (dict → pristine dict, id → real id).

        The TUI redacts its instance list in place for display; anything that
        reaches this service from a screen may therefore carry a fake id and
        fake connection fields. Both resolvers are identity outside demo mode.
        """
        def _dict(inst: Dict[str, Any]) -> Dict[str, Any]:
            if not instance_resolver or not isinstance(inst, dict):
                return inst
            out = instance_resolver(inst)
            return out if isinstance(out, dict) else inst

        def _id(instance_id: str) -> str:
            if not instance_id_resolver or not instance_id:
                return instance_id
            out = instance_id_resolver(instance_id)
            return out if isinstance(out, str) else instance_id

        self._resolve_instance = _dict
        self._resolve_id = _id
        self._store.set_instance_id_resolver(_id)

    def set_bw_keys(self, provider: Any) -> None:
        """Use a server's Bitwarden SSH key for memory builds."""
        self._bw_keys = provider

    @property
    def vault_runtime(self) -> Any:
        """The vault command service bound by :meth:`set_vault_runtime` (``None`` when none)."""
        return self._vault_runtime

    def set_vault_runtime(self, runtime: Any, leases: Any = None) -> None:
        """Use a server's Servonaut Vault key (or SSH certificate) for every probe.

        *runtime* is the vault command service; *leases* an optional
        :class:`~servonaut.services.ssh_credentials.VaultLeaseCache` shared
        with the app's other SSH paths.
        """
        self._vault_runtime = runtime
        self._vault_leases = leases

    def _setting(self, name: str) -> float:
        """A numeric ``MemoryConfig`` field; its default when the config is a stand-in."""
        value = getattr(getattr(self, "_config", None), name, None)
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return float(value)
        from servonaut.config.schema import MemoryConfig  # noqa: PLC0415

        return float(getattr(MemoryConfig(), name))

    def _text_setting(self, name: str) -> str:
        """A string ``MemoryConfig`` field; empty when the config is a stand-in."""
        value = getattr(getattr(self, "_config", None), name, "")
        return value if isinstance(value, str) else ""

    @staticmethod
    async def _close_runner(runner: Any) -> None:
        close = getattr(runner, "close", None)
        if close is not None:
            await close()

    def _bastion_gate(self, route: Any) -> Optional[asyncio.Semaphore]:
        """The semaphore capping connections through *route*'s bastion across every build, or None."""
        bastion_host = getattr(route, "bastion_host", None)
        if not isinstance(bastion_host, str) or not bastion_host:
            return None
        port = getattr(route, "ssh_port", 22)
        key = (bastion_host.casefold(), port if isinstance(port, int) else 22)
        gate = self._bastion_gates.get(key)
        if gate is None:
            gate = self._bastion_gates[key] = asyncio.Semaphore(
                max(1, int(self._setting("ssh_max_connections_per_bastion")))
            )
        return gate

    def set_connection_rows(self, supplier: Any) -> None:
        """Ask *supplier* for ``(team_rows, fleet_rows)`` each time a build connects.

        A server of the user's own without a local key connects with a team's
        vault key when a team in the team rows shares it, and a bastion that
        is one of the fleet rows hops with its own vault key (see
        ``ssh_credentials.resolve_with_vault``). The rows change while the
        app runs, so the supplier (a function or coroutine function) is
        called per build, never cached.
        """
        self._connection_rows = supplier

    @property
    def connection_rows_supplier(self) -> Any:
        """The rows supplier set with :meth:`set_connection_rows` (``None`` when unset)."""
        return self._connection_rows

    async def connection_rows(self) -> tuple[list, Optional[list]]:
        """``(team_rows, fleet_rows)`` from the supplier; no rows when none is set."""
        return await self._load_connection_rows()

    async def _load_connection_rows(self) -> tuple[list, Optional[list]]:
        from servonaut.services.ssh_credentials import load_connection_rows  # noqa: PLC0415

        return await load_connection_rows(self._connection_rows)

    def set_sync_service(self, svc: Optional["_MemorySyncService"]) -> None:
        """Wire the optional sync service after construction.

        Called by app.py to avoid a circular dependency between
        MemoryService and MemorySyncService.

        Args:
            svc: A MemorySyncService instance, or None to detach.
        """
        self._sync_service = svc
        logger.debug("MemoryService: sync service %s", "attached" if svc else "detached")

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _prune_findings(
        self, instance_id: str, provider: str, just_saved_id: str
    ) -> List[str]:
        """Delete lowest-priority findings until count <= _FINDINGS_SOFT_CAP.

        Deletion priority (most expendable first):
        1. Superseded findings, oldest-first by ``created_at``.
        2. Active findings below ``findings_confidence_threshold``, oldest-first.
        3. Remaining active findings, oldest-first (last resort).

        The finding identified by *just_saved_id* is never deleted.

        Args:
            instance_id: Instance identifier.
            provider: Provider slug.
            just_saved_id: ID of the finding just written; exempt from pruning.

        Returns:
            List of deleted finding IDs.
        """
        all_findings = self._store.list_findings(
            instance_id, provider, include_superseded=True
        )
        if len(all_findings) <= self._FINDINGS_SOFT_CAP:
            return []

        threshold = getattr(self._config, "findings_confidence_threshold", 0.6)

        superseded = sorted(
            [f for f in all_findings if f.get("superseded_by")],
            key=lambda r: r.get("created_at") or "",
        )
        low_conf = sorted(
            [
                f for f in all_findings
                if not f.get("superseded_by")
                and (f.get("confidence") or 0.0) < threshold
            ],
            key=lambda r: r.get("created_at") or "",
        )
        active_rest = sorted(
            [
                f for f in all_findings
                if not f.get("superseded_by")
                and (f.get("confidence") or 0.0) >= threshold
            ],
            key=lambda r: r.get("created_at") or "",
        )

        candidates = superseded + low_conf + active_rest
        pruned: List[str] = []
        remaining = len(all_findings)

        for candidate in candidates:
            if remaining <= self._FINDINGS_SOFT_CAP:
                break
            cid = candidate.get("id", "")
            if cid == just_saved_id:
                continue
            if self._store.delete_finding(instance_id, cid, provider):
                pruned.append(cid)
                remaining -= 1

        return pruned

    def _select_probers(
        self, modules: Optional[List[str]]
    ) -> List[ModuleProberInterface]:
        """Filter ``self._probers`` to only those requested."""
        if not modules or modules == ["*"]:
            return list(self._probers)
        names = set(modules)
        return [p for p in self._probers if p.name in names]

    def _persist_result(
        self,
        result: ModuleResult,
        instance_id: str,
        provider: str,
        instance: Optional[Dict[str, Any]] = None,
    ) -> None:
        """Convert *result* to a JSON dict and write it to the store.

        After writing locally, enqueues to the sync service if wired.

        Args:
            result: The ModuleResult from a prober.
            instance_id: Instance identifier string.
            provider: Provider slug for the storage sub-directory.
            instance: Optional full instance dict (id + name + provider).
                When provided, passed to sync_service.enqueue_module so
                the cloud record includes display_name and provider.
        """
        self._save_result(result, instance_id, provider)
        self._enqueue_result(result, instance_id, provider, instance)

    def _save_result(self, result: ModuleResult, instance_id: str, provider: str) -> None:
        """Blocking: write *result* to the store (waits for the record lock)."""
        data: Dict[str, Any] = {
            "module": result.module,
            "instance_id": instance_id,
            "probed_at": result.probed_at,
            "ttl_seconds": result.ttl_seconds,
            "sudo_used": result.sudo_used,
            "truncated": result.truncated,
            "partial": result.partial,
            "observed": result.observed,
            "declared": result.declared,
            "raw_output": result.raw_output,
        }
        self._store.save_module(instance_id, result.module, data, provider)

    def _enqueue_result(
        self,
        result: ModuleResult,
        instance_id: str,
        provider: str,
        instance: Optional[Dict[str, Any]],
    ) -> None:
        """Enqueue a saved result for cloud sync (best-effort; stays on the owning loop)."""
        if self._sync_service is None:
            return
        instance_dict = instance or {
            "id": instance_id,
            "name": instance_id,
            "provider": provider,
        }
        try:
            self._sync_service.enqueue_module(instance_dict, result.module, result)
        except Exception as exc:
            logger.warning(
                "sync enqueue_module failed for %s/%s: %s",
                instance_id, result.module, exc
            )

    def make_ssh_runner(
        self, instance: Dict[str, Any], *, timeout: float = 5,
    ) -> Any:
        """Public factory for a one-shot async SSH runner bound to *instance*.

        Returns the same ``(command) -> (stdout, stderr, returncode)`` callable
        used internally for probing, so consumers outside ``services/memory/``
        (e.g. the live-stats panel on ``ServerActionsScreen``) get the exact
        same provider-aware connection resolution — host, username, key path,
        proxy args, port — without duplicating it.

        The runner is read-only by nature of how callers use it; it imposes no
        write-guard (that is the prober base class's responsibility), so callers
        MUST only pass read-only commands.

        Args:
            instance: Instance dict (same format as ``app.instances``).

        Returns:
            Async callable ``(command: str) -> (stdout, stderr, returncode)``.
        """
        instance = self._resolve_instance(instance)
        return self._make_ssh_runner(instance, timeout=timeout)

    def _make_ssh_runner(
        self, instance: Dict[str, Any], *, timeout: float = 5,
        connection_rows: Optional[tuple[list, Optional[list]]] = None,
        multiplex: bool = False,
    ) -> Any:
        """Return an async SSH runner callable for *instance*.

        The returned callable accepts a single shell command string and returns
        ``(stdout, stderr, returncode)`` as ``(str, str, int)``.  It uses
        ``SSHService.build_ssh_command`` + ``ConnectionService`` for SSH
        parameter resolution, then delegates execution to
        ``run_ssh_subprocess`` from :mod:`servonaut.utils.ssh_utils`.

        When ``ssh_service`` or ``connection_service`` are not wired (e.g. in
        tests that inject a stub directly), a ``NotImplementedError`` is raised
        to make the missing dependency obvious.

        Args:
            instance: Instance dict from ``app.instances``.
            connection_rows: ``(team_rows, fleet_rows)`` already loaded for
                this build; when None the first command asks the supplier.
            multiplex: Share one master connection between the commands
                (not on Windows). The caller must ``await runner.close()``
                when it is done.

        Returns:
            Async callable ``(command: str) -> (stdout: str, stderr: str, returncode: int)``.
        """
        ssh_service = self._ssh_service
        connection_service = self._connection_service

        if ssh_service is None or connection_service is None:
            async def _stub_runner(command: str) -> tuple[str, str, int]:
                raise NotImplementedError(
                    "SSH runner not wired — pass ssh_service and "
                    "connection_service to MemoryService.__init__ before probing "
                    f"instance {instance.get('id')!r}"
                )
            # Attach instance so LogsProber can read it from the runner directly,
            # eliminating the shared _instance field race in concurrent build_report calls.
            _stub_runner.instance = instance  # type: ignore[attr-defined]
            return _stub_runner

        # Import here to avoid circular imports at module level.
        from subprocess import CalledProcessError
        from servonaut.utils.ssh_utils import (  # noqa: PLC0415
            run_ssh_subprocess,
            ssh_connection_failure,
        )

        # Resolve connection parameters once (not per command call).
        profile = None
        if instance.get("is_shared") is True:
            from servonaut.services.connection_service import server_connection  # noqa: PLC0415

            config_obj = getattr(ssh_service, "_config_manager", None)
            default_username = (
                config_obj.get().default_username if config_obj is not None else ""
            ) or "ec2-user"
            conn = server_connection(instance, connection_service, ssh_service, default_username)
            profile = conn.pop("profile", None)
        elif instance.get("is_custom"):
            conn: Dict[str, Any] = {
                "host": instance.get("public_ip") or instance.get("private_ip", ""),
                "username": instance.get("username") or "root",
                "key_path": instance.get("ssh_key") or instance.get("key_name") or None,
                "proxy_args": [],
                "port": instance.get("port") or None,
                "extra_options": connection_service.get_extra_options(instance, None),
            }
        elif instance.get("is_ovh"):
            fallback_key = ssh_service.get_key_path(instance.get("id", ""))
            if not fallback_key and instance.get("key_name"):
                fallback_key = ssh_service.discover_key(instance["key_name"])
            conn = connection_service.resolve_ovh_connection(instance, fallback_key)
        else:
            profile = connection_service.resolve_profile(instance)
            host = connection_service.get_target_host(instance, profile)
            proxy_args: List[str] = connection_service.get_proxy_args(profile) if profile else []
            extra_options: List[str] = connection_service.get_extra_options(instance, profile)

            instance_id_for_key = instance.get("id", "")
            key_path: Optional[str] = ssh_service.get_key_path(instance_id_for_key)
            if not key_path and instance.get("key_name"):
                key_path = ssh_service.discover_key(instance["key_name"])

            config_obj = None
            try:
                config_obj = ssh_service._config_manager.get()  # type: ignore[attr-defined]
            except AttributeError:
                pass

            username = (
                hinted_login(instance, profile)
                or (config_obj.default_username if config_obj else None)
                or "ec2-user"
            )

            conn = {
                "host": host,
                "username": username,
                "key_path": key_path,
                "proxy_args": proxy_args,
                "port": ssh_hints(instance).port,
                "extra_options": extra_options,
            }

        from servonaut.services.ssh_credentials import (  # noqa: PLC0415
            VaultCredentialError,
            rate_limit_wait,
            resolve_with_vault,
            ssh_identity_kwargs,
        )

        vault_runtime, vault_leases = self._vault_runtime, self._vault_leases
        bw_keys = self._bw_keys
        # The vault credential is applied on the first command (it needs the
        # event loop); later commands reuse it.
        resolved: Dict[str, Any] = {}
        # The one resolution every command awaits: probers start together, and
        # a lookup each would be refused by the service's rate limit.
        resolution: List["asyncio.Future[None]"] = []

        def _record_problem(reason: str, message: str) -> None:
            if reason == "ssh_auth_failed":
                notice = bw_key_notice(resolved.get(BW_KEY_UNAVAILABLE))
                if notice:
                    message = f"{message} {notice}"
                # A refused Bitwarden key is read again by the next build.
                key_refused = getattr(bw_keys, "key_refused", None)
                if callable(key_refused):
                    key_refused(resolved)
            # Concurrent probers fail alike; keep and log the first.
            if _real_runner.connection_problem is None:  # type: ignore[attr-defined]
                logger.warning(
                    "Memory probe of %s cannot connect: %s", instance.get("id", "?"), reason,
                )
                _real_runner.connection_problem = SshConnectionProblem(reason, message)  # type: ignore[attr-defined]

        master = ControlMaster(
            persist_seconds=self._setting("ssh_control_persist_seconds"),
            connect_timeout=self._setting("ssh_master_connect_timeout_seconds"),
            socket_dir=self._text_setting("ssh_control_socket_dir"),
            close_timeout=self._setting("ssh_close_timeout_seconds"),
        ) if multiplex else None
        # Connections that cannot be shared are capped per server here and per
        # bastion across every build of this service.
        server_gate = asyncio.Semaphore(max(1, int(self._setting("ssh_max_connections_per_server"))))
        retry_backoff = self._setting("ssh_connect_retry_backoff_seconds")
        recovery_lock = asyncio.Lock()
        reopened: List[bool] = []

        def _bastion_gate() -> Optional[asyncio.Semaphore]:
            # A team route resolved with no rules goes direct: its "profile" is
            # None on purpose, not a cue to use the own row's bastion.
            route = resolved["profile"] if "profile" in resolved else profile
            return self._bastion_gate(route)

        def _argv(remote_command: Optional[str], control_options: List[str]) -> List[str]:
            """The ssh command for *remote_command* (none: the connection alone)."""
            # A command bound to the shared connection must never dial on its
            # own: OpenSSH silently connects normally when the control socket
            # is gone, outside every gate. A proxy that always fails (first
            # value wins, ahead of any ProxyJump) makes it fail fast instead.
            bound = (
                remote_command is not None and "ControlMaster=no" in control_options
                and "ControlPath=none" not in control_options
            )
            try:
                return ssh_service.build_ssh_command(
                    host=resolved["host"],
                    username=resolved["username"],
                    key_path=resolved.get("key_path"),
                    proxy_args=[] if bound else (resolved.get("proxy_args") or []),
                    remote_command=remote_command,
                    port=resolved.get("port"),
                    extra_options=[
                        *(["ProxyCommand=false"] if bound else []),
                        "BatchMode=yes", *control_options, *(resolved.get("extra_options") or []),
                    ],
                    **{k: v for k, v in ssh_identity_kwargs(resolved).items() if v},
                )
            except SSHRefusal as exc:
                # Every probe command is refused alike: report the reason once.
                _record_problem(BAD_SSH_NAME_FAILURE, str(exc))
                raise

        def _classify(exc: CalledProcessError) -> Optional[str]:
            """Why ssh itself failed in *exc* (None: the remote command ran); records a refused host key."""
            diagnostics = getattr(exc, "diagnostics", "") or ""
            failure = ssh_connection_failure(exc.returncode, exc.output, diagnostics)
            if exc.returncode == SSH_FAILURE_EXIT_CODE:
                problem = detect_host_key_problem(
                    diagnostics, exc.returncode,
                    HostKeyTarget.for_connection(
                        resolved.get("host", conn["host"]), resolved.get("port", conn.get("port")),
                        instance=instance, profile=profile,
                    ),
                    connection_service.host_key_policy(),
                    stdout=exc.output,
                )
                # Every probe command is refused alike; log the first.
                if problem is not None and _real_runner.host_key_problem is None:  # type: ignore[attr-defined]
                    logger.warning(
                        "Memory probe of %s refused: %s",
                        instance.get("id", "?"), problem.message,
                    )
                    _real_runner.host_key_problem = problem  # type: ignore[attr-defined]
            return failure

        def _is_final(failure: str) -> bool:
            """Whether retrying cannot help: a refused login or host key is the same every time."""
            return failure == "ssh_auth_failed" or _real_runner.host_key_problem is not None  # type: ignore[attr-defined]

        async def _open_master(record: bool = True) -> None:
            """Share one connection for the build, or leave the commands to connect on their own."""
            assert master is not None
            for attempt in (0, 1):
                gate = _bastion_gate()
                try:
                    async with gate if gate is not None else contextlib.nullcontext():
                        if not await master.open(lambda opts: _argv(None, opts)):
                            return
                    return
                except CalledProcessError as exc:
                    failure = _classify(exc) or "ssh_failed"
                    if _is_multiplex_error(getattr(exc, "diagnostics", "")):
                        logger.info("SSH multiplexing is unavailable here; connecting per command")
                        return
                    if _is_final(failure) or attempt == 1:
                        if record:
                            _record_problem(failure, _SSH_FAILURE_MESSAGES[failure])
                        return
                except asyncio.TimeoutError:
                    if attempt == 1:
                        if record:
                            _record_problem(SSH_NO_RESPONSE, _SSH_FAILURE_MESSAGES[SSH_NO_RESPONSE])
                        return
                except OSError as exc:
                    logger.error("SSH master error for instance %s: %s", instance.get("id", "?"), exc)
                    return
                await _wait(retry_backoff)

        async def _resolve_credentials() -> None:
            """Apply the vault credential, waiting once if the service rate-limits the lookup.

            Raises:
                VaultCredentialError: the credential cannot be used (the
                    reason is recorded for the build report).
            """
            team_rows, fleet_rows = (
                connection_rows if connection_rows is not None
                else await self._load_connection_rows()
            )
            max_wait = self._setting("vault_rate_limit_max_wait_seconds")
            waited = False
            while True:
                try:
                    resolved.update(await resolve_with_vault(
                        conn, instance, vault_runtime=vault_runtime,
                        connection_service=connection_service, cache=vault_leases,
                        team_rows=team_rows, rows=fleet_rows, raise_rate_limited=True,
                        bw_keys=bw_keys,
                    ))
                    break
                except VaultCredentialError as exc:
                    limited, asked = rate_limit_wait(exc)
                    if not limited:
                        _record_problem(VAULT_CREDENTIAL_FAILURE, str(exc))
                        raise
                    seconds = asked if asked is not None else max_wait
                    if waited or seconds > max_wait:
                        message = _SSH_FAILURE_MESSAGES[VAULT_RATE_LIMITED]
                        _record_problem(VAULT_RATE_LIMITED, message)
                        raise VaultCredentialError(message) from exc
                    waited = True
                    # Servers that were refused together must not all retry at once.
                    seconds += _jitter(self._setting("vault_rate_limit_jitter_seconds"))
                    logger.info(
                        "Vault lookup for %s rate limited: waiting %.0f s", instance.get("id", "?"), seconds,
                    )
                    await _wait(seconds)
            if master is not None:
                await _open_master()

        def _needs_new_resolution(task: "asyncio.Future[None]") -> bool:
            """Whether the next command starts its own resolution.

            A cancelled one, or one that failed for a reason other than the
            vault refusing the credential (a transient error: the old code
            retried per command), is not replayed to every later command.
            """
            if task.cancelled():
                return True
            return task.done() and task.exception() is not None and not isinstance(
                task.exception(), VaultCredentialError,
            )

        async def _ensure_resolved() -> None:
            # `resolved` fills before the shared connection opens: wait for the
            # whole step so no command connects on its own meanwhile.
            if resolution and resolution[0].done() and not resolution[0].cancelled() and resolved:
                return
            if not resolution or _needs_new_resolution(resolution[0]):
                task = asyncio.ensure_future(_resolve_credentials())
                # The build owns it (see _close); never leave its error unretrieved.
                task.add_done_callback(lambda done: done.cancelled() or done.exception())
                resolution[:] = [task]
            # Shielded: one cancelled prober must not cancel the others' resolution.
            await asyncio.shield(resolution[0])

        async def _execute(command: str, control: List[str]) -> tuple[str, str, int, Optional[str]]:
            """One ssh run of *command*: ``(stdout, stderr, returncode, failure)``.

            *failure* is why ssh itself failed, None when the remote command
            ran (whatever its exit status).
            """
            # Not sharing: say so, so the user's own ssh configuration cannot
            # start a master that nobody owns or closes.
            ssh_cmd = _argv(command, control or (list(DIRECT_OPTIONS) if multiplexing_supported() else []))
            async with contextlib.AsyncExitStack() as gates:
                if not control:
                    await gates.enter_async_context(server_gate)
                    bastion_gate = _bastion_gate()
                    if bastion_gate is not None:
                        await gates.enter_async_context(bastion_gate)
                try:
                    # Memory probes retain their short deadline; monitoring supplies
                    # its configured budget to allow time for the SSH handshake.
                    stdout_bytes, stderr_bytes = await run_ssh_subprocess(
                        ssh_cmd, timeout=timeout, check=True,
                    )
                except CalledProcessError as exc:
                    failure = _classify(exc)
                    return (
                        exc.output.decode("utf-8", errors="replace"),
                        exc.stderr.decode("utf-8", errors="replace"),
                        exc.returncode, failure,
                    )
            return (
                stdout_bytes.decode("utf-8", errors="replace"),
                stderr_bytes.decode("utf-8", errors="replace"), 0, None,
            )

        async def _recover_master() -> None:
            """The shared connection is gone: reopen it once under the gates, else go direct."""
            assert master is not None
            async with recovery_lock:
                if not (master.is_open and not master.socket_alive()):
                    return  # another command already recovered it
                master.mark_lost()
                if not reopened:
                    reopened.append(True)
                    logger.info("The shared SSH connection for %s ended; reopening it once", instance.get("id", "?"))
                    await _open_master(record=False)

        async def _run_once(command: str) -> tuple[str, str, int, Optional[str]]:
            """Run *command* over the shared connection, or on its own connection when there is none."""
            control = master.command_options() if master is not None and master.is_open else []
            result = await _execute(command, control)
            if control and result[3] is not None and not master.socket_alive():
                await _recover_master()
                control = master.command_options() if master.is_open else []
                result = await _execute(command, control)
            return result

        def _may_retry(attempt: int) -> bool:
            # Only a connection that dropped before anything answered may be a
            # transient overload of the bastion; one retry decides.
            return attempt == 0 and _real_runner.commands_answered == 0  # type: ignore[attr-defined]

        # Commands in flight, and a connection failure that may still be
        # overturned by a command that is yet to answer (see _fail_verdict).
        flight: Dict[str, Any] = {"running": 0, "provisional": None}

        def _fail_verdict(reason: str, message: str) -> None:
            """No command has answered and this one failed for good: the server's verdict.

            With other commands still in flight the verdict waits for them:
            one of them may yet answer, and a late failure of one command
            must not discard what the others bring.
            """
            if _real_runner.commands_answered:  # type: ignore[attr-defined]
                return
            if _is_final(reason) or flight["running"] <= 1:
                _record_problem(reason, message)
            else:
                flight["provisional"] = (reason, message)

        def _settle() -> None:
            if flight["running"] == 0 and flight["provisional"] and not _real_runner.commands_answered:  # type: ignore[attr-defined]
                _record_problem(*flight["provisional"])
            flight["provisional"] = None if flight["running"] == 0 else flight["provisional"]

        async def _real_runner(command: str) -> tuple[str, str, int]:
            """Execute *command* on the remote host and return (stdout, stderr, rc)."""
            _real_runner.commands_started += 1  # type: ignore[attr-defined]
            flight["running"] += 1
            try:
                return await _run_command(command)
            finally:
                flight["running"] -= 1
                _settle()

        async def _run_command(command: str) -> tuple[str, str, int]:
            def known_problem() -> Optional[tuple[str, str, int]]:
                known: Optional[SshConnectionProblem] = _real_runner.connection_problem  # type: ignore[attr-defined]
                if known is None and flight["provisional"]:
                    known = SshConnectionProblem(*flight["provisional"])
                if known is None:
                    return None
                # Every later command would fail the same way: stop connecting.
                if known.reason in (VAULT_CREDENTIAL_FAILURE, VAULT_RATE_LIMITED, BAD_SSH_NAME_FAILURE):
                    raise VaultCredentialError(known.message)
                return "", known.message, SSH_FAILURE_EXIT_CODE

            if (stop := known_problem()) is not None:
                return stop
            # A VaultCredentialError propagates: probers record it as the
            # module's error instead of trying a local key.
            await _ensure_resolved()
            for attempt in (0, 1):
                if (stop := known_problem()) is not None:
                    return stop
                try:
                    stdout, stderr, code, failure = await _run_once(command)
                except asyncio.TimeoutError:
                    logger.warning(
                        "SSH runner timed out executing %r for instance %s",
                        command[:80],
                        instance.get("id", "?"),
                    )
                    if _may_retry(attempt):
                        await _wait(retry_backoff)
                        continue
                    raise
                except OSError as exc:
                    logger.error(
                        "SSH runner error for instance %s: %s",
                        instance.get("id", "?"),
                        exc,
                    )
                    _fail_verdict("ssh_failed", _SSH_FAILURE_MESSAGES["ssh_failed"])
                    return "", str(exc), 1
                if failure is None:
                    # Also a remote command that exited non-zero: it ran.
                    _real_runner.commands_answered += 1  # type: ignore[attr-defined]
                    flight["provisional"] = None
                    return stdout, stderr, code
                if not _is_final(failure) and _may_retry(attempt):
                    await _wait(retry_backoff)
                    continue
                _fail_verdict(failure, _SSH_FAILURE_MESSAGES[failure])
                return stdout, stderr, code
            raise AssertionError("unreachable: the second attempt always returns or raises")  # pragma: no cover

        async def _prepare() -> None:
            """Resolve the credentials and open the shared connection, within the preparation budget.

            A failure is the server's verdict (recorded as the connection
            problem, with the existing reasons); the probers then fail fast.
            """
            budget = (
                3 * self._setting("ssh_master_connect_timeout_seconds")
                + self._setting("ssh_connect_retry_backoff_seconds")
                + self._setting("vault_rate_limit_max_wait_seconds")
                + self._setting("vault_rate_limit_jitter_seconds")
            )
            try:
                await asyncio.wait_for(_ensure_resolved(), timeout=budget)
            except VaultCredentialError:
                pass  # recorded by the resolution
            except asyncio.TimeoutError:
                _record_problem(SSH_NO_RESPONSE, _SSH_FAILURE_MESSAGES[SSH_NO_RESPONSE])
            except Exception as exc:  # noqa: BLE001 - the commands try again (transient)
                logger.warning("Preparing the connection for %s failed: %s", instance.get("id", "?"), type(exc).__name__)

        async def _cleanup() -> None:
            for task in resolution:
                if not task.done():
                    task.cancel()
            if resolution:
                await asyncio.gather(*resolution, return_exceptions=True)
            if master is not None:
                await master.close(lambda opts: _argv(None, opts) if resolved else [])

        async def _close() -> None:
            """End the build's shared connection and remove its socket directory.

            Runs as its own task: a cancel of the build is propagated only
            once the cleanup has finished (bounded), so the master is not
            left running with its socket directory already removed.
            """
            task = asyncio.ensure_future(_cleanup())
            try:
                await asyncio.shield(task)
            except asyncio.CancelledError:
                await asyncio.wait({task}, timeout=2 * self._setting("ssh_close_timeout_seconds"))
                raise

        # Attach instance so LogsProber can read it from the runner directly,
        # eliminating the shared _instance field race in concurrent build_report calls.
        _real_runner.instance = instance  # type: ignore[attr-defined]
        # The build's (team_rows, fleet_rows), for modules that resolve connections themselves.
        _real_runner.connection_rows = connection_rows  # type: ignore[attr-defined]
        # Set when ssh refuses the host key; build_report() reports it.
        _real_runner.host_key_problem = None  # type: ignore[attr-defined]
        # Set when no command can reach the server (login refused, host
        # unreachable, unusable vault key); build_report() reports it and
        # keeps the stored snapshot. Later commands fail without connecting.
        _real_runner.connection_problem = None  # type: ignore[attr-defined]
        # A build whose commands all started but none answered (every one
        # timed out) has nothing from the server either.
        _real_runner.commands_started = 0  # type: ignore[attr-defined]
        _real_runner.commands_answered = 0  # type: ignore[attr-defined]
        # Ends the shared connection; build_report() calls it when the build ends.
        _real_runner.close = _close  # type: ignore[attr-defined]
        # Awaited once by build_report() before any prober starts.
        _real_runner.prepare = _prepare  # type: ignore[attr-defined]
        return _real_runner
