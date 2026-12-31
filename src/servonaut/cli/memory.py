"""CLI subcommand handlers for ``servonaut memory``."""

from __future__ import annotations

import asyncio
import getpass
import json
import logging
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from servonaut.cli.prompting import StoppedAtQuestion, read_hidden, read_line
from servonaut.utils.instance_resolver import AmbiguousInstanceError
from servonaut.services.memory.provider import instance_provider
from servonaut.services.memory.status import STOPPED_REASON, is_stopped_instance
from servonaut.services.ssh_host_keys import home_relative
from servonaut.utils.editor import editor_argv

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Exit codes
# ---------------------------------------------------------------------------
_EXIT_SUCCESS = 0
_EXIT_NOT_FOUND = 1
_EXIT_OPT_OUT = 2
_EXIT_PARTIAL_FAILURE = 3
_EXIT_USAGE_ERROR = 4
_EXIT_USER_ABORT = 5
_EXIT_GENERIC_ERROR = 6


# ---------------------------------------------------------------------------
# Async wrapper
# ---------------------------------------------------------------------------

def _run_async(coro: Any) -> Any:
    """Run *coro* synchronously via ``asyncio.run``."""
    return asyncio.run(coro)


# ---------------------------------------------------------------------------
# Headless service initialisation (mirrors mcp/server.py create_mcp_server)
# ---------------------------------------------------------------------------

def _vault_runtime() -> Any:
    """The signed-in user's vault runtime, or None (signed out, no vault)."""
    try:
        from servonaut.services.vault.command_service import VaultCommandService

        return VaultCommandService.from_local_session()
    except Exception as exc:  # noqa: BLE001 - signed out or an older service
        logger.debug("Vault runtime unavailable for memory probes: %s", type(exc).__name__)
        return None


def _connection_rows_supplier(vault_runtime: Any, fleet: Any) -> Any:
    """A rows supplier for ``MemoryService.set_connection_rows``.

    Returns ``(team_rows, fleet_rows)``: the teams' shared servers (read once
    per run, none when signed out or the read fails: a build never waits on
    or fails for the team service) and the cached fleet plus those.
    """
    teams_service = getattr(vault_runtime, "teams", None)
    state: Dict[str, Any] = {"rows": None, "lock": None, "failed": False}

    async def shared_rows() -> List[Dict[str, Any]]:
        if teams_service is None:
            return []
        if state["lock"] is None:
            state["lock"] = asyncio.Lock()
        async with state["lock"]:
            if state["rows"] is None:
                from servonaut.services.shared_servers import load_shared_servers  # noqa: PLC0415

                try:
                    from servonaut.services.team_service import read_team_list  # noqa: PLC0415

                    # A wrongly shaped answer is a failure, never "no teams".
                    teams = [t for t in await read_team_list(teams_service) if isinstance(t, dict)]
                    state["rows"] = (await load_shared_servers(teams_service, teams)).rows
                except Exception as exc:  # noqa: BLE001 - signed out, offline, no team plan
                    logger.debug("Team shared servers not listed (%s)", type(exc).__name__)
                    state["rows"] = []
                    # A build goes on without them; a reader of team memory
                    # says they could not be read (see read_failed).
                    state["failed"] = not _nothing_to_read(exc)
        return list(state["rows"])

    async def supply() -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
        shared = await shared_rows()
        return shared, [*fleet.instances(), *shared]

    supply.read_failed = lambda: state["failed"] is True  # type: ignore[attr-defined]
    return supply


def _nothing_to_read(exc: BaseException) -> bool:
    """Whether *exc* means the user has no teams to read (not a failure)."""
    from servonaut.services.api_client import ForbiddenEntitlementError, SignInEndedError

    return isinstance(exc, (SignInEndedError, ForbiddenEntitlementError))


def _init_headless_services() -> Tuple[Any, Any, Any]:
    """Initialise Config, MemoryService and the cached fleet.

    The fleet holds every account's cached servers of every provider (AWS,
    OVH, Hetzner) plus the custom servers.

    Returns:
        ``(config, memory_service, fleet)``
    """
    from servonaut.config.manager import ConfigManager
    from servonaut.services.accounts.headless import CachedFleet
    from servonaut.services.custom_server_service import CustomServerService
    from servonaut.services.ssh_service import SSHService
    from servonaut.services.connection_service import ConnectionService
    from servonaut.services.log_viewer_service import LogViewerService
    from servonaut.services.memory import MemoryService
    from servonaut.services.memory.store import MemoryStore
    from servonaut.services.memory.redaction import default_redactor, noop_redactor
    from servonaut.services.memory.modules import build_default_probers

    config_manager = ConfigManager()
    config = config_manager.get()

    ssh_service = SSHService(config_manager)
    connection_service = ConnectionService(config_manager)
    log_viewer_service = LogViewerService(config_manager)
    custom_server_service = CustomServerService(config_manager)

    _memory_redactor = (
        default_redactor if config.memory.redaction_enabled else noop_redactor
    )
    memory_service = MemoryService(
        store=MemoryStore(redactor=_memory_redactor),
        config=config.memory,
        probers=build_default_probers(
            log_viewer_service=log_viewer_service,
            ssh_service=ssh_service,
            connection_service=connection_service,
        ),
        ssh_service=ssh_service,
        connection_service=connection_service,
    )
    # Back-reference for log-viewer cache lookups.
    log_viewer_service.set_memory_service(memory_service)
    # Probes use a server's Servonaut Vault key when it has one. One lease
    # cache serves the whole run, so servers behind one bastion share its
    # lease (and one lookup) instead of fetching it once each. The vault
    # runtime owns every lease; the cache never closes one, and the private
    # agents end with the process.
    vault_runtime = _vault_runtime()
    if vault_runtime is not None:
        from servonaut.services.ssh_credentials import VaultLeaseCache  # noqa: PLC0415

        vault_leases = VaultLeaseCache()
        memory_service.set_vault_runtime(vault_runtime, vault_leases)
        log_viewer_service.set_vault_runtime(vault_runtime, vault_leases)

    fleet = CachedFleet.from_config(config, custom_server_service, config_manager)
    # Team keys and a bastion's vault key need the teams' servers and the fleet.
    if vault_runtime is not None:
        memory_service.set_connection_rows(_connection_rows_supplier(vault_runtime, fleet))
    return config, memory_service, fleet


# ---------------------------------------------------------------------------
# Team copies
# ---------------------------------------------------------------------------

#: Subcommands that read or change one server's record, or probe: they merge a
#: team's copy into the user's own record first. ``clear`` and ``purge`` do not
#: (no merge right before deleting).
_MERGING_COMMANDS = frozenset({"build", "refresh", "show", "export", "annotate", "pin", "pull"})


async def _merge_team_copies(memory_service: Any) -> Any:
    from servonaut.services.memory.headless_merge import HeadlessTeamMerge  # noqa: PLC0415

    _team_rows, fleet_rows = await memory_service.connection_rows()
    if not fleet_rows:
        return None
    from servonaut.config.manager import ConfigManager  # noqa: PLC0415

    manager = ConfigManager()
    return await HeadlessTeamMerge(
        memory_service, answers=lambda: manager.read_saved_memory().team_server_answer_list(),
    ).run(fleet_rows)


def _merge_team_copies_first(memory_service: Any) -> None:
    """Fold team copies into the user's own records before the command reads them.

    Reads the rows the run already reads once (signed out, or no vault runtime,
    means no shared rows and no pass). What was merged goes to stderr so
    ``--json`` stdout is unchanged; a failed pass is logged and never fails the
    command.
    """
    try:
        report = _run_async(_merge_team_copies(memory_service))
    except Exception as exc:  # noqa: BLE001 - the command goes on without the merge
        logger.warning("Merging team copies of server memory failed (%s)", type(exc).__name__)
        return
    if report is not None and report.copies:
        print(report.message(), file=sys.stderr)


# ---------------------------------------------------------------------------
# Instance resolution
# ---------------------------------------------------------------------------

def _list_all_instances(fleet: Any) -> List[Dict[str, Any]]:
    """Return every cached server: AWS, custom, OVH and Hetzner, all accounts."""
    return fleet.instances()


def _resolve_or_exit(
    args: Any,
    fleet: Any,
    use_json: bool = False,
    fallback: Any = None,
) -> Optional[Dict[str, Any]]:
    """Resolve instance from args.instance (if present), printing error on failure.

    Accepts an id, a name or an ``<account>/<name>`` reference (see
    :mod:`servonaut.utils.instance_resolver`). It is resolved against the
    cached rows and every account never listed on this machine, read once
    (see ``CachedFleet.checked_rows``); an account whose servers could not
    be checked gets a note on stderr.

    *fallback* (``reference -> row or None``) is tried before "not found".

    Raises:
        AmbiguousInstanceError: The reference names several servers; the
            caller reports it with :func:`_report_ambiguous`.
        UnknownAccountError: It is qualified with an account that cannot
            connect; reported with :func:`_report_unavailable_account`.
    """
    instance_arg = getattr(args, "instance", None)
    if not instance_arg:
        return None

    checked = _run_async(fleet.checked_rows(instance_arg))
    for note in checked.notes:
        print(note, file=sys.stderr)
    inst = fleet.resolve(instance_arg, rows=checked.rows)
    if inst is None and fallback is not None:
        inst = fallback(instance_arg)
    if inst is None:
        msg = f"Instance not found: {instance_arg!r}"
        if use_json:
            print(json.dumps({"error": {"code": "not_found", "message": msg}}))
        else:
            print(f"Error: {msg}", file=sys.stderr)
        return None
    return inst


def _report_ambiguous(exc: AmbiguousInstanceError, use_json: bool) -> int:
    """Print an ambiguous reference with its candidates; return the exit code."""
    if use_json:
        from servonaut.utils.instance_resolver import candidate_reference
        print(json.dumps({"error": {
            "code": "ambiguous",
            "message": str(exc),
            "candidates": [candidate_reference(row, exc.candidates) for row in exc.candidates],
        }}))
    else:
        print(f"Error: {exc}", file=sys.stderr)
    return _EXIT_USAGE_ERROR


def _report_unavailable_account(exc: Exception, use_json: bool) -> int:
    """Print why an ``<account>/...`` reference cannot be used; return the exit code."""
    if use_json:
        print(json.dumps({"error": {"code": "account_unavailable", "message": str(exc)}}))
    else:
        print(f"Error: {exc}", file=sys.stderr)
    return _EXIT_NOT_FOUND


def _check_opt_out(
    instance_id: str,
    config: Any,
    use_json: bool = False,
    instance_name: str = "",
) -> bool:
    """Return True if this instance is opted out of memory. Prints error if so."""
    memory_config = config.memory
    if not memory_config.enabled:
        msg = "Memory is disabled in configuration."
        if use_json:
            print(json.dumps({"error": {"code": "opt_out", "message": msg}}))
        else:
            print(f"Memory disabled for {instance_id}", file=sys.stderr)
        return True
    # Check by both id and name so name-based overrides fire correctly.
    if memory_config.is_instance_disabled(instance_id, instance_name):
        msg = f"Memory disabled for {instance_id}"
        if use_json:
            print(json.dumps({"error": {"code": "opt_out", "message": msg}}))
        else:
            print(msg, file=sys.stderr)
        return True
    return False


# ---------------------------------------------------------------------------
# Sub-subcommand handlers
# ---------------------------------------------------------------------------

def _report_unreached(inst: Dict[str, Any], message: str, use_json: bool = False) -> int:
    """Say why nothing was probed; the stored memory is unchanged."""
    iid = inst.get("id") or inst.get("name", "?")
    if use_json:
        print(json.dumps({"error": {"instance_id": iid, "message": message}}, indent=2))
    print(f"Memory for {iid} was not updated: {message}", file=sys.stderr)
    return _EXIT_GENERIC_ERROR


def _report_unsaved(report: Any) -> int:
    """Say which probed modules were not stored; the exit code reflects it.

    Nothing saved is a generic error, some saved is a partial failure.
    """
    message = report.unsaved_message
    if message is None:
        return _EXIT_SUCCESS
    print(message, file=sys.stderr)
    return _EXIT_PARTIAL_FAILURE if report.has_any_success else _EXIT_GENERIC_ERROR


def _cmd_build(args: Any, config: Any, memory_service: Any, inst: Dict[str, Any]) -> int:
    """Handle ``memory build``."""
    use_json = getattr(args, "json", False)
    modules = getattr(args, "modules", None) or None

    async def _do_build() -> int:
        report = await memory_service.build_report(inst, modules)
        results = report.successes
        if report.unreached_message:
            return _report_unreached(inst, report.unreached_message, use_json)
        if use_json:
            out: Dict[str, Any] = {
                k: {
                    "module": v.module,
                    "probed_at": v.probed_at,
                    "partial": v.partial,
                    "truncated": v.truncated,
                    "observed_keys": list(v.observed.keys()),
                }
                for k, v in results.items()
            }
            # Saved modules only: the unsaved ones are named on stderr and in
            # the exit code, so every value stays a module object.
            print(json.dumps(out, indent=2))
        else:
            iid = inst.get("id") or inst.get("name", "?")
            if results:
                print(f"Built memory for {iid}: {', '.join(sorted(results))}")
            elif not report.unsaved:
                print(f"No modules probed for {iid} (check opt-out / disabled modules).")
        return _report_unsaved(report)

    return _run_async(_do_build())


async def _build_all(
    instances: List[Dict[str, Any]],
    memory_service: Any,
    modules: Optional[List[str]],
    skipped: Optional[List[str]] = None,
) -> List[Tuple[str, str]]:
    """Build memory for all *instances*, at most 5 concurrent probes.

    Returns ``(instance id, reason)`` for every server whose build failed or
    could not reach it. Servers the provider reports stopped are not
    failures: their ids are appended to *skipped* when given.
    """
    sem = asyncio.Semaphore(5)
    failures: List[Tuple[str, str]] = []
    # Stopped servers are set aside before anything is announced: "Probing"
    # and the running count cover only the servers a probe will try.
    stopped = [inst for inst in instances if is_stopped_instance(inst)]
    instances = [inst for inst in instances if not is_stopped_instance(inst)]
    if skipped is not None:
        skipped.extend(inst.get("id") or inst.get("name", "?") for inst in stopped)
    total = len(instances)
    counter = 0
    lock = asyncio.Lock()

    async def one(inst: Dict[str, Any]) -> None:
        nonlocal counter
        iid = inst.get("id") or inst.get("name", "?")
        async with lock:
            counter += 1
            n = counter
        async with sem:
            try:
                print(f"[{n}/{total}] Probing {iid}...", flush=True)
                report = await memory_service.build_report(inst, modules)
            except Exception as exc:
                failures.append((iid, str(exc)))
                return
            if report.overall_reason == STOPPED_REASON:
                if skipped is not None:
                    skipped.append(iid)
            elif report.unreached_message:
                failures.append((iid, report.unreached_message))
            elif report.unsaved_message:
                failures.append((iid, report.unsaved_message))

    await asyncio.gather(*(one(i) for i in instances))
    return failures


def _cmd_build_all(
    args: Any,
    config: Any,
    memory_service: Any,
    fleet: Any,
) -> int:
    """Handle ``memory build --all``."""
    instances = _list_all_instances(fleet)
    if not instances:
        print("No instances found.", file=sys.stderr)
        return _EXIT_NOT_FOUND

    modules = getattr(args, "modules", None) or None
    skipped: List[str] = []
    failures = _run_async(_build_all(instances, memory_service, modules, skipped))

    if skipped:
        print(f"{len(skipped)} server(s) skipped: stopped", file=sys.stderr)
    if failures:
        for iid, reason in failures:
            print(f"FAILED {iid}: {reason}", file=sys.stderr)
        return _EXIT_PARTIAL_FAILURE
    return _EXIT_SUCCESS


def _cmd_refresh(args: Any, config: Any, memory_service: Any, inst: Dict[str, Any]) -> int:
    """Handle ``memory refresh``."""
    modules = getattr(args, "modules", None) or None

    async def _do_refresh() -> int:
        report = await memory_service.refresh_report(inst, modules)
        if report.unreached_message:
            return _report_unreached(inst, report.unreached_message)
        results = report.successes
        iid = inst.get("id") or inst.get("name", "?")
        if results or not report.unsaved:
            print(f"Refreshed memory for {iid}: {', '.join(sorted(results)) if results else '(none)'}")
        return _report_unsaved(report)

    return _run_async(_do_refresh())


# ---------------------------------------------------------------------------
# Memory a team shares (read-only)
# ---------------------------------------------------------------------------

def _headless_lookup(memory_service: Any) -> Any:
    """A read-only lookup of team-shared memory, or ``None``.

    ``None`` when the user is signed out or the plan has no Memory Sync: then
    nothing is read and nothing extra is shown. It never uses the passphrase
    prompting sync services; a locked Memory Sync just reads as locked.
    """
    try:
        from servonaut.config.manager import ConfigManager
        from servonaut.services.api_client import APIClient
        from servonaut.services.auth_service import AuthService
        from servonaut.services.memory.headless_shared import (
            build_headless_shared_memory,
            memory_sync_available,
        )
        from servonaut.services.memory.shared_lookup import SharedMemoryLookup

        auth = AuthService()
        # The sign-in and plan gate comes first: nothing else is built for a
        # user who is signed out or whose plan has no Memory Sync.
        if not memory_sync_available(auth):
            return None
        config_manager = ConfigManager()
        # The vault runtime this run already holds, not a second one.
        headless = build_headless_shared_memory(
            config_manager, auth, APIClient(auth), memory_service.vault_runtime,
        )
        if headless is None:
            return None

        async def team_rows() -> List[Dict[str, Any]]:
            rows, _fleet_rows = await memory_service.connection_rows()
            supplier = getattr(memory_service, "connection_rows_supplier", None)
            failed = getattr(supplier, "read_failed", None)
            if callable(failed) and failed() is True:
                # Not read: "unavailable", never "nothing shared".
                raise RuntimeError("the teams' shared servers could not be read")
            return list(rows or [])

        def timeouts() -> Tuple[float, float]:
            memory = config_manager.get().memory
            return memory.team_memory_context_wait(), memory.team_memory_read_wait()

        return SharedMemoryLookup(
            lambda: headless.reader,
            team_rows,
            lambda: headless.check_lock,
            memory_service.is_memory_disabled,
            timeouts,
            # As saved now; this process never writes the answers.
            answers=lambda: config_manager.read_saved_memory().team_server_answer_list(),
        )
    except Exception as exc:  # noqa: BLE001 - team memory is an extra, never a failure
        logger.debug("Team-shared memory not available (%s)", type(exc).__name__)
        return None


def _resolve_team_only(memory_service: Any, reference: str) -> Optional[Dict[str, Any]]:
    """The server only a team lists that *reference* names, or ``None``.

    Reads the team rows the run already holds (no extra request); a signed-out
    user has none. Raises :class:`AmbiguousInstanceError` like any resolution.
    """
    from servonaut.services.shared_servers import is_shared_row
    from servonaut.utils.instance_resolver import resolve_unique

    try:
        rows, _fleet_rows = _run_async(memory_service.connection_rows())
    except Exception as exc:  # noqa: BLE001 - no team rows: not found as before
        logger.debug("Team rows not read (%s)", type(exc).__name__)
        return None
    return resolve_unique(reference, [r for r in rows or [] if is_shared_row(r)])


def _team_labelled(shared: Any, merge: Any, own: Any = None, scrub: bool = False) -> Dict[str, Any]:
    """The merged modules with each team module bounded and marked ``shared_by``.

    *scrub* redacts secrets in what the teams supplied, never in the user's
    own modules, notes or findings.

    *merge* is a ``shared_view.TeamMerge``. A team module the user pinned
    values on lists those keys under ``pinned_by_you`` (the values are the
    user's own). Every team's notes and findings follow under
    ``_team_copies`` (those the user does not hold already, see *own*).
    """
    from servonaut.services.memory.shared_render import (
        _merge_of, module_view, scrub_output, team_authored_fields, team_names,
    )

    if isinstance(merge, dict):
        # Modules that hold the team's module objects themselves.
        merge = _merge_of(merge, shared)
    labels = team_names(shared, set(merge.from_team), lambda name: name)
    out: Dict[str, Any] = {}
    for name, mod in merge.modules.items():
        if name not in labels:
            out[name] = mod
            continue
        # Redacted before bounding, so a long secret is matched whole.
        view = {**module_view(name, scrub_output(mod, scrub), labels[name]), "shared_by": labels[name]}
        pins = merge.pinned.get(name)
        if pins:
            view["pinned_by_you"] = sorted(str(k) for k in pins)
        out[name] = view
    if own is not None:
        from servonaut.services.memory.notes import has_notes, strip_comments

        # The user's own notes and findings, under their own keys: the team
        # copies leave out what the user holds, so nothing may vanish.
        if has_notes(own.notes):
            out["_own_annotations"] = strip_comments(own.notes)
        if own.findings:
            out.update(own.finding_fields("_own_findings"))
    copies = team_authored_fields(shared, own, scrub=scrub)
    if copies:
        out["_team_copies"] = copies
    return out


def _own_authored_for_show(memory_service: Any, iid: str, provider: str) -> Any:
    """The user's own notes and findings of the server (empty when unreadable)."""
    from servonaut.services.memory.shared_render import OwnAuthored

    try:
        notes = memory_service.read_annotations(iid, provider)
        findings = memory_service.list_findings(iid, provider, include_superseded=True)
    except (OSError, ValueError) as exc:
        logger.debug("Own notes or findings not read (%s)", type(exc).__name__)
        return OwnAuthored()
    records = [f for f in findings or [] if isinstance(f, dict)]
    return OwnAuthored(
        notes if isinstance(notes, str) else "",
        [f for f in records if not f.get("superseded_by")],
        frozenset(str(f.get("id")) for f in records if f.get("id")),
    )


def _authored_module_view(
    own: Any, module: str, shared: Any, scrub: bool = False,
) -> Optional[Dict[str, Any]]:
    """``--module annotations|findings``: the user's own copy, then every team's.

    ``None`` when neither the user nor a team has any.
    """
    from servonaut.services.memory.notes import has_notes, strip_comments
    from servonaut.services.memory.shared_render import team_authored_fields

    data: Dict[str, Any] = {}
    if module == "annotations" and has_notes(own.notes):
        data["content"] = strip_comments(own.notes)
    if module == "findings" and own.findings:
        data["findings"] = list(own.findings)
    copies = team_authored_fields(shared, own, scrub=scrub) if shared is not None else {}
    key = "team_annotations" if module == "annotations" else "team_findings"
    if copies.get(key):
        data[key] = copies[key]
        data["_team_notice"] = copies["_team_notice"]
        if copies.get("team_notices"):
            data["team_notices"] = copies["team_notices"]
    return data or None


async def _shared_for_show(
    memory_service: Any, inst: Dict[str, Any],
) -> Tuple[Any, Any]:
    """``(lookup answer, lookup)`` for *inst*; ``(None, None)`` with no teams in play.

    The answer's notice (locked, too slow) goes to stderr so stdout stays
    parseable. Never raises.
    """
    lookup = _headless_lookup(memory_service)
    if lookup is None:
        return None, None
    try:
        answer = await lookup.for_server(inst)
    except Exception as exc:  # noqa: BLE001
        logger.debug("Team-shared memory not read (%s)", type(exc).__name__)
        return None, lookup
    notice = lookup.notice(answer, "cli")
    if notice:
        print(notice, file=sys.stderr)
    return answer, lookup


def _team_only_unavailable(answer: Any, use_json: bool) -> int:
    """A team's server with nothing to show: say so; the exit code is "not found"."""
    msg = "Nothing shared by your team could be read for this server."
    if answer is None:
        msg = (
            "This server is shared through a team. Reading the memory a team "
            "shares needs you signed in to Servonaut on a plan that includes "
            "Memory Sync."
        )
    if use_json:
        print(json.dumps({"error": {"code": "not_found", "message": msg}}))
    else:
        print(f"Error: {msg}", file=sys.stderr)
    return _EXIT_NOT_FOUND


def _findings_threshold(config: Any) -> float:
    """``memory.findings_confidence_threshold`` as a number (0.6 when unusable)."""
    value = getattr(getattr(config, "memory", None), "findings_confidence_threshold", 0.6)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0.6
    return float(value)


def _cmd_show(args: Any, config: Any, memory_service: Any, inst: Dict[str, Any]) -> int:
    """Handle ``memory show``.

    When ``--stale`` is set, only data for stale modules is emitted, and
    only the user's own (team copies have no staleness of ours). Otherwise,
    memory a team shares of the server is added when it can be read
    read-only: summary and markdown get a labelled team section, json marks
    team modules with ``shared_by``, and ``--module`` falls back to a team's
    copy. Notices about team memory go to stderr.
    """
    from servonaut.services.memory.shared_lookup import SharedState
    from servonaut.services.memory.shared_render import OwnAuthored, team_section_markdown
    from servonaut.services.memory.shared_view import AUTHORED_MODULES, merge_team
    from servonaut.services.shared_servers import is_shared_row

    fmt = getattr(args, "format", "summary") or "summary"
    use_json = fmt == "json"
    module_filter = getattr(args, "module", None)
    stale_only = getattr(args, "stale", False)
    team_only = is_shared_row(inst)

    if team_only and stale_only:
        # Staleness is a property of the user's own snapshot; a server only a
        # team lists has none, so there is nothing to filter.
        msg = (
            "--stale applies to memory stored on this computer; this server is "
            "only shared by a team, so it has none."
        )
        if use_json:
            print(json.dumps({"error": {"code": "usage", "message": msg}}))
        else:
            print(f"Error: {msg}", file=sys.stderr)
        return _EXIT_USAGE_ERROR

    async def _do_show() -> int:
        iid = inst.get("id") or inst.get("name", "")
        provider = instance_provider(inst)

        if module_filter in AUTHORED_MODULES:
            # Notes and findings: the user's own, then every team's copy.
            answer, _lookup = await _shared_for_show(memory_service, inst)
            shared = answer.shared if answer is not None else None
            own = OwnAuthored() if team_only else _own_authored_for_show(memory_service, iid, provider)
            try:
                from servonaut.services.memory.shared_render import redaction_on

                data = _authored_module_view(
                    own, module_filter, shared,
                    scrub=redaction_on(getattr(config, "memory", None)),
                )
            except Exception as exc:  # noqa: BLE001 - the team part is an extra
                logger.warning("Team memory not rendered (%s)", type(exc).__name__)
                data = _authored_module_view(own, module_filter, None)
            if data is None and team_only and shared is None:
                return _team_only_unavailable(answer, use_json)
            if data is None:
                msg = f"Module {module_filter!r} not found for {iid!r}."
                if use_json:
                    print(json.dumps({"error": {"code": "not_found", "message": msg}}))
                else:
                    print(f"Error: {msg}", file=sys.stderr)
                return _EXIT_NOT_FOUND
            print(json.dumps(data, indent=2))
            return _EXIT_SUCCESS

        if module_filter:
            data = None if team_only else memory_service.get(iid, module_filter, provider)
            if data is None:
                answer, _lookup = await _shared_for_show(memory_service, inst)
                shared = answer.shared if answer is not None else None
                mod = shared.modules.get(module_filter) if shared is not None else None
                if mod is not None:
                    from servonaut.services.memory.shared_render import redaction_on

                    data = _team_labelled(
                        shared, merge_team({}, shared),
                        scrub=redaction_on(getattr(config, "memory", None)),
                    )[module_filter]
                elif team_only and shared is None:
                    # Nothing of the team's could be read at all (locked, too
                    # slow, signed out); a team copy that was read but lacks
                    # the module falls through to "module not found".
                    return _team_only_unavailable(answer, use_json)
            if data is None:
                msg = f"Module {module_filter!r} not found for {iid!r}."
                if use_json:
                    print(json.dumps({"error": {"code": "not_found", "message": msg}}))
                else:
                    print(f"Error: {msg}", file=sys.stderr)
                return _EXIT_NOT_FOUND
            print(json.dumps(data, indent=2))
            return _EXIT_SUCCESS

        shared = None
        answer = None
        if not stale_only:
            answer, _lookup = await _shared_for_show(memory_service, inst)
            if answer is not None and answer.state is SharedState.AVAILABLE:
                shared = answer.shared
            if team_only and shared is None:
                return _team_only_unavailable(answer, use_json)

        if fmt == "json":
            all_modules = {} if team_only else memory_service.get_all_modules(iid, provider)
            if stale_only:
                stale_names = set(memory_service.stale_modules(iid, provider))
                all_modules = {k: v for k, v in all_modules.items() if k in stale_names}
            rendered = None
            if shared is not None:
                try:
                    own = OwnAuthored() if team_only else _own_authored_for_show(
                        memory_service, iid, provider,
                    )
                    from servonaut.services.memory.shared_render import (
                        redaction_on,
                    )

                    labelled = _team_labelled(
                        shared, merge_team(all_modules, shared), own,
                        scrub=redaction_on(getattr(config, "memory", None)),
                    )
                    rendered = json.dumps(labelled, indent=2)
                except Exception as exc:  # noqa: BLE001 - the team part is an extra
                    # Own memory only; logged by type, never by payload.
                    logger.warning("Team memory not rendered (%s)", type(exc).__name__)
            if rendered is None:
                if team_only:
                    return _team_only_unavailable(answer, use_json)
                rendered = json.dumps(all_modules, indent=2)
            print(rendered)
        else:
            tokens = 1_000_000 if fmt == "markdown" else 1500
            text = "" if team_only else await memory_service.get_summary(inst, max_tokens=tokens)
            if shared is not None:
                try:
                    own_modules = {} if team_only else memory_service.get_all_modules(iid, provider)
                    merge = merge_team(own_modules, shared)
                    own = OwnAuthored() if team_only else _own_authored_for_show(
                        memory_service, iid, provider,
                    )
                    from servonaut.services.memory.shared_render import redaction_on

                    section = team_section_markdown(
                        shared, set(merge.from_team), pinned=merge.pinned, own=own,
                        full=fmt == "markdown",
                        threshold=_findings_threshold(config),
                        scrub=redaction_on(getattr(config, "memory", None)),
                    )
                except Exception as exc:  # noqa: BLE001 - the team part is an extra
                    logger.warning("Team memory not rendered (%s)", type(exc).__name__)
                    section = ""
                    if team_only:
                        return _team_only_unavailable(answer, use_json)
                if section:
                    text = f"{text}\n\n{section}" if text else section
            print(text)
        return _EXIT_SUCCESS

    return _run_async(_do_show())


def _cmd_export(args: Any, config: Any, memory_service: Any, inst: Dict[str, Any]) -> int:
    """Handle ``memory export``."""
    out_path = getattr(args, "out", None)

    async def _do_export() -> int:
        if out_path:
            summary = await memory_service.get_summary(inst, max_tokens=1_000_000)
            dest = Path(out_path)
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(summary, encoding="utf-8")
            print(f"Exported to {dest}")
        else:
            path = await memory_service.write_summary(inst)
            print(f"Exported to {path}")
        return _EXIT_SUCCESS

    return _run_async(_do_export())


def _cmd_annotate(args: Any, config: Any, memory_service: Any, inst: Dict[str, Any], sync: Any = None) -> int:
    """Handle ``memory annotate`` — edit the notes in $VISUAL/$EDITOR/vi.

    The editor works on a private copy; the live notes file is neither created
    nor touched while it runs. On exit the text is written back only if the
    notes are still what they were when the editor opened (nothing is locked
    while it runs); otherwise the edit is kept as a draft beside the notes,
    its name is printed, and the exit status is non-zero. The private copy is
    deleted only once the text is safe in the notes or a draft; when neither
    can be written it is kept and its path printed.
    """
    import hashlib
    import tempfile

    iid = inst.get("id") or inst.get("name", "")
    provider = instance_provider(inst)
    path = memory_service.get_annotations_path(iid, provider)

    try:
        original = memory_service.read_annotations(iid, provider)
    except OSError as exc:
        print(f"Could not read the notes ({exc.strerror or exc}).", file=sys.stderr)
        return _EXIT_GENERIC_ERROR
    expected = hashlib.sha256(original.encode("utf-8")).hexdigest()

    fd, copy_name = tempfile.mkstemp(prefix="servonaut-notes-", suffix=".md")  # 0600
    copy = Path(copy_name)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(original)
    code, text_is_safe = _edit_copy(
        memory_service, sync, inst, iid, provider, path, copy, original, expected
    )
    if text_is_safe:
        copy.unlink(missing_ok=True)
    return code


def _edit_copy(
    memory_service: Any, sync: Any, inst: Dict[str, Any], iid: str, provider: str,
    path: Path, copy: Path, original: str, expected: str,
) -> "tuple[int, bool]":
    """Run the editor on *copy* and store the result; ``(exit code, copy no longer needed)``."""
    argv = editor_argv(copy)
    try:
        completed = subprocess.run(argv, check=False)
    except OSError as exc:
        print(
            f"Could not start the editor {argv[0]!r} ({exc.strerror or exc}). Set $VISUAL or "
            f"$EDITOR to an installed editor, or edit {home_relative(str(path))} directly.",
            file=sys.stderr,
        )
        return _EXIT_GENERIC_ERROR, True
    try:
        edited = copy.read_bytes().decode("utf-8", errors="replace")
    except OSError:
        print("The editor did not leave your edit behind, so the notes are unchanged.", file=sys.stderr)
        return _EXIT_GENERIC_ERROR, True
    returncode = getattr(completed, "returncode", 0)
    if returncode != 0:
        return _keep_failed_session(
            memory_service, iid, provider, copy, original, edited, returncode
        )
    if edited == original:
        return _EXIT_SUCCESS, True
    code, saved = _save_edit(memory_service, sync, inst, iid, provider, expected, edited, copy)
    return code, saved


def _keep_failed_session(
    memory_service: Any, iid: str, provider: str, copy: Path, original: str, edited: str,
    returncode: int,
) -> "tuple[int, bool]":
    """The editor failed: leave the notes alone, keep any changed text as a draft."""
    print(f"The editor exited with status {returncode}, so the notes were not changed.", file=sys.stderr)
    if edited == original:
        return _EXIT_GENERIC_ERROR, True
    try:
        draft = memory_service.write_annotation_draft(iid, edited, provider)
    except OSError as exc:
        print(
            f"Could not keep your edit either ({exc.strerror or exc}). It is still in "
            f"{home_relative(str(copy))}.",
            file=sys.stderr,
        )
        return _EXIT_GENERIC_ERROR, False
    print(f"Your edit is kept in {home_relative(str(draft))}.", file=sys.stderr)
    return _EXIT_GENERIC_ERROR, True


def _store_edit(
    memory_service: Any, sync: Any, inst: Dict[str, Any], iid: str, provider: str,
    expected: str, edited: str,
) -> int:
    """Write *edited* if the notes are unchanged since *expected*, else keep it as a draft."""
    return _save_edit(memory_service, sync, inst, iid, provider, expected, edited, None)[0]


def _save_edit(
    memory_service: Any, sync: Any, inst: Dict[str, Any], iid: str, provider: str,
    expected: str, edited: str, copy: Optional[Path],
) -> "tuple[int, bool]":
    """Store *edited*; returns ``(exit code, whether the text is now safe elsewhere)``."""
    import hashlib
    from datetime import datetime, timezone

    from servonaut.services.memory.store import RecordLockTimeout

    now_iso = datetime.now(timezone.utc).isoformat()
    try:
        # Text and bookkeeping are one locked step, so a pull never sees
        # the new text next to the old modified time.
        written = memory_service.write_annotations_if_unchanged(
            iid, expected, edited, provider, modified_at=now_iso
        )
        reason = "The notes changed while you were editing"
    except RecordLockTimeout:
        written, reason = False, "Another Servonaut process is saving these notes"
    except OSError as exc:
        written, reason = False, f"The notes could not be saved ({exc.strerror or exc})"
    if not written:
        try:
            draft = memory_service.write_annotation_draft(iid, edited, provider)
        except OSError as exc:
            kept = f" It is still in {home_relative(str(copy))}." if copy is not None else ""
            print(f"Could not keep your edit either ({exc.strerror or exc}).{kept}", file=sys.stderr)
            return _EXIT_GENERIC_ERROR, False
        print(
            f"{reason}, so nothing was overwritten. Your edit is kept in "
            f"{home_relative(str(draft))}.",
            file=sys.stderr,
        )
        return _EXIT_GENERIC_ERROR, True

    try:
        memory_service.update_index(
            instance_id=iid, name=inst.get("name", iid), provider=provider,
            modules=[], annotations_hash=hashlib.sha256(edited.encode("utf-8")).hexdigest(),
        )
    except OSError:
        pass
    if sync is not None and getattr(sync, "is_configured", False):
        sync.enqueue_annotations(inst, edited, probed_at=now_iso)
    return _EXIT_SUCCESS, True


def _cmd_pin(args: Any, config: Any, memory_service: Any, inst: Dict[str, Any]) -> int:
    """Handle ``memory pin <instance> <module>.<field> <value>``."""
    from servonaut.services.memory.interfaces import MemoryModuleMissingError

    dot_expr: str = args.dot_expr
    value: str = args.value

    # Validate "<module>.<field>" syntax — exactly one dot.
    parts = dot_expr.split(".")
    if len(parts) != 2 or not parts[0] or not parts[1]:
        print(
            f"Error: pin expression must be <module>.<field>, got {dot_expr!r}",
            file=sys.stderr,
        )
        return _EXIT_USAGE_ERROR

    module, field = parts[0], parts[1]
    iid = inst.get("id") or inst.get("name", "")
    provider = instance_provider(inst)
    pinned_by = getpass.getuser()

    async def _do_pin() -> int:
        try:
            await memory_service.pin(iid, module, field, value, pinned_by=pinned_by, provider=provider)
            print(f"Pinned {module}.{field} = {value!r} for {iid}")
            return _EXIT_SUCCESS
        except MemoryModuleMissingError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return _EXIT_NOT_FOUND
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return _EXIT_USAGE_ERROR

    return _run_async(_do_pin())


# ---------------------------------------------------------------------------
# Headless sync + retrieval service initialisation
# ---------------------------------------------------------------------------

def _init_headless_sync_services(
    config: Any,
    memory_service: Any,
    config_manager: Any,
) -> Tuple[Any, Any]:
    """Attempt to construct MemorySyncService + MemoryRetrievalService headless.

    Returns ``(sync_service, retrieval_service)`` — either or both may be
    ``None`` if the optional dependencies are unavailable or the user is not
    authenticated.

    The passphrase provider reads from stdin (non-echoing) so the CLI can
    decrypt envelopes without a TUI.
    """
    try:
        from servonaut.services.auth_service import AuthService
        from servonaut.services.api_client import APIClient

        auth = AuthService()
        if not getattr(auth, "is_authenticated", False):
            logger.debug("headless sync: not authenticated, skipping sync services")
            return None, None

        api_client = APIClient(auth)
    except Exception as exc:  # noqa: BLE001
        logger.debug("headless sync: auth/api_client unavailable: %s", exc)
        return None, None

    try:
        import servonaut.services.memory.crypto as _memory_crypto
    except Exception as exc:  # noqa: BLE001
        logger.debug("headless sync: crypto unavailable: %s", exc)
        return None, None

    sync_service = None
    retrieval_service = None

    try:
        from servonaut.services.memory.sync_service import MemorySyncService
        from servonaut.services.memory.rate_limiter import RateLimiter

        rate_limiter = RateLimiter(
            keys_me_per_hour=config_manager.get().memory.keys_me_wait(),
        )
        sync_service = MemorySyncService(
            api_client=api_client,
            crypto=_memory_crypto,
            memory_service=memory_service,
            config_manager=config_manager,
            auth_service=auth,
            rate_limiter=rate_limiter,
        )
        if hasattr(memory_service, "set_sync_service"):
            memory_service.set_sync_service(sync_service)
        # Read-only: finds a vault-held key, never enrols or writes the marker.
        from servonaut.services.memory.headless_shared import build_read_only_key_custody

        sync_service.set_key_custody(build_read_only_key_custody(
            api_client, auth, rate_limiter, config_manager, _vault_runtime(),
        ))
    except Exception as exc:  # noqa: BLE001
        logger.debug("headless sync: MemorySyncService init failed: %s", exc)
        return None, None

    try:
        from servonaut.services.memory.retrieval_service import MemoryRetrievalService

        async def _stdin_passphrase() -> str:  # pragma: no cover
            return read_hidden("Memory Sync passphrase: ")

        retrieval_service = MemoryRetrievalService(
            api_client=api_client,
            crypto=_memory_crypto,
            passphrase_provider=_stdin_passphrase,
            rate_limiter=rate_limiter,  # type: ignore[possibly-undefined]
            key_material_provider=sync_service.get_key_material,
            user_id_provider=auth.fetch_user_id,
        )

        def _hand_key_to_retrieval() -> None:
            material = sync_service.get_key_material()
            if material is None:
                return
            retrieval_service.set_key_material(material)
            retrieval_service.clear_cache()

        sync_service.set_key_material_listener(_hand_key_to_retrieval)
        sync_service.set_retrieval_service(retrieval_service)
    except Exception as exc:  # noqa: BLE001
        logger.debug("headless sync: MemoryRetrievalService init failed: %s", exc)
        # Sync service still usable for enqueue; pull won't work.

    return sync_service, retrieval_service


# ---------------------------------------------------------------------------
# Pull annotations subcommand
# ---------------------------------------------------------------------------

_PULL_RESULT_MESSAGES: Dict[str, str] = {
    "updated": "Annotations updated from sync.",
    "unchanged": "Annotations unchanged (already up to date).",
    "local_newer": "Local annotations are newer — server copy not applied.",
    "opt_out": "Memory is disabled for this instance.",
    "not_found": "No annotations found on the server for this instance.",
    "unavailable": "Memory Sync is not configured or not available.",
}

_PULL_FINDINGS_RESULT_MESSAGES: Dict[str, str] = {
    "updated": "Findings updated from sync.",
    "unchanged": "Findings unchanged (already up to date).",
    "opt_out": "Memory is disabled for this instance.",
    "not_found": "No findings found on the server for this instance.",
    "unavailable": "Memory Sync is not configured or not available.",
    "busy": "Another Servonaut process is changing this server's memory; try again.",
}


_NOT_CONFIGURED = "Memory Sync is not configured. Set up Memory Sync first."


async def _unlocked_for_pull(sync: Any) -> bool:
    """Whether Memory Sync is usable, trying the vault first and never prompting.

    A key that is locked away or cannot be read gets the text that says why
    (the caller exits 6); a passphrase account stays "not configured" because
    this command has no way to ask for the passphrase.
    """
    from servonaut.services.memory.custody_errors import custody_error_message
    from servonaut.services.memory.interfaces import VaultCustodyLocked, VaultCustodyUnavailable
    from servonaut.services.memory.sync_service import VaultUnlock

    if not getattr(sync, "is_configured", False):
        sync.ask_key_service_again()
        outcome = await sync.unlock_from_vault()
        if outcome in (VaultUnlock.VAULT_LOCKED, VaultUnlock.UNAVAILABLE):
            fallback = (
                VaultCustodyLocked() if outcome is VaultUnlock.VAULT_LOCKED
                else VaultCustodyUnavailable("keys_me_unavailable")
            )
            text = custody_error_message(sync.unlock_problem) or custody_error_message(fallback)
            print(text, file=sys.stderr)
            return False
    if not getattr(sync, "is_configured", False):
        print(_NOT_CONFIGURED, file=sys.stderr)
        return False
    return True


def _cmd_pull_annotations(
    args: Any,
    config: Any,
    memory_service: Any,
    inst: Dict[str, Any],
    sync: Any,
) -> int:
    """Handle ``memory pull`` — fetch and write back memory (annotations +
    findings) from the sync server for an instance."""
    if sync is None:
        print(_NOT_CONFIGURED, file=sys.stderr)
        return _EXIT_GENERIC_ERROR

    iid = inst.get("id") or inst.get("name", "")
    name = inst.get("name", iid)
    provider = instance_provider(inst)

    async def _do_pull() -> int:
        if not await _unlocked_for_pull(sync):
            return _EXIT_GENERIC_ERROR
        try:
            ann = await sync.pull_annotations(iid, name, provider)
        except Exception as exc:  # noqa: BLE001
            print(f"Error pulling annotations: {exc}", file=sys.stderr)
            return _EXIT_GENERIC_ERROR
        print(f"{iid}: annotations — "
              f"{_PULL_RESULT_MESSAGES.get(ann, f'Unexpected result: {ann!r}')}")

        try:
            fnd = await sync.pull_findings(iid, name, provider)
        except Exception as exc:  # noqa: BLE001
            print(f"Error pulling findings: {exc}", file=sys.stderr)
            return _EXIT_GENERIC_ERROR
        print(f"{iid}: findings — "
              f"{_PULL_FINDINGS_RESULT_MESSAGES.get(fnd, f'Unexpected result: {fnd!r}')}")

        # Opt-out / unavailable apply account-wide; surface them as exit codes.
        if ann in ("opt_out", "unavailable") or fnd in ("opt_out", "unavailable"):
            return _EXIT_OPT_OUT
        if ann == "not_found" and fnd == "not_found":
            return _EXIT_NOT_FOUND
        return _EXIT_SUCCESS

    return _run_async(_do_pull())


def _cmd_reset_prompts(args: Any) -> int:
    """Reset the T11 first-connect memory-build prompt counter to zero."""
    from servonaut.config.manager import ConfigManager
    cm = ConfigManager()
    config = cm.get()
    config.memory_first_connect_dismissed_count = 0
    cm.save(config)
    print("First-connect memory prompt counter reset.")
    return _EXIT_SUCCESS


def _cmd_purge(args: Any, memory_service: Any) -> int:
    """Handle ``memory purge --instance <id> | --all``.

    Differs from ``memory clear``: purge wipes module files AND the
    index entry, and ``--all`` iterates every instance currently in
    the index.  Used to satisfy a "delete every trace of locally
    probed memory" request — typically after the consent decision is
    revoked or before handing the workstation over.
    """
    purge_all = bool(getattr(args, "all", False))
    target = getattr(args, "instance", None) or ""
    skip_confirm = bool(getattr(args, "yes", False))

    instance_ids: List[str]
    if purge_all:
        try:
            instance_ids = memory_service.list_all()
        except Exception as exc:  # noqa: BLE001
            print(f"Error listing memory store: {exc}", file=sys.stderr)
            return _EXIT_GENERIC_ERROR
        instance_ids = [
            row.get("instance_id") for row in (instance_ids or [])
            if row.get("instance_id")
        ]
        if not instance_ids:
            print("Memory store is already empty.")
            return _EXIT_SUCCESS
        prompt_token = "ALL"
    else:
        if not target:
            print("Error: pass --instance <id> or --all.", file=sys.stderr)
            return _EXIT_USAGE_ERROR
        try:
            instance_ids = [_stored_instance_id(memory_service, target)]
        except AmbiguousInstanceError as exc:
            return _report_ambiguous(exc, use_json=False)
        prompt_token = target

    if not skip_confirm:
        # A name can stand for a server the user did not think of: show the id.
        what = (
            f"{target} ({instance_ids[0]})"
            if not purge_all and instance_ids[0] != target
            else f"{len(instance_ids)} instance(s)"
        )
        print(
            f"About to PURGE locally-stored memory for {what}. This is irreversible.",
            file=sys.stderr,
        )
        try:
            answer = input(
                f"Type {prompt_token!r} to confirm (anything else aborts): ",
            ).strip()
        except EOFError:
            answer = ""
        if answer != prompt_token:
            print("Aborted.", file=sys.stderr)
            return _EXIT_USER_ABORT

    purged = 0
    for iid in instance_ids:
        try:
            found = memory_service.purge(iid)
        except Exception as exc:  # noqa: BLE001 — the others are still purged
            logger.debug("purge(%s) failed: %s", iid, exc)
            print(f"Could not purge {iid}: {_purge_problem(exc)}.", file=sys.stderr)
            continue
        if not found and not purge_all:
            print(
                f"No memory is stored for {target}; nothing was deleted. "
                "Check the server's name or ID.",
                file=sys.stderr,
            )
            return _EXIT_NOT_FOUND
        purged += 1

    print(f"Purged memory for {purged} instance(s).")
    return _EXIT_SUCCESS if purged == len(instance_ids) else _EXIT_GENERIC_ERROR


def _stored_instance_id(memory_service: Any, reference: str) -> str:
    """The id whose stored memory *reference* names; *reference* itself if none does.

    Looked up in the memory index, not in the fleet: a server that is gone
    still has a name there, and its memory must be deletable by it.

    Raises:
        AmbiguousInstanceError: Several servers with memory have that name.
    """
    from servonaut.utils.instance_resolver import resolve_unique

    rows = []
    for entry in memory_service.list_all():
        instance_id = str(entry.get("instance_id") or "")
        rows.append({
            "id": instance_id,
            "name": entry.get("name"),
            "provider": entry.get("provider"),
            "is_custom": instance_id.startswith("custom-"),
        })
    match = resolve_unique(reference, rows)
    return match["id"] if match else reference


def _purge_problem(exc: Exception) -> str:
    """Why a purge failed, in plain words and without a path."""
    from servonaut.services.memory.store import RecordLockTimeout

    if isinstance(exc, RecordLockTimeout):
        return "another process is using this server's memory; try again"
    if isinstance(exc, OSError):
        return exc.strerror or "its files could not be deleted"
    if isinstance(exc, ValueError):
        return "that is not a valid instance identifier"
    return "an unexpected error occurred (see the log)"


def _cmd_clear(args: Any, config: Any, memory_service: Any, inst: Dict[str, Any]) -> int:
    """Handle ``memory clear``."""
    iid = inst.get("id") or inst.get("name", "")
    provider = instance_provider(inst)
    modules = getattr(args, "modules", None) or None
    clear_all = getattr(args, "all", False)

    if clear_all:
        modules = None  # clear everything

    memory_service.clear(iid, modules, provider)
    if modules:
        print(f"Cleared modules {', '.join(modules)} for {iid}")
    else:
        print(f"Cleared all memory for {iid}")
    return _EXIT_SUCCESS


# ---------------------------------------------------------------------------
# move-key-to-vault
# ---------------------------------------------------------------------------

_MOVE_STEP_LINES: Dict[str, str] = {
    "preflight": "Checking your account and vault...",
    "already_vault": "Your key is already in vault custody; checking the vault copy...",
    "recovery_check": "Checking your recovery key...",
    "unlock_key": "Opening your Memory Sync key...",
    "vault_item": "Storing the key in your vault...",
    "switch_custody": "Switching Memory Sync to vault custody...",
    "cleanup": "Cleaning up this device...",
}
_CONFIG_STEP_LINES: Dict[str, str] = {
    "key": "Config sync: preparing the vault key...",
    "snapshot": "Config sync: uploading your config with the vault key...",
    "cleanup": "Config sync: removing old passphrase snapshots...",
}
_MOVE_CONFIRM_MEMORY = (
    "Memory Sync: this moves your Memory Sync key into your vault. It cannot be "
    "undone, and older Servonaut versions will no longer open Memory Sync for "
    "this account."
)
_MOVE_CONFIRM_CONFIG = (
    "Config sync: this uploads this device's config under a vault key and then "
    "deletes your passphrase config snapshots from the service. Other devices "
    "need access to your vault to restore it. It is skipped when your account "
    "has no config snapshots."
)
_MOVE_CONFIRM_PROOF = "You will be asked for your identity recovery key first."
_MOVE_KEY_PROMPT = "Identity recovery key (starts with SVRK1-): "
_CONFIG_NO_SNAPSHOTS = "Config sync has no snapshots on your account, so it was not touched."
_MOVE_OUTCOME_TEXT: Dict[str, str] = {
    "moved": "Memory Sync now keeps its key in your vault.",
    "already_vault": "Memory Sync already kept its key in your vault; this device is up to date.",
    "nothing_to_move": "You have no Memory Sync key yet, so there is nothing to move.",
}


class _MoveInputUnavailable(Exception):
    """A secret is needed but the terminal and the stdin flags cannot supply it."""


class _StdinLines:
    """Hands out stdin lines in the order the move asks for secrets.

    The move asks for the recovery key first and the passphrase second, so
    with both stdin flags the first line is the recovery key.
    """

    def read(self, prompt_name: str) -> str:
        line = read_line()
        if not line:
            raise _MoveInputUnavailable(f"No {prompt_name} was given on stdin.")
        value = line.rstrip("\r\n")
        if not value:
            raise _MoveInputUnavailable(f"The {prompt_name} on stdin was empty.")
        return value


def _move_secret_provider(prompt: str, name: str, from_stdin: bool, lines: _StdinLines) -> Any:
    """A provider for one secret: a stdin line, or a hidden prompt on a terminal.

    A coroutine, so the question is asked on the main thread and Ctrl-C ends it.
    """

    async def provide() -> str:
        if from_stdin:
            return lines.read(name)
        if not sys.stdin.isatty():
            raise _MoveInputUnavailable(
                f"A terminal is needed to type the {name}. Use the matching --*-stdin flag to pipe it."
            )
        try:
            value = read_hidden(prompt, stream=sys.stderr)
        except (EOFError, KeyboardInterrupt) as exc:
            from servonaut.services.memory.custody_move import MoveAborted

            raise MoveAborted() from exc
        if not value:
            raise _MoveInputUnavailable(f"No {name} was entered.")
        return value

    return provide


def _move_confirm_text(args: Any) -> str:
    """Names every part this run will do, so consent covers what actually happens."""
    parts = []
    if not args.skip_memory:
        parts.append(_MOVE_CONFIRM_MEMORY)
    if not args.skip_config:
        parts.append(_MOVE_CONFIRM_CONFIG)
    parts.append(_MOVE_CONFIRM_PROOF)
    return "\n".join(parts)


def _confirm_move(args: Any) -> bool:
    if getattr(args, "yes", False):
        return True
    if not sys.stdin.isatty():
        raise _MoveInputUnavailable("A terminal is needed to confirm. Use --yes to skip the question.")
    print(_move_confirm_text(args), file=sys.stderr)
    return read_line("Continue? [y/N] ").strip().lower() in {"y", "yes"}


def _build_move_services(vault: Any) -> Tuple[Any, Any, Any, Any]:
    """``(mover, config_sync, config_manager, auth)`` for a signed-in vault service."""
    import servonaut.services.memory.crypto as memory_crypto
    from servonaut.config.manager import ConfigManager
    from servonaut.services.config_sync_service import ConfigSyncService, vault_key_items_provider
    from servonaut.services.memory.custody_move import MemoryCustodyMover
    from servonaut.services.memory.key_custody import DEFAULT_MARKER_PATH, MemoryKeyCustody
    from servonaut.services.memory.rate_limiter import RateLimiter
    from servonaut.services.memory.sync_service import MemorySyncService

    config_manager = ConfigManager()
    config_manager.load()
    api, auth, limiter = vault.api, vault.auth, RateLimiter()
    sync = MemorySyncService(
        api_client=api, crypto=memory_crypto, memory_service=None,
        config_manager=config_manager, auth_service=auth, rate_limiter=limiter,
    )
    custody = MemoryKeyCustody(
        api, auth, limiter,
        app_keys_provider=lambda: vault.app_keys if vault.is_unlocked else None,
        signer_provider=vault.device_signer,
        marker_path=DEFAULT_MARKER_PATH,
        writable=True,
        remote_identity_provider=vault.has_remote_identity,
        memory_config_provider=lambda: config_manager.get().memory,
    )
    sync.set_key_custody(custody)
    mover = MemoryCustodyMover(api, auth, limiter, vault, sync, custody, config_manager)
    config_sync = ConfigSyncService(
        api, config_manager, key_items_provider=vault_key_items_provider(lambda: vault),
    )
    return mover, config_sync, config_manager, auth


def _move_say(use_json: bool, lines: Dict[str, str]) -> Any:
    def say(step: str) -> None:
        if not use_json and step in lines:
            print(lines[step])

    return say


def _fail_move(message: str, exit_code: int, use_json: bool, *, code: Optional[str] = None) -> int:
    print(message, file=sys.stderr)
    if use_json:
        body = {"ok": False, "error": message}
        if code:
            body["code"] = code
        print(json.dumps(body))
    return exit_code


class _RecoveryProof:
    """One recovery-key proof per run, shared by the memory and config parts.

    The first part that needs the gate prompts and checks; the second reuses the
    result. Only the fact that it passed is kept, never the key.
    """

    def __init__(self, mover: Any, provider: Any) -> None:
        self._mover = mover
        self._provider = provider
        self._proven = False

    async def __call__(self) -> None:
        if self._proven:
            return
        await self._mover.prove_recovery(self._provider)
        self._proven = True


async def _move_memory_part(
    mover: Any, args: Any, use_json: bool, lines: _StdinLines, proof: _RecoveryProof,
) -> Dict[str, Any]:
    report = await mover.run(
        _move_secret_provider("Memory Sync passphrase: ", "passphrase", args.passphrase_stdin, lines),
        _move_secret_provider(_MOVE_KEY_PROMPT, "recovery key", args.recovery_key_stdin, lines),
        _move_say(use_json, _MOVE_STEP_LINES),
        recovery_gate=proof,
    )
    return {"outcome": report.outcome, "vault_created": report.vault_created,
            "warnings": list(report.warnings)}


async def _move_config_part(
    config_sync: Any, auth: Any, use_json: bool, proof: _RecoveryProof,
) -> Dict[str, Any]:
    if not auth.has_feature("config_sync"):
        return {"skipped": "Config sync is not part of your plan."}
    # Nothing to move and nothing to delete: do not upload this device's config
    # or ask for a recovery key for an account that never used config sync.
    if not await config_sync.list_snapshots(limit=1):
        return {"skipped": _CONFIG_NO_SNAPSHOTS}
    result = await config_sync.move_key_to_vault(
        _move_say(use_json, _CONFIG_STEP_LINES), recovery_gate=proof,
    )
    return {"key_created": result["key_created"], "pushed": result["pushed"],
            "deleted": result["deleted"]}


def _move_failure_message(exc: BaseException) -> str:
    """Plain text for a failed part; never a secret and never the service's wording."""
    from servonaut.services.api_client import APIError
    from servonaut.services.config_crypto import DecryptionError
    from servonaut.services.memory.custody_errors import custody_error_message
    from servonaut.services.memory.custody_move import MoveAborted, MoveStopped
    from servonaut.services.vault.errors import VaultUserError

    if isinstance(exc, MoveStopped):
        return exc.message
    if isinstance(exc, (VaultUserError, _MoveInputUnavailable, DecryptionError)):
        return str(exc)
    if isinstance(exc, (MoveAborted, KeyboardInterrupt)):
        return "Cancelled."
    if isinstance(exc, APIError):
        return custody_error_message(exc) or "The Servonaut service refused the request."
    return f"The move stopped unexpectedly ({type(exc).__name__}). Run it again to continue."


async def _run_move(mover: Any, config_sync: Any, auth: Any, args: Any, use_json: bool) -> Dict[str, Any]:
    """Memory part first, then config; one recovery-key proof covers both.

    A config failure after the memory key already moved is reported in the
    summary (never lost), so the output always says what happened to each part.
    """
    lines = _StdinLines()
    proof = _RecoveryProof(
        mover, _move_secret_provider(_MOVE_KEY_PROMPT, "recovery key", args.recovery_key_stdin, lines),
    )
    summary: Dict[str, Any] = {"ok": True}
    if not args.skip_memory:
        summary["memory"] = await _move_memory_part(mover, args, use_json, lines, proof)
    if args.skip_config:
        return summary
    try:
        summary["config"] = await _move_config_part(config_sync, auth, use_json, proof)
    except Exception as exc:  # noqa: BLE001 - reported per part below
        if "memory" not in summary:
            raise
        logger.debug("config part of move-key-to-vault failed", exc_info=True)
        summary["ok"] = False
        summary["config"] = {"error": _move_failure_message(exc)}
    return summary


def _print_move_summary(summary: Dict[str, Any], use_json: bool) -> None:
    if use_json:
        print(json.dumps(summary))
        return
    memory = summary.get("memory")
    if memory:
        print(_MOVE_OUTCOME_TEXT[memory["outcome"]])
        if memory["vault_created"]:
            print("Your personal vault did not exist yet, so it was created.")
        for warning in memory["warnings"]:
            print(f"Warning: {warning}", file=sys.stderr)
    config = summary.get("config")
    if config and "error" in config:
        print(f"Config sync was not moved: {config['error']}", file=sys.stderr)
        if memory:
            print("Run the same command again to finish config sync.", file=sys.stderr)
    elif config and "skipped" in config:
        print(config["skipped"])
    elif config:
        print(f"Config sync now keeps its key in your vault ({config['deleted']} old snapshot(s) removed).")


def _cmd_move_key_to_vault(args: Any) -> int:
    """Handle ``memory move-key-to-vault``; never prints a key, passphrase or recovery key."""
    from servonaut.services.api_client import APIError
    from servonaut.services.memory.custody_errors import custody_error_message
    from servonaut.services.memory.custody_move import MoveAborted, MoveStopped
    from servonaut.services.vault import platform_support
    from servonaut.services.vault.command_service import VaultCommandService
    from servonaut.services.vault.errors import VaultUserError

    use_json = getattr(args, "json", False)
    if platform_support.vault_unsupported():
        # Before any question or prompt: nothing can be moved here.
        return _fail_move(
            platform_support.VAULT_UNSUPPORTED_MESSAGE, _EXIT_GENERIC_ERROR, use_json,
            code=platform_support.VAULT_UNSUPPORTED_CODE,
        )
    if args.skip_memory and args.skip_config:
        return _fail_move("Nothing to do: both parts were skipped.", _EXIT_USAGE_ERROR, use_json)
    try:
        if not _confirm_move(args):
            return _fail_move("Cancelled. Nothing was changed.", _EXIT_USER_ABORT, use_json)
        vault = VaultCommandService.from_local_session()
        mover, config_sync, _config_manager, auth = _build_move_services(vault)
        summary = _run_async(_run_move(mover, config_sync, auth, args, use_json))
    except _MoveInputUnavailable as exc:
        return _fail_move(str(exc), _EXIT_USAGE_ERROR, use_json)
    except (MoveAborted, KeyboardInterrupt) as exc:
        if isinstance(exc, StoppedAtQuestion):
            print(file=sys.stderr)  # the answer's line is still open
        return _fail_move("Cancelled.", _EXIT_USER_ABORT, use_json)
    except MoveStopped as exc:
        return _fail_move(exc.message, _EXIT_GENERIC_ERROR, use_json)
    except VaultUserError as exc:
        return _fail_move(custody_error_message(exc) or str(exc), _EXIT_GENERIC_ERROR, use_json)
    except APIError as exc:
        message = custody_error_message(exc) or "The Servonaut service refused the request."
        return _fail_move(message, _EXIT_GENERIC_ERROR, use_json)
    except Exception as exc:  # noqa: BLE001 - config sync failures carry their own safe text
        logger.debug("move-key-to-vault failed", exc_info=True)
        from servonaut.services.config_crypto import DecryptionError

        message = str(exc) if isinstance(exc, DecryptionError) else (
            f"The move stopped unexpectedly ({type(exc).__name__}). Run it again to continue."
        )
        return _fail_move(message, _EXIT_GENERIC_ERROR, use_json)
    _print_move_summary(summary, use_json)
    return _EXIT_SUCCESS if summary["ok"] else _EXIT_GENERIC_ERROR


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------

def run_memory(args: Any) -> int:
    """Main entry point for ``servonaut memory`` subcommand.

    Called from ``main.py`` with the parsed ``argparse.Namespace``.  Returns
    an integer exit code suitable for ``sys.exit()``.
    """
    memory_command = getattr(args, "memory_command", None)
    if memory_command is None:
        print("Error: specify a memory subcommand. Use --help for usage.", file=sys.stderr)
        return _EXIT_USAGE_ERROR

    # reset-prompts doesn't need the full headless service stack — handle it
    # before we construct MemoryService so missing AWS creds / OVH tokens
    # don't make this simple config operation fail.
    if memory_command == "reset-prompts":
        return _cmd_reset_prompts(args)

    # move-key-to-vault builds its own vault-backed services; the probe stack
    # (fleet, cloud credentials) is not needed.
    if memory_command == "move-key-to-vault":
        return _cmd_move_key_to_vault(args)

    config, memory_service, fleet = _init_headless_services()

    # Attempt to wire optional sync services.  Both annotate (enqueue on
    # change) and pull need them; other subcommands ignore them silently.
    from servonaut.config.manager import ConfigManager
    _config_manager = ConfigManager()
    sync_service, _retrieval_service = _init_headless_sync_services(
        config, memory_service, _config_manager
    )

    # purge has its own resolution path: --instance is looked up in the
    # memory index (the server may be gone from the fleet) and --all skips
    # lookup entirely, so we route it before _resolve_or_exit.
    if memory_command == "purge":
        return _cmd_purge(args, memory_service)

    if memory_command in _MERGING_COMMANDS:
        _merge_team_copies_first(memory_service)

    # --all path for build
    if memory_command == "build" and getattr(args, "all", False):
        return _cmd_build_all(args, config, memory_service, fleet)

    # Most subcommands require an instance argument.
    use_json = getattr(args, "json", False)
    from servonaut.services.accounts.registry import UnknownAccountError

    try:
        inst = _resolve_or_exit(
            args, fleet, use_json,
            fallback=(
                (lambda reference: _resolve_team_only(memory_service, reference))
                if memory_command == "show" else None
            ),
        )
    except AmbiguousInstanceError as exc:
        return _report_ambiguous(exc, use_json)
    except UnknownAccountError as exc:
        return _report_unavailable_account(exc, use_json)
    if inst is None:
        # Only fail if the subcommand actually needs an instance.
        if memory_command not in ("build",):
            return _EXIT_NOT_FOUND
        # build without --all and without instance is a usage error
        print("Error: specify an instance name/ID or use --all.", file=sys.stderr)
        return _EXIT_USAGE_ERROR

    iid = inst.get("id") or inst.get("name", "")
    iname = inst.get("name", "")
    if _check_opt_out(iid, config, use_json, instance_name=iname):
        return _EXIT_OPT_OUT

    # pull goes through the sync path; all other commands use the standard
    # dispatch table below.
    if memory_command == "pull":
        return _cmd_pull_annotations(args, config, memory_service, inst, sync_service)

    dispatch = {
        "build": _cmd_build,
        "refresh": _cmd_refresh,
        "show": _cmd_show,
        "export": _cmd_export,
        "annotate": lambda a, c, m, i: _cmd_annotate(a, c, m, i, sync=sync_service),
        "pin": _cmd_pin,
        "clear": _cmd_clear,
    }

    handler = dispatch.get(memory_command)
    if handler is None:
        print(f"Error: unknown memory subcommand {memory_command!r}", file=sys.stderr)
        return _EXIT_USAGE_ERROR

    return handler(args, config, memory_service, inst)
