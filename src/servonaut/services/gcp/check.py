"""Trying out an account, for the connection test in Settings.

The report carries reason codes, so the screen can word every outcome itself;
the messages are the English sentences for everything else.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Mapping, Optional, Tuple

import httpx

from servonaut.config.gcp_accounts import (
    SIGN_IN_KEY_FILE,
    GcpAccountSettings,
    project_entry,
    project_name,
    project_problem,
)
from servonaut.services.gcp.auth import TokenSource, key_file_summary
from servonaut.services.gcp.client import ComputeClient, Location, each_project
from servonaut.services.gcp.errors import GcpError, GcpReason
from servonaut.services.gcp.mapping import (
    in_zones,
    instance_id,
    unread_zones,
    zone_of,
)

if TYPE_CHECKING:
    from servonaut.services.gcp.backend import GcpLimits

POWER_PERMISSIONS = (
    "compute.instances.start",
    "compute.instances.stop",
    "compute.instances.reset",
    "compute.instances.resume",
)


@dataclass(frozen=True)
class ProjectCheck:
    """One project's outcome. ``servers`` and ``power`` are None when unknown.

    ``entry`` is set for an unusable ID: its place in the account, which
    ``project`` then names instead of the value.
    """

    project: str
    servers: Optional[int]
    power: Optional[bool]
    reason: Optional[GcpReason]
    message: str
    detail: Mapping[str, str] = field(default_factory=dict)
    entry: Optional[int] = None


@dataclass(frozen=True)
class ConnectionReport:
    """The outcome of a connection test.

    Attributes:
        sign_in_kind: ``"machine"`` or ``"key_file"``.
        identity: The service account's e-mail, else empty.
        reason: Why nothing could be tried: the sign-in failed, or the account
            names no project. None otherwise.
        message: The sentence for ``reason``.
        projects: One entry per project, in the configured order.
        suggested_project: The sign-in's own project, when none is set.
        detail: What ``message`` names (``kind`` of a refused key file).
    """

    sign_in_kind: str
    identity: str
    reason: Optional[GcpReason]
    message: str
    projects: Tuple[ProjectCheck, ...] = ()
    suggested_project: Optional[str] = None
    detail: Mapping[str, str] = field(default_factory=dict)


async def check_account(
    settings: GcpAccountSettings, limits: "GcpLimits", tokens: TokenSource,
    client: ComputeClient,
) -> ConnectionReport:
    """Sign in, list every project and ask what may be done there. Never raises."""
    kind, identity = tokens.kind, ""
    try:
        identity = await _identity(settings)
        # The point is to try the sign-in, not to reuse an earlier one.
        tokens.forget()
        await tokens.token()
        if not settings.project_ids:
            return ConnectionReport(
                kind, identity, GcpReason.NO_PROJECTS, "Add a project ID to this account.",
                suggested_project=await _suggestion(tokens),
            )
        projects = await _check_projects(settings, limits, client)
    except GcpError as exc:
        return ConnectionReport(kind, identity, exc.reason, exc.message, detail=exc.detail)
    except Exception as exc:  # noqa: BLE001 - a test reports, it never crashes
        return ConnectionReport(
            kind, identity, GcpReason.OTHER,
            f"The connection test failed ({type(exc).__name__}).",
        )
    return ConnectionReport(kind, identity, None, "", projects)


async def _identity(settings: GcpAccountSettings) -> str:
    if settings.sign_in != SIGN_IN_KEY_FILE or not settings.credentials_path:
        return ""
    try:
        summary = await asyncio.to_thread(key_file_summary, settings.credentials_path)
    except GcpError:
        return ""  # the sign-in reports what is wrong with the file
    return summary.identity


async def _suggestion(tokens: TokenSource) -> Optional[str]:
    project = await tokens.default_project()
    return project if project and project_problem(project) is None else None


async def _check_projects(
    settings: GcpAccountSettings, limits: "GcpLimits", client: ComputeClient,
) -> Tuple[ProjectCheck, ...]:
    async with client.session() as http:
        results = await each_project(
            settings.project_ids,
            lambda project: _check_project(http, client, project, settings.zones),
            parallel=limits.max_parallel_projects,
            timeout_seconds=limits.listing_timeout_seconds,
        )
    ids = settings.project_ids
    return tuple(
        ProjectCheck(
            project_name(ids, project), None, None, result.reason, result.message,
            result.detail, entry=project_entry(ids, project),
        )
        if isinstance(result, GcpError) else result
        for project, result in results.items()
    )


async def _check_project(
    http: httpx.AsyncClient, client: ComputeClient, project: str, zones: Tuple[str, ...],
) -> ProjectCheck:
    listing = await client.aggregated_instances(http, project)
    places = [
        Location(project, zone_of(instance), instance_id(instance) or "")
        for instance in listing.instances
        if in_zones(zone_of(instance), zones)
    ]
    usable = [place for place in places if place.instance_id]
    power, detail = None, {}
    if usable:
        granted = await client.granted(http, usable[0], POWER_PERMISSIONS)
        if granted is not None:
            missing = [name for name in POWER_PERMISSIONS if name not in granted]
            power = not missing
            if missing:
                detail = {"permission": missing[0]}
    if unread_zones(listing.unread, zones):
        return ProjectCheck(
            project, len(usable), power, GcpReason.UNREACHABLE,
            f"Google Cloud could not read every zone of project {project}.",
            {**detail, "project": project},
        )
    return ProjectCheck(project, len(usable), power, None, "", detail)
