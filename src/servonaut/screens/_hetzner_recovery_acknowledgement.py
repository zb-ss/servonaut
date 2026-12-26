"""Typed local confirmation for an unresolved Hetzner Cloud receipt."""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from servonaut.i18n import tr, trc
from servonaut.screens.confirm_action import ConfirmActionScreen
from servonaut.utils.hetzner_recovery_acknowledgement import format_provider_ids, release_target_label
from servonaut.utils.markup import literal, single_line_text

if TYPE_CHECKING:
    from textual.content import Content
    from textual.screen import Screen

    from servonaut.services.hetzner_service import HetznerService


_OBSERVATION_LINES: dict[str, Callable[[object, object], str]] = {
    "placement_group": lambda ident, finding: tr(
        "Reviewed placement group ID {id}: {finding}", id=ident, finding=finding),
    "rebuild_source_image": lambda ident, finding: tr(
        "Rebuild source image ID {id}: {finding}", id=ident, finding=finding),
    "source_server": lambda ident, finding: tr(
        "Snapshot source server ID {id}: {finding}", id=ident, finding=finding),
    "rebuild_target": lambda ident, finding: tr(
        "Rebuild target server ID {id}: {finding}", id=ident, finding=finding),
    "recorded_server": lambda ident, finding: tr("Recorded server ID {id}: {finding}", id=ident, finding=finding),
    "recorded_image": lambda ident, finding: tr("Recorded snapshot ID {id}: {finding}", id=ident, finding=finding),
    "recorded_action": lambda ident, finding: tr(
        "Recorded provider action ID {id}: {finding}", id=ident, finding=finding),
}


def _placement_finding(detail: dict[str, Any]) -> str:
    group_id = detail["placement_group_id"]
    differs = detail.get("marker_matches") is False
    if group_id is None:
        if differs:
            return tr("currently outside a placement group, and the current recovery marker differs")
        return tr("currently outside a placement group")
    if differs:
        return tr("currently in placement group {group}, and the current recovery marker differs", group=group_id)
    return tr("currently in placement group {group}", group=group_id)


def _review_observations(review: dict[str, Any]) -> list[str]:
    overview = review.get("overview") or {}
    lines = []
    for key, describe in _OBSERVATION_LINES.items():
        if detail := overview.get(key):
            if detail.get("observation") == "not_found":
                finding = tr("Hetzner did not return this resource")
            elif key == "recorded_server" and "placement_group_id" in detail:
                finding = _placement_finding(detail)
            else:
                finding = detail["status"] if "status" in detail else trc("resource check", "verified")
            lines.append(describe(detail["id"], finding))
    for resource in overview.get("observed_resources", []):
        if resource.get("name"):
            lines.append(tr("Observed server ID {id}: {name}", id=resource["id"], name=resource["name"]))
    return [single_line_text(line) for line in lines]


async def acknowledge_cloud_receipt(
    screen: Screen, service: HetznerService, operation: str, target: int | str, marker: str,
    is_current: Callable[[], bool],
) -> dict[str, Any] | None:
    def can_acknowledge() -> bool:
        return is_current() and not getattr(screen.app, "demo_mode", False)

    if not can_acknowledge():
        return None
    review = await service.prepare_cloud_recovery_acknowledgement(operation, target, marker=marker)
    if not can_acknowledge():
        return None
    phrase = review["confirmation_target"]
    description = review.get("impact") or tr("The original Hetzner request may have taken effect or incurred charges.")
    if observations := _review_observations(review):
        description = "\n".join([description, *observations])
    if observed_ids := (review.get("evidence") or {}).get("observed_ids"):
        joined_ids = trc("between items of a list", ", ").join(map(str, observed_ids))
        description = "\n".join([description, tr("Observed provider IDs: {ids}", ids=joined_ids)])
    def close_in_demo() -> Content:
        if getattr(screen.app, "demo_mode", False):
            dialog.dismiss_when_shown(False)
            return literal(tr("Acknowledgement is unavailable in demo mode."))
        return literal(description)

    dialog = ConfirmActionScreen(
        title=tr("Acknowledge unknown outcome"),
        description=literal(description),
        consequences=[
            tr("Record the acknowledgement and release the local submission hold."),
            tr("Keep the provider outcome marked unknown."),
            tr("Require a separate review before any later submission."),
        ],
        confirm_text=phrase,
        action_label=tr("Acknowledge"),
        severity="warning",
        description_on_demo_toggle=close_in_demo,
    )
    confirmed = await screen.app.push_screen_wait(dialog)
    if not confirmed or not can_acknowledge():
        return None
    return await service.acknowledge_cloud_recovery(
        operation, target, marker=marker, review=review, confirmation=phrase, surface="tui",
    )


def _release_description(review: dict[str, Any]) -> str:
    release = review.get("release") or {}
    submitted = release.get("submitted_around")
    ids = release.get("provider_ids") or {}
    operation, name = release.get("operation"), release.get("name")
    target_line = (
        tr("Operation: {operation} · Server: {name}", operation=operation, name=name)
        if release_target_label(release) == "Server"  # not-ui: compared value
        else tr("Operation: {operation} · Name: {name}", operation=operation, name=name)
    )
    lines = [
        review.get("notice") or tr("The current token can't check the outcome of this submission."),
        target_line,
        tr("Submitted around {time}", time=submitted) if submitted else tr("Submission time was not recorded."),
        tr("Saved provider IDs: {ids}", ids=format_provider_ids(ids))
        if ids else tr("No provider IDs were saved from the original reply."),
        tr("Check the Hetzner Console first:"),
        *release.get("checklist", []),
        review.get("impact") or "",
    ]
    return "\n".join(single_line_text(str(line)) for line in lines if line)


async def release_cloud_receipt(
    screen: Screen, service: HetznerService, operation: str, target: int | str, marker: str,
    is_current: Callable[[], bool],
) -> dict[str, Any] | None:
    def can_release() -> bool:
        return is_current() and not getattr(screen.app, "demo_mode", False)

    if not can_release():
        return None
    review = await service.prepare_cloud_recovery_release(operation, target, marker=marker)
    if not can_release():
        return None
    phrase = review["confirmation_target"]
    description = _release_description(review)

    def close_in_demo() -> Content:
        if getattr(screen.app, "demo_mode", False):
            dialog.dismiss_when_shown(False)
            return literal(tr("Release is unavailable in demo mode."))
        return literal(description)

    dialog = ConfirmActionScreen(
        title=tr("Release unverified hold"),
        description=literal(description),
        consequences=[
            tr("Record the hold as released without provider evidence."),
            tr("Keep the provider outcome marked unknown."),
            tr("Require a fresh quote and a typed confirmation before any repeat."),
        ],
        confirm_text=phrase,
        action_label=tr("Release"),
        severity="warning",
        description_on_demo_toggle=close_in_demo,
    )
    confirmed = await screen.app.push_screen_wait(dialog)
    if not confirmed or not can_release():
        return None
    return await service.release_cloud_recovery(
        operation, target, marker=marker, review=review, confirmation=phrase, surface="tui",
    )
