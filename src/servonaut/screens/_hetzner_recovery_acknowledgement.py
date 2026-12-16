"""Typed local confirmation for an unresolved Hetzner Cloud receipt."""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from servonaut.screens.confirm_action import ConfirmActionScreen
from servonaut.utils.markup import literal, single_line_text

if TYPE_CHECKING:
    from textual.content import Content
    from textual.screen import Screen

    from servonaut.services.hetzner_service import HetznerService


def _review_observations(review: dict[str, Any]) -> list[str]:
    overview = review.get("overview") or {}
    labels = {
        "placement_group": "Reviewed placement group", "rebuild_source_image": "Rebuild source image",
        "source_server": "Snapshot source server", "rebuild_target": "Rebuild target server",
        "recorded_server": "Recorded server", "recorded_image": "Recorded snapshot",
        "recorded_action": "Recorded provider action",
    }
    lines = []
    for key, label in labels.items():
        if detail := overview.get(key):
            if detail.get("observation") == "not_found":
                finding = "Hetzner did not return this resource"
            elif key == "recorded_server" and "placement_group_id" in detail:
                group_id = detail["placement_group_id"]
                finding = f"currently in placement group {group_id}" if group_id is not None else "currently outside a placement group"
                if detail.get("marker_matches") is False:
                    finding += ", and the current recovery marker differs"
            else:
                finding = detail.get("status", "verified")
            lines.append(f"{label} ID {detail['id']}: {finding}")
    for resource in overview.get("observed_resources", []):
        if resource.get("name"):
            lines.append(f"Observed server ID {resource['id']}: {resource['name']}")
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
    description = review.get("impact") or "The original Hetzner request may have taken effect or incurred charges."
    if observations := _review_observations(review):
        description = "\n".join([description, *observations])
    if observed_ids := (review.get("evidence") or {}).get("observed_ids"):
        description += "\nObserved provider IDs: " + ", ".join(map(str, observed_ids))
    def close_in_demo() -> Content:
        if getattr(screen.app, "demo_mode", False):
            dialog.dismiss(False)
            return literal("Acknowledgement is unavailable in demo mode.")
        return literal(description)

    dialog = ConfirmActionScreen(
        title="Acknowledge unknown outcome",
        description=literal(description),
        consequences=[
            "Record the acknowledgement and release the local submission hold.",
            "Keep the provider outcome marked unknown.",
            "Require a separate review before any later submission.",
        ],
        confirm_text=phrase,
        action_label="Acknowledge",
        severity="warning",
        description_on_demo_toggle=close_in_demo,
    )
    confirmed = await screen.app.push_screen_wait(dialog)
    if not confirmed or not can_acknowledge():
        return None
    return await service.acknowledge_cloud_recovery(
        operation, target, marker=marker, review=review, confirmation=phrase, surface="tui",
    )
