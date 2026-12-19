"""Placement group request and receipt handling shared by local entry points."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from servonaut.utils.hetzner_recovery_acknowledgement import RELEASE_DISPOSITION

if TYPE_CHECKING:
    from servonaut.services.hetzner_service import HetznerPlacementCreateIncomplete, HetznerService


async def prepare_placement_request(
    service: HetznerService, operation: str, supplied: dict[str, Any],
) -> dict[str, Any]:
    """Resolve the selected server in the project before binding the review to its ID."""
    arguments = dict(supplied)
    if "server" in arguments:
        selector = arguments.pop("server")
        if isinstance(selector, str) and selector.isascii() and selector.isdecimal():
            selector = int(selector)
        server = await service.get_placement_group_server(selector)
        arguments["server_id"] = server["id"]
    return await service.prepare_placement_group_action(operation, **arguments)


def placement_receipt_project(receipt: object, selected: str | None) -> str:
    """Use the account from the receipt and let the service verify its provenance."""
    if not isinstance(receipt, dict):
        raise ValueError("Supply a placement group action receipt as a JSON object.")
    account = receipt.get("account")
    if not isinstance(account, str) or not account.strip():
        raise ValueError("The placement group action receipt must include its project account.")
    if selected is not None and selected.casefold() != account.casefold():
        raise ValueError("The account must match the project in the placement group action receipt.")
    verification = receipt.get("verification")
    if not isinstance(verification, str) or not verification.strip():
        raise ValueError("Use the complete placement group action receipt, including its verification field.")
    return account


def placement_action_receipt(account: str, receipt: dict[str, Any]) -> dict[str, Any]:
    result = {**receipt, "account": account}
    if result.get("status") in {"pending", "unknown"}:
        result.setdefault(
            "next_step", "Save this receipt and check status in the same project before submitting again.",
        )
    elif result.get("resolution") == "provider_state":
        result["next_step"] = "The current state matches the review. Hetzner did not confirm the original action."
    return result


def grouped_server_review(summary: dict[str, Any], wait_until_running: bool) -> dict[str, Any]:
    group = summary["placement_group"]
    return {
        **summary,
        "operation": "create_server",
        "target": f"server/{summary['name']}/placement-group/{group['id']}",
        "wait_until_running": wait_until_running,
        "billing": "Billing starts once the server exists and continues until it is deleted.",
    }


def incomplete_grouped_server_receipt(
    account: str, name: str, error: HetznerPlacementCreateIncomplete,
) -> dict[str, Any]:
    receipt = grouped_server_recovery_receipt(account, name, {
        "status": error.status, "group_id": error.group_id,
        "server_id": error.server_id, "action_id": error.action_id, "error": str(error),
        "marker": error.marker, "name": error.name or name,
    })
    tracked = getattr(error, "cleanup_tracked", None)
    if tracked is not None:
        receipt.update(owned_by_servonaut=tracked, disposable=tracked)
        if not tracked:
            receipt["cleanup_notice"] = "Creation receipt could not be verified. Review this server individually."
    return receipt


def grouped_server_recovery_receipt(
    account: str, name: str, result: dict[str, Any],
) -> dict[str, Any]:
    original_name = result.get("name") or name
    target = f"{account}/server/{original_name}"
    if result.get("group_id") is not None:
        target += f"/placement-group/{result['group_id']}"
    receipt = {**result, "account": account, "server_name": original_name, "target": target}
    if receipt.get("disposition") or (
        receipt.get("next_step")
        and (receipt.get("operator_disposition") or {}).get("disposition") == RELEASE_DISPOSITION
    ):
        pass  # A released hold already carries its own next step.
    elif (receipt.get("operator_disposition") or {}).get("fence_active") is False:
        receipt["next_step"] = "Provider outcome remains unknown. Review any new launch separately."
    elif receipt["status"] in {"pending", "partial", "unknown"}:
        receipt["next_step"] = (
            "Use placement-groups launch-status or hetzner_get_grouped_server_create_status "
            "with the original server name in this project. Check the project's server inventory "
            "and activity if the outcome remains unresolved."
        )
    return receipt
