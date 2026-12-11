"""Network action data shared by the local CLI and MCP entry points."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from servonaut.services.hetzner_service import HetznerService


async def prepare_network_request(
    service: HetznerService, operation: str, supplied: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Resolve a server selector in the chosen project and keep its immutable ID."""
    arguments = dict(supplied)
    if operation == "attach" and arguments.get("ip") is not None and arguments.get("ip_range") is not None:
        raise ValueError("Specify either a private IP address or a subnet for automatic assignment.")
    if "server" in arguments:
        selector = arguments.pop("server")
        if isinstance(selector, str) and selector.isascii() and selector.isdecimal():
            selector = int(selector)
        server = await service.get_network_server(selector)
        arguments["server_id"] = server["id"]
    preview = await service.prepare_network_action(operation, **arguments)
    return preview, arguments


def network_receipt_project(receipt: object, selected: str | None) -> str:
    """Select a connection for the service to verify the original receipt against."""
    if not isinstance(receipt, dict):
        raise ValueError("Supply a network action receipt as a JSON object.")
    account = receipt.get("account")
    if not isinstance(account, str) or not account.strip():
        raise ValueError("The network action receipt must include its project account.")
    if selected is not None and selected.casefold() != account.casefold():
        raise ValueError("The account must match the project in the network action receipt.")
    verification = receipt.get("verification")
    if not isinstance(verification, str) or not verification.strip():
        raise ValueError("Use the complete network action receipt, including its verification field.")
    return account


def network_action_receipt(account: str, receipt: dict[str, Any]) -> dict[str, Any]:
    result = {**receipt, "account": account}
    if result.get("status") in {"pending", "unknown"}:
        result.setdefault(
            "next_step", "Save this receipt and check status in the same project before submitting again.",
        )
    return result
