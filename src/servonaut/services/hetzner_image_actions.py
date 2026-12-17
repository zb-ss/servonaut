"""Prepare an image write with the project and arguments fixed for confirmation."""
from __future__ import annotations

from collections.abc import Awaitable, Callable
from copy import deepcopy
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from functools import partial
from typing import TYPE_CHECKING, Any

from servonaut.utils.hetzner_recovery_acknowledgement import RELEASE_DISPOSITION

if TYPE_CHECKING:
    from servonaut.services.hetzner_service import HetznerService


@dataclass(frozen=True)
class PreparedImageAction:
    preview: dict[str, Any]
    submit: Callable[[], Awaitable[dict[str, Any]]]

    @property
    def target(self) -> str:
        return self.preview["target"]


def validate_positive_id(value: object, field: str = "ID") -> None:
    if type(value) is not int or value < 1:
        raise ValueError(f"{field} must be a positive integer.")


def validate_reconciliation(
    *, action_id: int | None, image_id: int | None, marker: str | None,
    server_id: int | None = None,
) -> None:
    """Validate optional identifiers before a fetch or local target lookup."""
    for label, value in (("Action ID", action_id), ("Image ID", image_id), ("Server ID", server_id)):
        if value is not None:
            validate_positive_id(value, label)
    if marker is not None and (not isinstance(marker, str) or not marker.strip()):
        raise ValueError("Marker must be a non-empty string.")


async def prepare_image_action(
    service: HetznerService, account: str, operation: str, arguments: dict[str, Any],
    *, marker: str | None = None,
) -> PreparedImageAction:
    """Resolve the target and quote before allowing the selected write."""
    if operation == "create":
        return await _prepare_snapshot(service, account, **arguments, marker=marker)
    if operation == "rebuild":
        return await _prepare_rebuild(service, account, **arguments, marker=marker)
    image_id = arguments["image_id"]
    validate_positive_id(image_id, "Image ID")
    image = await service.get_server_image(image_id)
    if image.get("status") != "available":
        raise ValueError("The image must be available.")
    if operation == "clone":
        return await _prepare_clone(service, account, image, **arguments, marker=marker)
    return await _prepare_image_change(service, account, operation, image, arguments)


async def _prepare_rebuild(
    service: HetznerService, account: str, server_id: int, image_id: int, *,
    marker: str | None = None,
) -> PreparedImageAction:
    validate_positive_id(server_id, "Server ID")
    validate_positive_id(image_id, "Image ID")
    review = await service.prepare_server_rebuild(server_id, image_id, marker=marker)
    return PreparedImageAction(
        {
            **review,
            "operation": "Rebuild server",
            "account": account,
            "target": f"{account}/server/{server_id}/rebuild/{account}/image/{image_id}",
            "impact": [
                "Hetzner powers off the server and replaces its primary disk. Current disk data will be lost.",
                "The image only restores the server disk. Attached volume data stays outside the restore; check mounts afterward.",
            ],
        },
        partial(service.rebuild_from_image, server_id, image_id, marker=review["marker"]),
    )


async def _prepare_snapshot(
    service: HetznerService, account: str, server_id: int, description: str,
    labels: dict[str, str] | None = None, *, marker: str | None = None,
) -> PreparedImageAction:
    validate_positive_id(server_id, "Server ID")
    if not isinstance(description, str) or not description.strip():
        raise ValueError("Enter a snapshot description.")
    server = await service.get_snapshot_source(server_id)
    price = await _snapshot_quote(service)
    marker = await service.prepare_image_recovery("create", server_id=server_id, marker=marker)
    warning = await _previous_outcome_warning(service, "snapshot", server_id)
    submit = partial(service.create_snapshot, server_id, description, labels=labels, marker=marker)
    if warning:
        submit = _bind_repeat_quote(
            submit, partial(_snapshot_quote, service), price, ("monthly_price_per_gb_gross",),
        )
    return PreparedImageAction(
        {
            "operation": "Create snapshot",
            "account": account,
            "target": f"{account}/server/{server_id}",
            "server_name": server.get("name"),
            "description": description,
            "labels": labels,
            "billing": "Snapshot storage is billed by size. Attached volumes are excluded.",
            "price": price,
            "marker": marker,
            **({"previous_outcome_warning": warning} if warning else {}),
        },
        submit,
    )


async def _prepare_clone(
    service: HetznerService, account: str, image: dict[str, Any], image_id: int, name: str,
    *, server_type: str | None = None, location: str | None = None,
    ssh_keys: list[str] | None = None, allow_no_ssh_keys: bool = False, marker: str | None = None,
) -> PreparedImageAction:
    if not isinstance(name, str) or not name.strip() or "/" in name:
        raise ValueError("Enter a server name.")
    default_type, default_location = service.image_clone_defaults()
    server_type = server_type or default_type
    location = location or default_location
    if not server_type or not location:
        raise ValueError("A server type and location are required to launch from an image.")
    if type(allow_no_ssh_keys) is not bool:
        raise ValueError("Allow no SSH keys must be true or false.")
    keys = await service.get_clone_ssh_keys(ssh_keys)
    key_ids = [key["id"] for key in keys]
    quote = partial(_read_image_quote, partial(service.get_clone_price, server_type, location))
    price = await quote()
    marker = await service.prepare_image_recovery(
        "clone", image_id=image_id, name=name, marker=marker,
    )
    warning = await _previous_outcome_warning(service, "clone", name)
    preview = {
        "operation": f"Launch server from {image['type']}",
        "account": account,
        "target": f"{account}/image/{image_id}/clone/{name}",
        "image": _image_summary(image),
        "server_name": name,
        "server_type": server_type,
        "location": location,
        "ssh_keys": [key["name"] for key in keys],
        "ssh_key_ids": key_ids,
        "allow_no_ssh_keys": allow_no_ssh_keys,
        "billing": "Server billing starts on creation. Attached volumes are excluded.",
        "price": price,
        "pricing_summary": clone_price_lines(price),
        "marker": marker,
        **({"previous_outcome_warning": warning} if warning else {}),
    }
    submit = partial(
        service.clone_from_snapshot, image_id, name, server_type=server_type,
        location=location, ssh_keys=key_ids, allow_no_ssh_keys=allow_no_ssh_keys,
        marker=marker,
    )
    if warning:
        submit = _bind_repeat_quote(
            submit, quote, price, ("monthly_price_gross", "primary_ipv4_monthly_price_gross"),
        )
    return PreparedImageAction(preview, submit)


def _bind_repeat_quote(
    submit: Callable[[], Awaitable[dict[str, Any]]],
    quote: Callable[[], Awaitable[dict[str, Any] | None]],
    price: dict[str, Any] | None, required_rates: tuple[str, ...],
) -> Callable[[], Awaitable[dict[str, Any]]]:
    if not _complete_monthly_quote(price, required_rates):
        raise ValueError("A current monthly price is required for this repeat operation.")
    reviewed_price = deepcopy(price)

    async def recheck_price() -> dict[str, Any]:
        if await quote() != reviewed_price:
            raise ValueError("The current price changed or is unavailable. Review the operation again.")
        return await submit()

    return recheck_price


def _complete_monthly_quote(price: dict[str, Any] | None, rates: tuple[str, ...]) -> bool:
    if not isinstance(price, dict) or not isinstance(price.get("currency"), str) or not price["currency"].strip():
        return False
    try:
        amounts = [Decimal(str(price.get(rate))) for rate in rates]
    except InvalidOperation:
        return False
    return all(amount.is_finite() and amount >= 0 for amount in amounts)


async def _previous_outcome_warning(service: HetznerService, operation: str, target: int | str) -> str | None:
    lookup = getattr(service, "cloud_recovery_repeat_warning", None)
    return await lookup(operation, target) if callable(lookup) else None


def clone_price_lines(quote: dict[str, Any] | None) -> list[str]:
    """Describe quoted compute and public IPv4 rates independently."""
    price = quote or {}
    currency = price.get("currency")

    def rate_summary(prefix: str) -> str:
        hourly = price.get(f"{prefix}hourly_price_gross")
        monthly = price.get(f"{prefix}monthly_price_gross")
        hourly_label = f"{hourly} {currency}/hour" if hourly and currency else "hourly price unknown"
        monthly_label = f"{monthly} {currency}/month" if monthly and currency else "monthly price unknown"
        return f"{hourly_label}, {monthly_label}"

    return [
        f"Compute only (gross): {rate_summary('')}",
        f"Primary IPv4 (billed separately, gross): {rate_summary('primary_ipv4_')}",
    ]


async def _prepare_image_change(
    service: HetznerService, account: str, operation: str,
    image: dict[str, Any], arguments: dict[str, Any],
) -> PreparedImageAction:
    labels = {
        "update": "Edit image description and labels",
        "protect": "Change image deletion protection",
        "delete": "Permanently delete image",
        "convert": "Convert backup to a separately billed snapshot",
    }
    methods = {
        "update": service.update_server_image,
        "protect": service.set_server_image_protection,
        "delete": service.delete_server_image,
        "convert": service.convert_backup_to_snapshot,
    }
    changes = {key: value for key, value in arguments.items() if key != "image_id"}
    if operation == "update" and all(value is None for value in changes.values()):
        raise ValueError("Provide a description or replacement labels.")
    if operation == "delete" and image.get("delete_protected"):
        raise ValueError("The image is protected against deletion.")
    if operation == "protect" and type(changes["delete"]) is not bool:
        raise ValueError("Deletion protection must be true or false.")
    if operation == "protect" and image.get("type") != "snapshot":
        raise ValueError("Deletion protection is available for snapshots.")
    if operation == "convert" and image.get("type") != "backup":
        raise ValueError("Select a backup to convert into a snapshot.")
    preview = {
        "operation": labels[operation],
        "account": account,
        "target": f"{account}/image/{arguments['image_id']}",
        "image": _image_summary(image),
        "changes": changes,
    }
    if operation == "convert":
        preview["billing"] = "Converted backup storage is billed as snapshot storage."
        price = await _snapshot_quote(service)
        preview["price"] = price
        preview["estimated_monthly_price_gross"] = _estimated_storage_charge(image, price)
    return PreparedImageAction(preview, partial(methods[operation], **arguments))


def _estimated_storage_charge(
    image: dict[str, Any], price: dict[str, Any] | None,
) -> str | None:
    size = image.get("image_size")
    rate = price.get("monthly_price_per_gb_gross") if price else None
    if size is None or rate is None:
        return None
    try:
        stored_gb = Decimal(str(size))
        per_gb = Decimal(str(rate))
        if any(not value.is_finite() or value < 0 for value in (stored_gb, per_gb)):
            return None
    except InvalidOperation:
        return None
    return format((stored_gb * per_gb).normalize(), "f")


def _image_summary(image: dict[str, Any]) -> dict[str, Any]:
    return {
        key: image.get(key) for key in (
            "id", "type", "description", "labels", "architecture", "status",
            "image_size", "delete_protected",
        )
    }


async def _snapshot_quote(service: HetznerService) -> dict[str, Any] | None:
    return await _read_image_quote(service.get_snapshot_price)


async def _read_image_quote(quote: Callable[[], Awaitable[dict[str, Any] | None]]) -> dict[str, Any] | None:
    try:
        return await quote()
    except Exception:
        return None


def image_action_receipt(account: str, receipt: dict[str, Any]) -> dict[str, Any]:
    """Include project identity and recovery advice in CLI and local MCP receipts."""
    result = {**receipt, "account": account}
    if result.get("next_step") and RELEASE_DISPOSITION in (
        result.get("disposition"), (result.get("operator_disposition") or {}).get("disposition"),
    ):
        pass  # A released hold already carries its own next step.
    elif (result.get("operator_disposition") or {}).get("fence_active") is False:
        result["next_step"] = "Provider outcome remains unknown. Review any new operation separately."
    elif result.get("status") in {"pending", "unknown"} and not result.get("next_step"):
        if any(result.get(field) for field in ("action_id", "marker", "server_id", "name")):
            result["next_step"] = (
                "Use the status command or tool in the same project with the target and any "
                "available receipt IDs or marker before attempting any new submission."
            )
            if result["status"] == "unknown" and result.get("marker"):
                result["next_step"] += (
                    " If the status stays unknown, check activity in the original Hetzner project."
                )
        else:
            result["next_step"] = (
                "Inspect the image in this project to reconcile its current state "
                "before attempting any new submission."
            )
    return result
