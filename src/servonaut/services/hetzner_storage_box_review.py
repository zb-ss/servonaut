"""Normalize Storage Box requests and recheck their reviewed consequences."""

from __future__ import annotations

import re
import string
from datetime import datetime
from decimal import Decimal, DecimalException
from typing import Any

from servonaut.services.hetzner_storage_box_api import (
    BOX_ACCESS_FIELDS, SUBACCOUNT_ACCESS_FIELDS, StorageBoxAPI, box_view,
    provider_id, snapshot_view, subaccount_view, type_view,
)

BOXES = "/storage_boxes"
TYPES = "/storage_box_types"
PASSWORD_OPERATIONS = frozenset({"create", "password_reset", "subaccount_create", "subaccount_password_reset"})
_PASSWORD_SPECIAL = frozenset("^°!§$%/()=?+#-.,;:~*@{}_&")
_PASSWORD_LETTERS = frozenset(string.ascii_letters + "ÄÖÜäöüß")
_PASSWORD_DIGITS = frozenset(string.digits)
OPERATIONS: dict[str, tuple[set[str], set[str]]] = {
    "create": ({"name", "type_id", "location"}, {"access_settings"}),
    "resize": ({"box_id", "type_id"}, set()),
    "protect": ({"box_id", "delete"}, set()),
    "delete": ({"box_id"}, set()),
    "access": ({"box_id", "access_settings"}, set()),
    "password_reset": ({"box_id"}, set()),
    "snapshot_create": ({"box_id"}, {"description"}),
    "snapshot_delete": ({"box_id", "snapshot_id"}, set()),
    "snapshot_rollback": ({"box_id", "snapshot_id"}, set()),
    "snapshot_schedule": ({"box_id", "schedule"}, set()),
    "subaccount_create": ({"box_id", "home_directory"}, {"name", "description", "access_settings"}),
    "subaccount_edit": ({"box_id", "subaccount_id"}, {"name", "description"}),
    "subaccount_delete": ({"box_id", "subaccount_id"}, set()),
    "subaccount_access": ({"box_id", "subaccount_id", "access_settings"}, set()),
    "subaccount_home": ({"box_id", "subaccount_id", "home_directory"}, set()),
    "subaccount_password_reset": ({"box_id", "subaccount_id"}, set()),
}


def box_arguments(operation: str, supplied: dict) -> dict:
    if not isinstance(operation, str) or operation not in OPERATIONS:
        raise ValueError("Choose a supported Storage Box operation.")
    required, optional = OPERATIONS[operation]
    if not required <= supplied.keys() <= required | optional:
        raise ValueError("Supply the arguments for the selected Storage Box operation.")
    args = dict(supplied)
    for key in args.keys() & {"box_id", "type_id", "snapshot_id", "subaccount_id"}:
        provider_id(args[key])
    if "name" in args:
        limit = 253 if operation == "create" else 50
        if not _text_input(args["name"], limit):
            raise ValueError("Enter a valid Storage Box or subaccount name.")
    if "description" in args and not _text_input(args["description"], 255, empty=True):
        raise ValueError("Enter a valid description.")
    if "location" in args and (
        not isinstance(args["location"], str) or not re.fullmatch(r"[a-z0-9-]{1,32}", args["location"])
    ):
        raise ValueError("Choose a valid Hetzner location.")
    if "home_directory" in args:
        home = args["home_directory"]
        if not isinstance(home, str) or not re.fullmatch(r"[a-zA-Z0-9 ./_-]{1,999}", home) or ".." in home.split("/"):
            raise ValueError("Enter a directory inside this Storage Box.")
    if "delete" in args and type(args["delete"]) is not bool:
        raise ValueError("Specify whether deletion protection should be enabled.")
    if "access_settings" in args:
        settings = args["access_settings"]
        fields = SUBACCOUNT_ACCESS_FIELDS if operation.startswith("subaccount_") else BOX_ACCESS_FIELDS
        if not isinstance(settings, dict) or not settings or not settings.keys() <= fields or any(
            type(value) is not bool for value in settings.values()
        ):
            raise ValueError("Select valid access settings and their enabled or disabled state.")
    if operation == "subaccount_edit" and not args.keys() & {"name", "description"}:
        raise ValueError("Enter a subaccount name or description to change.")
    if operation == "snapshot_schedule" and args["schedule"] is not None:
        args["schedule"] = _schedule(args["schedule"])
    return args


def _text_input(value: Any, maximum: int, *, empty: bool = False) -> bool:
    return isinstance(value, str) and len(value) <= maximum and (empty or bool(value.strip())) and all(
        character.isprintable() for character in value
    )


def _schedule(value: Any) -> dict:
    bounds = {"max_snapshots": (1, None), "minute": (0, 59), "hour": (0, 23),
              "day_of_week": (1, 7), "day_of_month": (1, 31)}
    if not isinstance(value, dict) or not {"max_snapshots", "minute", "hour"} <= value.keys() <= bounds.keys():
        raise ValueError("Supply a retention count, hour and minute for the UTC snapshot schedule.")
    for key, count in value.items():
        low, high = bounds[key]
        if count is None and key in {"day_of_week", "day_of_month"}:
            continue
        if type(count) is not int or count < low or (high is not None and count > high):
            raise ValueError("The snapshot schedule contains an invalid time or retention count.")
    return {key: value.get(key) for key in bounds}


def check_password(operation: str, password: str | None) -> None:
    if operation not in PASSWORD_OPERATIONS:
        if password is not None:
            raise ValueError("This operation does not use a password.")
        return
    if (
        not isinstance(password, str) or not 12 <= len(password) <= 128
        or not set(password) <= _PASSWORD_LETTERS | _PASSWORD_DIGITS | _PASSWORD_SPECIAL
        or not (set(password) & _PASSWORD_SPECIAL and set(password) & _PASSWORD_DIGITS)
        or not any(character.isupper() for character in password)
        or not any(character.islower() for character in password)
    ):
        raise ValueError(
            "Use a local password of 12 to 128 characters with uppercase and lowercase letters, "
            "a number, and a permitted special character."
        )


def box_target(operation: str, args: dict) -> str:
    return args["name"] if operation == "create" else str(args["box_id"])


def box_path(box_id: int) -> str:
    return f"{BOXES}/{provider_id(box_id)}"


def snapshots(api: StorageBoxAPI, box_id: int) -> list[dict]:
    return [snapshot_view(row, box_id) for row in api.list(f"{box_path(box_id)}/snapshots", "snapshots")]


def subaccounts(api: StorageBoxAPI, box_id: int) -> list[dict]:
    return [subaccount_view(row, box_id) for row in api.list(f"{box_path(box_id)}/subaccounts", "subaccounts")]


def read_review(api: StorageBoxAPI, operation: str, args: dict) -> dict:
    review = {
        "operation": operation, "target": box_target(operation, args), "arguments": args,
        "box": None, "snapshot": None, "subaccount": None, "pricing": None, "impact": None,
        "requires_password": operation in PASSWORD_OPERATIONS,
    }
    if operation == "create":
        if any(row.get("name") == args["name"] for row in api.list(BOXES, "storage_boxes", name=args["name"])):
            raise ValueError("A Storage Box with this name already exists in the selected project.")
        model = type_view(api.resource(TYPES, "storage_box_type", args["type_id"]))
        review["pricing"] = _quote(model, args["location"])
        return review

    box_id = args["box_id"]
    raw_box = api.resource(BOXES, "storage_box", box_id)
    box = box_view(raw_box)
    review["box"] = box
    if box["status"] != "active":
        raise ValueError("The Storage Box must be active before changing it.")
    if "snapshot_id" in args:
        review["snapshot"] = snapshot_view(api.resource(
            f"{box_path(box_id)}/snapshots", "snapshot", args["snapshot_id"], box_id=box_id,
        ), box_id)
    if "subaccount_id" in args:
        review["subaccount"] = subaccount_view(api.resource(
            f"{box_path(box_id)}/subaccounts", "subaccount", args["subaccount_id"], box_id=box_id,
        ), box_id)
    if operation == "resize":
        review["pricing"] = _resize_quote(api, box, args["type_id"], type_view(raw_box["storage_box_type"]))
    else:
        _review_specific_change(api, review, operation, args, box)
    return review


def _review_specific_change(api: StorageBoxAPI, review: dict, operation: str, args: dict, box: dict) -> None:
    box_id = box["id"]
    if operation == "delete":
        if box["delete_protected"] is not False:
            raise ValueError("Disable Storage Box deletion protection before deleting it.")
        review["impact"] = {
            "data": "Deleting this Storage Box removes its files, snapshots and subaccounts.",
            "snapshots": snapshots(api, box_id), "subaccounts": subaccounts(api, box_id),
        }
    elif operation == "snapshot_rollback":
        review["impact"] = _rollback_impact(review["snapshot"], snapshots(api, box_id))
    elif operation == "snapshot_create":
        limit = box["snapshot_limit"]
        if limit is not None and sum(row["is_automatic"] is False for row in snapshots(api, box_id)) >= limit:
            raise ValueError("The Storage Box has reached its manual snapshot limit.")
    elif operation == "snapshot_schedule":
        plan = args["schedule"]
        limit = box["automatic_snapshot_limit"]
        if plan is not None and limit is not None and plan["max_snapshots"] > limit:
            raise ValueError("The retention count exceeds this Storage Box type's automatic snapshot limit.")
        review["impact"] = {
            "previous_schedule": box["snapshot_plan"],
            "retention": "Older automatic snapshots are removed when the retention limit is exceeded.",
        }
    elif operation == "subaccount_create":
        limit = box["subaccounts_limit"]
        if limit is not None and len(subaccounts(api, box_id)) >= limit:
            raise ValueError("The Storage Box has reached its subaccount limit.")


def require_box_price(review: dict) -> None:
    if review["operation"] in {"create", "resize"} and (review.get("pricing") or {}).get("price_status") != "known":
        raise ValueError("Hetzner did not provide a verifiable regional monthly price. Refresh pricing and request a new review.")


def _monthly_gross(rates: dict | None) -> str | None:
    return ((rates or {}).get("price_monthly") or {}).get("gross")


def _quote(model: dict, location: str) -> dict:
    matches = [row for row in model["prices"] if row["location"] == location]
    if not model["name"] or model["capacity_bytes"] is None:
        raise ValueError("Hetzner did not report this Storage Box type's capacity.")
    rates = matches[0] if len(matches) == 1 else None
    return {
        "type_id": model["id"], "type": model["name"], "location": location,
        "capacity_bytes": model["capacity_bytes"], "currency": None,
        "currency_basis": "project_account", "rates": rates,
        "price_status": "known" if _monthly_gross(rates) is not None else "unknown",
    }


def _resize_quote(api: StorageBoxAPI, box: dict, type_id: int, current_type: dict) -> dict:
    if type_id == box["type_id"]:
        raise ValueError("The Storage Box already uses this type.")
    model = type_view(api.resource(TYPES, "storage_box_type", type_id))
    if box["capacity_bytes"] is None or model["capacity_bytes"] is None or not box["location"]:
        raise ValueError("Hetzner did not report verifiable Storage Box capacity or location.")
    if model["capacity_bytes"] < box["capacity_bytes"] and (
        box["used_bytes"] is None or model["capacity_bytes"] < box["used_bytes"]
    ):
        raise ValueError("The smaller Storage Box cannot hold the current disk usage.")
    quote = _quote(model, box["location"])
    current = [rate for rate in current_type["prices"] if rate["location"] == box["location"]]
    quote["current_rates"] = current[0] if len(current) == 1 else None
    old_gross, new_gross = _monthly_gross(quote["current_rates"]), _monthly_gross(quote["rates"])
    quote["monthly_gross_change"] = None
    if new_gross is not None and old_gross is not None:
        try:
            quote["monthly_gross_change"] = str(Decimal(new_gross) - Decimal(old_gross))
        except DecimalException:
            pass  # The new billed amount can be known independently of the change.
    return quote


def _snapshot_time(row: dict) -> datetime:
    raw = row["created"]
    if not isinstance(raw, str):
        raise ValueError("Hetzner did not report when each Storage Box snapshot was created.")
    try:
        created = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        raise ValueError("Hetzner returned an invalid Storage Box snapshot date.") from None
    if created.tzinfo is None:
        raise ValueError("Hetzner did not report the snapshot timezone.")
    return created


def _rollback_impact(snapshot: dict, rows: list[dict]) -> dict:
    if snapshot not in rows or not snapshot["name"]:
        raise ValueError("The selected snapshot changed during review. Refresh and retry.")
    chosen = _snapshot_time(snapshot)
    newer = []
    for row in rows:
        if row["id"] == snapshot["id"]:
            continue
        created = _snapshot_time(row)
        if created == chosen:
            raise ValueError("Hetzner did not provide a verifiable order for these snapshots.")
        if created > chosen:
            newer.append(row)
    return {
        "newer_snapshots": sorted(newer, key=_snapshot_time),
        "data": "All files and changes written after the selected snapshot will be permanently discarded.",
    }
