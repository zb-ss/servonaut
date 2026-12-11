"""Complete previews and single documented writes for Console DNS."""
from __future__ import annotations

from typing import Any

from servonaut.services.hetzner_dns_api import (
    DNSConnection,
    DNSRequestError,
    canonical_dns_json,
    dns_pages,
    dns_rrset_view,
    read_rrset,
    read_zone,
    rrset_path,
)
from servonaut.services.hetzner_dns_rules import changed_records, sorted_records


def _target(args: dict, zone: dict | None) -> str:
    if zone is None:
        return f"dns/zone/new/{args['name']}"
    target = f"dns/zone/{zone['id']}/{zone['name']}"
    if "record_type" in args:
        target += f"/rrset/{args['name']}/{args['record_type']}"
    return target


def review_dns_action(api: DNSConnection, operation: str, args: dict) -> dict:
    if operation == "create_zone":
        zones = dns_pages(api, "/zones", "zones", name=args["name"])
        if any(zone["name"].lower() == args["name"] for zone in zones):
            raise ValueError("A DNS zone with that name already exists in this project.")
        after = {"name": args["name"], "mode": "primary", "ttl": args["ttl"]}
        return _make_preview(operation, args, None, None, after)
    zone = read_zone(api, args["zone"])
    if zone["mode"] != "primary":
        raise ValueError("Secondary zones are read-only here. Manage records on their primary nameserver.")
    if "record_type" in args:
        return _review_rrset(api, operation, args, zone)
    if operation == "delete_zone":
        if zone["delete_protected"] is not False:
            raise ValueError("Turn off zone deletion protection before deleting this DNS zone.")
        rrsets = dns_pages(api, f"/zones/{zone['id']}/rrsets", "rrsets")
        affected = sorted((dns_rrset_view(row, zone) for row in rrsets), key=canonical_dns_json)
        return {**_make_preview(operation, args, zone, zone, None), "affected_rrsets": affected}
    changes = {"ttl": args["ttl"]} if operation == "set_zone_ttl" else {"delete_protected": args["delete"]}
    return _make_preview(operation, args, zone, zone, {**zone, **changes})


def _review_rrset(api: DNSConnection, operation: str, args: dict, zone: dict) -> dict:
    name, record_type = args["name"], args["record_type"]
    if name == zone["name"] or name.endswith(f".{zone['name']}"):
        raise ValueError("Use a relative DNS name or @ for the zone apex.")
    before = read_rrset(api, zone, name, record_type)
    if operation == "create_rrset":
        if before is not None:
            raise ValueError("That DNS record set already exists.")
        after = {
            "zone_id": zone["id"], "name": name, "record_type": record_type, "records": args["records"],
            "ttl": args["ttl"], "effective_ttl": zone["ttl"] if args["ttl"] is None else args["ttl"],
            "change_protected": False,
        }
    else:
        if before is None:
            raise ValueError("That DNS record set does not exist in the selected zone.")
        if operation != "protect_rrset" and before["change_protected"] is not False:
            raise ValueError("Remove record-set change protection before editing or deleting it.")
        after = _edited_rrset(operation, args, zone, before)
    return _make_preview(operation, args, zone, before, after)


def _edited_rrset(operation: str, args: dict, zone: dict, before: dict) -> dict | None:
    if operation == "delete_rrset":
        return None
    if operation == "protect_rrset":
        return {**before, "change_protected": args["change"]}
    if operation == "set_rrset_ttl":
        ttl = args["ttl"]
        return {**before, "ttl": ttl, "effective_ttl": zone["ttl"] if ttl is None else ttl}
    return {**before, "records": _edit_records(operation, args, before["records"])}


def _edit_records(operation: str, args: dict, before: list[dict]) -> list[dict]:
    if operation == "set_records":
        return args["records"]
    if operation == "add_record":
        return sorted_records([*before, args["record"]])
    target_value = args["old_value"] if operation == "edit_record" else args["value"]
    matches = [record for record in before if record["value"] == target_value]
    if len(matches) != 1:
        raise ValueError("The selected value could not be uniquely identified in the DNS record set.")
    other = [record for record in before if record["value"] != target_value]
    if operation == "edit_record":
        return sorted_records([*other, {**matches[0], **args["record"]}])
    if not other:
        raise ValueError("Removing the final value requires a separate record-set deletion review.")
    return other


def _make_preview(
    operation: str, args: dict, zone: dict | None, before: dict | None, after: dict | None,
) -> dict:
    changes = changed_records((before or {}).get("records", []), (after or {}).get("records", []))
    return {
        "operation": operation, "target": _target(args, zone), "arguments": args, "zone": zone,
        "before": before, "after": after, "changes": changes,
    }


def _record_payload(records: list[dict]) -> list[dict]:
    # Missing comments are represented by omission in ZoneRecord.to_payload.
    return [{key: value for key, value in record.items() if value is not None} for record in records]


def dns_write_request(preview: dict) -> tuple[str, str, dict[str, Any] | None]:
    operation, args = preview["operation"], preview["arguments"]
    if operation == "create_zone":
        body = {"name": args["name"], "mode": "primary"}
        if args["ttl"] is not None:
            body["ttl"] = args["ttl"]
        return "POST", "/zones", body
    zone_id = preview["zone"]["id"]
    path = f"/zones/{zone_id}"
    if "record_type" not in args:
        return _zone_request(operation, path, args)
    if operation == "create_rrset":
        data = {"name": args["name"], "type": args["record_type"], "records": _record_payload(args["records"])}
        if args["ttl"] is not None:
            data["ttl"] = args["ttl"]
        return "POST", f"{path}/rrsets", data
    path = rrset_path(zone_id, args["name"], args["record_type"])
    if operation == "delete_rrset":
        return "DELETE", path, None
    if operation == "protect_rrset":
        return "POST", f"{path}/actions/change_protection", {"change": args["change"]}
    if operation == "set_rrset_ttl":
        return "POST", f"{path}/actions/change_ttl", {"ttl": args["ttl"]}
    if operation == "add_record":
        return "POST", f"{path}/actions/add_records", {"records": _record_payload([args["record"]])}
    if operation == "remove_record":
        return "POST", f"{path}/actions/remove_records", {"records": [{"value": args["value"]}]}
    return "POST", f"{path}/actions/set_records", {"records": _record_payload(preview["after"]["records"])}


def _zone_request(operation: str, path: str, args: dict) -> tuple[str, str, dict | None]:
    if operation == "delete_zone":
        return "DELETE", path, None
    if operation == "set_zone_ttl":
        return "POST", f"{path}/actions/change_ttl", {"ttl": args["ttl"]}
    return "POST", f"{path}/actions/change_protection", {"delete": args["delete"]}


def matches_approved_dns_state(observed: dict | None, receipt: dict) -> bool:
    desired = receipt["expected"]
    if desired is None:
        return observed is None
    if observed is None:
        return False
    operation = receipt["operation"]
    if operation == "create_zone":
        if (observed["name"], observed["mode"]) != (desired["name"], "primary"):
            return False
        return desired["ttl"] is None or observed["ttl"] == desired["ttl"]
    if operation in {"set_zone_ttl", "protect_zone"}:
        key = "ttl" if operation == "set_zone_ttl" else "delete_protected"
        return observed[key] == desired[key]
    return observed == desired


def read_dns_result(api: DNSConnection, receipt: dict) -> tuple[bool, dict | None]:
    zone_id = receipt["zone_id"]
    if zone_id is None:
        return False, None
    try:
        zone = read_zone(api, zone_id)
    except DNSRequestError as exc:
        return exc.resource_missing, None
    if receipt.get("record_type") is None:
        return True, zone
    return True, read_rrset(api, zone, receipt["name"], receipt["record_type"])
