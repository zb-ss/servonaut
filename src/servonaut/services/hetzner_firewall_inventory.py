"""Read firewall inventories and the affected topology within one Hetzner project."""
from __future__ import annotations

from typing import Any

from servonaut.services.hetzner_firewall_rules import (
    firewall_resource,
    firewall_rules,
    positive_id,
    rule_changes,
)


def read_pages(client: Any, resource: str, **filters: Any) -> list[dict]:
    rows: dict[int, dict] = {}
    page = 1
    total: int | None = None
    last: int | None = None
    while True:
        response = client.request(method="GET", url=f"/{resource}", params={"page": page, **filters})
        for row in response[resource]:
            identity = positive_id(row["id"], "Resource")
            if identity in rows:
                raise ValueError("Hetzner returned duplicate resources while listing. Refresh and review again.")
            rows[identity] = row
        pagination = (response.get("meta") or {}).get("pagination")
        if not isinstance(pagination, dict) or pagination.get("page") != page or "next_page" not in pagination:
            raise ValueError("Hetzner returned incomplete pagination. Refresh and review again.")
        total = _page_count(pagination, "total_entries", total)
        last = _page_count(pagination, "last_page", last)
        next_page = pagination["next_page"]
        if next_page is None:
            if (total is not None and total != len(rows)) or (last is not None and last != page and not (last == 0 and not rows)):
                raise ValueError("Hetzner returned incomplete pagination. Refresh and review again.")
            return list(rows.values())
        if type(next_page) is not int or next_page != page + 1 or (last is not None and next_page > last):
            raise ValueError("Hetzner returned invalid pagination. Refresh and review again.")
        page = next_page


def _page_count(pagination: dict, key: str, previous: int | None) -> int | None:
    value = pagination.get(key)
    if value is None:
        return previous
    if type(value) is not int or value < 0 or (previous is not None and previous != value):
        raise ValueError("Hetzner pagination changed. Refresh and review again.")
    return value


def _server_view(server: dict) -> dict:
    name = server["name"]
    if not isinstance(name, str) or not name:
        raise ValueError("Hetzner returned an invalid server name.")
    return {"id": positive_id(server["id"], "Server"), "name": name}


def server_rows(client: Any, **filters: Any) -> list[dict]:
    return sorted(map(_server_view, read_pages(client, "servers", **filters)), key=lambda row: row["id"])


def read_server(client: Any, server_id: int) -> dict:
    row = _server_view(client.request(method="GET", url=f"/servers/{server_id}")["server"])
    if row["id"] != server_id:
        raise ValueError("Hetzner returned a different server than the one requested.")
    return row


def _assignment_view(assignment: dict) -> dict:
    type_name = assignment["type"]
    if type_name == "server":
        server_id = positive_id(assignment["server"]["id"], "Server")
        return {"type": type_name, "server_id": server_id, "effective_server_ids": [server_id]}
    if type_name == "label_selector":
        resource = firewall_resource({"type": type_name, "selector": assignment["label_selector"]["selector"]})
        server_ids = []
        effective_members = assignment.get("applied_to_resources")
        if effective_members is not None and not isinstance(effective_members, list):
            raise ValueError("Hetzner returned an invalid label-selector membership.")
        for effective in effective_members or []:
            if effective["type"] != "server":
                raise ValueError("Hetzner returned an unsupported firewall attachment.")
            server_ids.append(positive_id(effective["server"]["id"], "Server"))
        return {**resource, "effective_server_ids": sorted(set(server_ids))}
    raise ValueError("Hetzner returned an unsupported firewall attachment.")


def assignment_key(resource: dict) -> tuple[str, int | str]:
    return resource["type"], resource["server_id"] if resource["type"] == "server" else resource["selector"]


def _firewall_state(firewall_id: int | None, name: str, rules: list[dict], assignments: list[dict]) -> dict:
    assignments = sorted(assignments, key=assignment_key)
    if len({assignment_key(assignment) for assignment in assignments}) != len(assignments):
        raise ValueError("Hetzner returned duplicated firewall assignments.")
    return {
        "id": firewall_id, "name": name, "rules": rules, "assignments": assignments,
        "effective_server_ids": sorted({sid for assignment in assignments for sid in assignment["effective_server_ids"]}),
        "no_inbound_rules": not any(rule["direction"] == "in" for rule in rules),
    }


def firewall_view(row: dict) -> dict:
    firewall_id = positive_id(row["id"], "Firewall")
    if not isinstance(row["name"], str) or not row["name"]:
        raise ValueError("Hetzner returned an invalid firewall name.")
    result = _firewall_state(
        firewall_id, row["name"], firewall_rules(row["rules"], strict=False),
        list(map(_assignment_view, row["applied_to"])),
    )
    if isinstance(row.get("created"), str) and row["created"]:
        result["created"] = row["created"]
    return result


def read_firewall(client: Any, firewall_id: int) -> dict:
    row = firewall_view(client.request(method="GET", url=f"/firewalls/{firewall_id}")["firewall"])
    if row["id"] != firewall_id:
        raise ValueError("Hetzner returned a different firewall than the one requested.")
    return row


def affected_servers(client: Any, server_ids: set[int]) -> list[dict]:
    if not server_ids:
        return []
    rows = [server for server in server_rows(client) if server["id"] in server_ids]
    if {server["id"] for server in rows} != server_ids:
        raise ValueError("Hetzner no longer lists all affected servers. Refresh and review again.")
    return rows


def _selected_resource(client: Any, resource: dict) -> dict:
    if resource["type"] == "server":
        server_ids = [read_server(client, resource["server_id"])["id"]]
    else:
        server_ids = [server["id"] for server in server_rows(client, label_selector=resource["selector"])]
    return {**resource, "effective_server_ids": server_ids}


def _project_assignments(client: Any, assignments: list[dict]) -> list[dict]:
    return [
        _selected_resource(client, {"type": "label_selector", "selector": assignment["selector"]})
        if assignment["type"] == "label_selector" else assignment
        for assignment in assignments
    ]


def _review_assignment(client: Any, operation: str, before: dict, resource: dict) -> tuple[list[dict], set[int]]:
    key = assignment_key(resource)
    by_key = {assignment_key(item): item for item in before["assignments"]}
    if operation == "apply" and key in by_key:
        raise ValueError("This firewall already has the selected assignment.")
    if operation == "remove" and key not in by_key:
        if resource["type"] == "server" and resource["server_id"] in before["effective_server_ids"]:
            raise ValueError("This server is assigned by a label selector. Review the selector assignment separately.")
        raise ValueError("This firewall does not have the selected assignment.")
    selected = _selected_resource(client, resource)
    touched = set(selected["effective_server_ids"])
    if operation == "apply":
        return [*_project_assignments(client, list(by_key.values())), selected], touched
    touched.update(by_key.pop(key)["effective_server_ids"])
    return _project_assignments(client, list(by_key.values())), touched


def _require_available_name(client: Any, name: str) -> None:
    existing = read_pages(client, "firewalls", name=name)
    if any(item["name"] == name for item in existing):
        raise ValueError("A firewall with that name already exists in this project.")
    if existing:
        raise ValueError("Hetzner did not return an exact firewall name match.")


def review_firewall(client: Any, operation: str, arguments: dict) -> dict:
    if operation == "create":
        name = arguments["name"]
        _require_available_name(client, name)
        after = _firewall_state(None, name, arguments["rules"], [])
        return _preview(operation, arguments, f"firewall/create/{name}", None, after, [])

    firewall_id = arguments["firewall_id"]
    before = read_firewall(client, firewall_id)
    target = f"firewall/{firewall_id}/{operation}"
    if operation == "delete":
        if before["assignments"]:
            raise ValueError("Remove every direct and label-selector assignment before deleting this firewall.")
        return _preview(operation, arguments, target, before, None, [])

    if operation in {"apply", "remove"}:
        assignments, touched = _review_assignment(client, operation, before, arguments["resource"])
        resource_type, resource_ref = assignment_key(arguments["resource"])
        target = f"{target}/{resource_type}/{resource_ref}"
        rules = before["rules"]
    else:
        assignments = _project_assignments(client, before["assignments"])
        touched = set(before["effective_server_ids"])
        touched.update(sid for assignment in assignments for sid in assignment["effective_server_ids"])
        rules = arguments["rules"]
    after = _firewall_state(firewall_id, before["name"], rules, assignments)
    touched.update(set(before["effective_server_ids"]) ^ set(after["effective_server_ids"]))
    affected = affected_servers(client, touched)
    return _preview(operation, arguments, target, before, after, affected)


def _preview(
    operation: str, arguments: dict, target: str, before: dict | None,
    after: dict | None, affected: list[dict],
) -> dict:
    return {
        "operation": operation, "arguments": arguments, "target": target, "before": before, "after": after,
        "changes": rule_changes(before["rules"] if before else [], after["rules"] if after else []),
        "affected_servers": affected,
        "no_inbound_rules": bool(after and after["no_inbound_rules"]),
    }
