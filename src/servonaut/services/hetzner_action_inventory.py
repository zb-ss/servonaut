"""Check whether a response without an action ID could still be in flight."""

from collections.abc import Callable

from servonaut.services.hetzner_pagination import PaginationMessages, read_cloud_pages

_PAGES = PaginationMessages(
    invalid="Hetzner returned an invalid running action list.",
    changed="The Hetzner running action list changed during verification.",
    incomplete="Hetzner returned an incomplete running action list.",
)


def require_no_matching_running_action(
    fetch_page: Callable[[int], dict], command: str, resource_type: str, resource_id: int | None,
) -> None:
    actions = read_cloud_pages(fetch_page, "actions", _action_id, _PAGES)
    for action in actions:
        if action["command"] != command:
            continue
        resource_ids = _affected_ids(action, resource_type)
        # A create without its original ID cannot match an action by name or
        # marker. Some actions also omit the primary resource from their list.
        if resource_id is None or not resource_ids or resource_id in resource_ids:
            raise ValueError("A matching Hetzner action is still running. Check status after it finishes.")


def _action_id(action: dict) -> int:
    if action.get("status") != "running" or not isinstance(action.get("command"), str) or not action["command"]:
        raise ValueError(_PAGES.invalid)
    return _positive_id(action.get("id"))


def _affected_ids(action: dict, resource_type: str) -> set[int]:
    resources = action.get("resources")
    if not isinstance(resources, list):
        raise ValueError(_PAGES.invalid)
    identifiers = set()
    for resource in resources:
        if not isinstance(resource, dict) or not isinstance(resource.get("type"), str) or not resource["type"]:
            raise ValueError(_PAGES.invalid)
        identifier = _positive_id(resource.get("id"))
        if resource["type"] == resource_type:
            identifiers.add(identifier)
    return identifiers


def _positive_id(value: object) -> int:
    if type(value) is not int or value <= 0:
        raise ValueError(_PAGES.invalid)
    return value
