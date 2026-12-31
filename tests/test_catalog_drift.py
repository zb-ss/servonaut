"""CI gate: CLI tool inventory must match the server's published catalog.

    set(catalog) - CATALOG_PENDING_REMOVAL == set(tool_schemas.TOOL_SCHEMAS)
                                           - CATALOG_EXCLUDED_CLI_ONLY
                                           - CATALOG_PENDING_SERVER

The fixture mirrors the server's tool catalog. When the server catalog
changes, the fixture updates in the same change. Drift fails CI loudly.
"""
from __future__ import annotations

import json
import pathlib
from inspect import Parameter, iscoroutinefunction, signature

import pytest

from servonaut.mcp import tool_schemas
from servonaut.mcp.tools import ServonautTools


CATALOG_EXCLUDED_CLI_ONLY: frozenset[str] = frozenset({
    "whoami",
    "relay_status",
    "relay_reconnect",
    "api_request",
    "mcp_tool_call",
    "check_status",
    "get_server_info",
    # Connectors run on the user's computer; only the local MCP server has them.
    "connector_tool_info",
    "hetzner_list_networks",
    "hetzner_get_network",
    "hetzner_get_network_action_status",
    "hetzner_create_network",
    "hetzner_add_network_subnet",
    "hetzner_remove_network_subnet",
    "hetzner_add_network_route",
    "hetzner_remove_network_route",
    "hetzner_attach_network",
    "hetzner_detach_network",
    "hetzner_delete_network",
    "hetzner_rebuild_server",
    "hetzner_get_rebuild_status",
    "hetzner_preview_disposable_cleanup",
    "hetzner_list_load_balancers",
    "hetzner_get_load_balancer",
    "hetzner_list_load_balancer_types",
    "hetzner_list_load_balancer_certificates",
    "hetzner_list_pending_load_balancer_actions",
    "hetzner_get_load_balancer_action_status",
    "hetzner_create_load_balancer",
    "hetzner_delete_load_balancer",
    "hetzner_add_load_balancer_service",
    "hetzner_update_load_balancer_service",
    "hetzner_delete_load_balancer_service",
    "hetzner_add_load_balancer_target",
    "hetzner_remove_load_balancer_target",
    "hetzner_attach_load_balancer_network",
    "hetzner_detach_load_balancer_network",
    "hetzner_list_dns_zones", "hetzner_get_dns_zone", "hetzner_list_dns_rrsets", "hetzner_get_dns_rrset",
    "hetzner_list_pending_dns_actions", "hetzner_get_dns_action_status", "hetzner_apply_dns_action",
    "hetzner_list_storage_boxes", "hetzner_get_storage_box", "hetzner_list_storage_box_types",
    "hetzner_list_storage_box_snapshots", "hetzner_list_storage_box_subaccounts",
    "hetzner_list_pending_storage_box_actions", "hetzner_get_storage_box_action_status",
    "hetzner_apply_storage_box_action",
})

# Tools that exist on the CLI (local MCP and, where enabled, chat) ahead of the server
# catalog — they run on the CLI's own SSH / boto3 / network surface, so they
# can ship CLI-first. This set is INTENTIONALLY TEMPORARY (unlike
# CATALOG_EXCLUDED_CLI_ONLY, which is permanently CLI-only): when a tool is
# added to the server catalog, move it out of here and into the fixture in the
# same change, keeping the gate honest both ways. Empty = fully converged.
CATALOG_PENDING_SERVER: frozenset[str] = frozenset({
    "server_reboot",
    "server_start",
    "server_stop",
    "hetzner_attach_volume",
    "hetzner_clone_snapshot",
    "hetzner_convert_backup",
    "hetzner_create_snapshot",
    "hetzner_create_volume",
    "hetzner_delete_image",
    "hetzner_delete_volume",
    "hetzner_detach_volume",
    "hetzner_get_clone_status",
    "hetzner_get_image",
    "hetzner_get_image_action_status",
    "hetzner_get_snapshot_status",
    "hetzner_get_volume",
    "hetzner_get_volume_action_status",
    "hetzner_grow_volume",
    "hetzner_list_images",
    "hetzner_list_pending_volume_actions",
    "hetzner_list_volumes",
    "hetzner_rename_volume",
    "hetzner_set_image_protection",
    "hetzner_set_volume_protection",
    "hetzner_update_image",
    "hetzner_apply_firewall",
    "hetzner_create_firewall",
    "hetzner_delete_firewall",
    "hetzner_get_firewall",
    "hetzner_get_firewall_action_status",
    "hetzner_get_image",
    "hetzner_list_firewalls",
    "hetzner_list_images",
    "hetzner_remove_firewall",
    "hetzner_set_firewall_rules",
    "hetzner_allocate_floating_ip",
    "hetzner_assign_floating_ip",
    "hetzner_get_floating_ip",
    "hetzner_get_floating_ip_action_status",
    "hetzner_get_image",
    "hetzner_list_floating_ips",
    "hetzner_list_images",
    "hetzner_list_pending_floating_ip_actions",
    "hetzner_move_floating_ip",
    "hetzner_release_floating_ip",
    "hetzner_set_floating_ip_protection",
    "hetzner_unassign_floating_ip",
    "s3_get_bucket_policy",
    "s3_get_public_object_url",
    "s3_set_bucket_policy",
    "hetzner_list_placement_groups",
    "hetzner_get_placement_group",
    "hetzner_get_placement_group_action_status",
    "hetzner_get_grouped_server_create_status",
    "hetzner_create_placement_group",
    "hetzner_add_server_to_placement_group",
    "hetzner_remove_server_from_placement_group",
    "hetzner_delete_placement_group",
    "hetzner_robot_list_servers",
    "hetzner_robot_get_server",
    "hetzner_robot_get_reset_methods",
    "hetzner_robot_get_reset_status",
    "hetzner_robot_list_pending_resets",
    "hetzner_robot_review_reset",
    "hetzner_robot_reset_software",
    "hetzner_robot_reset_hardware",
})

# Retired locally while the published server catalog still advertises them.
# Keep the fixture truthful; remove each entry from both places when the
# published catalog catches up.
CATALOG_PENDING_REMOVAL: frozenset[str] = frozenset({"ovh_monitoring"})


_FIXTURE = pathlib.Path(__file__).parent / "fixtures" / "server_catalog_v1.json"


def _server_catalog_names() -> set[str]:
    data = json.loads(_FIXTURE.read_text())
    return set(data["tools"])


def test_catalog_matches_cli_minus_local_only():
    cli_tools = set(tool_schemas.TOOL_SCHEMAS.keys())
    expected = cli_tools - CATALOG_EXCLUDED_CLI_ONLY - CATALOG_PENDING_SERVER
    actual = _server_catalog_names() - CATALOG_PENDING_REMOVAL
    missing = expected - actual
    extra = actual - expected
    assert not missing and not extra, (
        f"Catalog drift detected.\n"
        f"  CLI has, catalog missing: {sorted(missing)}\n"
        f"  Catalog has, CLI missing: {sorted(extra)}"
    )


def test_pending_server_tools_not_yet_in_catalog():
    """Pending (CLI-ahead) tools must NOT already be in the server fixture.

    Guards the convergence protocol: once a tool is added to the catalog, this
    fails until it's also removed from CATALOG_PENDING_SERVER — forcing the two
    halves of the contract to move together.
    """
    catalog = _server_catalog_names()
    leaked = CATALOG_PENDING_SERVER & catalog
    assert not leaked, (
        f"Pending tools already in server catalog — move them out of "
        f"CATALOG_PENDING_SERVER and update the fixture: {sorted(leaked)}"
    )


def test_catalog_fixture_has_88_entries():
    """Sanity check: the fixture must contain exactly 88 names.

    84 (v1 convergence) + the breadth probes (disk_usage,
    pending_updates) + the security_audit probe + the service_state probe.
    """
    names = _server_catalog_names()
    assert len(names) == 88, (
        f"Expected 88 catalog entries, got {len(names)}: {sorted(names)}"
    )


def test_pending_removals_are_absent_locally_but_still_in_catalog():
    assert CATALOG_PENDING_REMOVAL <= _server_catalog_names()
    assert not CATALOG_PENDING_REMOVAL & set(tool_schemas.TOOL_SCHEMAS)


def test_cli_local_only_tools_not_in_catalog():
    """Local-only tools must not appear in the server catalog."""
    catalog = _server_catalog_names()
    in_catalog = CATALOG_EXCLUDED_CLI_ONLY & catalog
    assert not in_catalog, (
        f"CLI-local-only tools found in server catalog: {sorted(in_catalog)}"
    )


def test_probe_tool_arg_schemas_are_pinned():
    """Arg-level drift guard — the class of bug that bit the db probes.

    The server's playbooks + ToolCatalog dispatch probe args by name;
    renaming or removing an arg on a CLI tool silently breaks every
    playbook that tunes it (the probe layer's tolerant reader drops the
    unknown arg, so nothing errors — the tuning just stops applying).
    This pin fails the build instead: changing a probe-dispatched
    tool's args requires updating the fixture AND coordinating the
    server-side catalog/playbook change.
    """
    data = json.loads(_FIXTURE.read_text())
    pinned = data["probe_tool_args"]
    assert pinned, "fixture must pin at least the dispatched probe tools"
    drift = {}
    for tool, expected_args in pinned.items():
        entry = tool_schemas.TOOL_SCHEMAS.get(tool)
        assert entry is not None, f"pinned probe tool vanished: {tool}"
        actual = sorted(entry["schema"].get("properties", {}).keys())
        if actual != sorted(expected_args):
            drift[tool] = {"fixture": sorted(expected_args), "cli": actual}
    assert not drift, (
        "Probe-tool ARG drift (coordinate with the server-side "
        f"catalog/playbooks before changing): {drift}"
    )


@pytest.mark.parametrize("name", sorted(name for name in tool_schemas.TOOL_SCHEMAS if name.startswith("hetzner_")))
def test_local_hetzner_schema_matches_handler(name):
    """Local MCP forwards these properties as keyword arguments to the real handler."""
    handler = getattr(ServonautTools, name)
    assert iscoroutinefunction(handler)
    arguments = {key: parameter for key, parameter in signature(handler).parameters.items() if key != "self"}
    schema = tool_schemas.TOOL_SCHEMAS[name]["schema"]
    properties = schema.get("properties", {})
    assert set(arguments) == set(properties)
    assert all(
        parameter.kind in (Parameter.KEYWORD_ONLY, Parameter.POSITIONAL_OR_KEYWORD)
        for parameter in arguments.values()
    )
    assert {key for key, parameter in arguments.items() if parameter.default is Parameter.empty} == set(
        schema.get("required", ()),
    )
    for key, property_schema in properties.items():
        if "default" in property_schema:
            expected = property_schema["default"]
            default = arguments[key].default
            assert type(default) is type(expected) and default == expected, key
