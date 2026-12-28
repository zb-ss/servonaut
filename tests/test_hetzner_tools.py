"""Tests for the Hetzner-specific MCP tool implementations.

Each tool is exercised at minimum on:

- happy path
- service unavailable (no Hetzner wired up)
- guard rejection (insufficient guard level)
- API failure surface

The integration with the existing instance-listing code (``list_instances``,
``_find_instance``) is also covered so a regression in the merge order is
caught at unit-test time.
"""

from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, MagicMock

import pytest

from servonaut.config.schema import AppConfig, MCPConfig
from servonaut.mcp.guards import CommandGuard, GuardLevel
from servonaut.mcp.server import _dispatch_tool
from servonaut.mcp.tool_schemas import chat_tool_names, mcp_tool_list
from servonaut.mcp.tools import ServonautTools
from servonaut.services.hetzner_service import HetznerImageNotFoundError
from tests._account_fixtures import audit_rows, build_registry, make_tools
from servonaut.services.hetzner_service import HetznerError


def _run(coro):
    return asyncio.run(coro)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

def _make_tools(
    *, guard_level: str = GuardLevel.DANGEROUS,
    hetzner_service=None,
    hetzner_instances=None,
):
    """Build a ServonautTools instance pre-wired with mocks.

    *guard_level* defaults to ``DANGEROUS`` so the test cases for the
    dangerous-only tools (create / delete) can exercise the success
    path; the readonly / standard tests override it.
    """
    config = AppConfig(mcp=MCPConfig(guard_level=guard_level))
    config_manager = MagicMock()
    config_manager.get.return_value = config

    aws_service = MagicMock()
    aws_service.fetch_instances_cached = AsyncMock(return_value=[])
    custom_server_service = MagicMock()
    custom_server_service.list_as_instances.return_value = []
    cache_service = MagicMock()
    ssh_service = MagicMock()
    connection_service = MagicMock()
    scp_service = MagicMock()
    audit = MagicMock()
    audit.log = MagicMock()
    guard = CommandGuard(config.mcp, config_manager)

    if hetzner_service is None and hetzner_instances is not None:
        hetzner_service = MagicMock()
        hetzner_service.fetch_instances_cached = AsyncMock(
            return_value=hetzner_instances,
        )

    return ServonautTools(
        config_manager, aws_service, custom_server_service, cache_service,
        ssh_service, connection_service, scp_service,
        guard, audit,
        hetzner_service=hetzner_service,
    )


SAMPLE_HETZNER_INSTANCE = {
    "id": "555",
    "name": "demo-1",
    "type": "cx22",
    "state": "running",
    "public_ip": "10.20.30.40",
    "private_ip": "",
    "region": "fsn1",
    "key_name": "",
    "provider": "hetzner",
    "is_hetzner": True,
    "username": "root",
    "ssh_key": "/home/u/.ssh/id_ed25519",
    "owned_by_servonaut": True,
    "disposable": True,
    "created_at": "2026-05-09T01:00:00",
    "labels": {},
}


# ---------------------------------------------------------------------------
# Tools: hetzner_list_images / hetzner_get_image
# ---------------------------------------------------------------------------

class TestHetznerImages:
    def test_schemas_are_readonly_and_service_gated(self):
        from servonaut.services.ai_tool_bridge import _LOCAL_TOOL_HANDLERS
        from servonaut.services.relay_listener import probe_tool_allowed

        names = {"hetzner_list_images", "hetzner_get_image"}
        schemas = {tool.name: tool for tool in mcp_tool_list() if tool.name in names}
        assert set(schemas) == names
        assert all(tool.annotations.readOnlyHint for tool in schemas.values())
        detail = schemas["hetzner_get_image"].inputSchema
        assert detail["required"] == ["image_id"]
        assert detail["properties"]["image_id"]["type"] == "integer"
        assert detail["properties"]["image_id"]["minimum"] == 1
        assert names.isdisjoint(tool.name for tool in mcp_tool_list(have_hetzner=False))
        assert names.isdisjoint(chat_tool_names())
        assert names.isdisjoint(_LOCAL_TOOL_HANDLERS)
        assert not any(probe_tool_allowed(name) for name in names)

    def test_readonly_dispatch_uses_named_project_and_audits_reads(self, monkeypatch):
        registry, services = build_registry(
            monkeypatch, hetzner={"hetzner": [], "staging": []},
        )
        tools = make_tools(registry, guard_level=GuardLevel.READONLY)
        primary = services[("hetzner", "hetzner")]
        extra = services[("hetzner", "staging")]
        image = {
            "id": 201,
            "type": "backup",
            "description": "Before upgrade",
            "architecture": "arm",
            "status": "available",
            "image_size": 2.5,
            "disk_size": 20,
            "labels": {"purpose": "release\nready", "servonaut-snapshot-request": "recovery-marker"},
            "source_server_id": 7,
            "source_server_name": None,
            "delete_protected": True,
        }
        extra.returns.update(list_server_images=[image], get_server_image=image)
        primary.returns["list_server_images"] = [{**image, "id": 101}]

        listing = _run(_dispatch_tool(tools, "hetzner_list_images", {"account": "staging"}))
        detail = _run(_dispatch_tool(
            tools, "hetzner_get_image", {"image_id": 201, "account": "staging"},
        ))
        assert "201" in listing[0].text and "101" not in listing[0].text
        assert "Size (GB): 2.5" in detail[0].text
        assert "Disk size (GB): 20" in detail[0].text
        assert "Labels: purpose=release\\nready" in detail[0].text
        assert "recovery-marker" not in detail[0].text
        assert "Source server: Unknown" in detail[0].text
        assert "Delete protected: Yes" in detail[0].text
        assert not primary.calls
        assert extra.called("list_server_images") == [()]
        assert extra.called("get_server_image") == [(201,)]
        assert audit_rows(tools) == [
            ("hetzner_list_images", {"account": "staging"}, True, ""),
            ("hetzner_get_image", {"image_id": 201, "account": "staging"}, True, ""),
        ]

    @pytest.mark.parametrize(("labels", "expected"), [(None, "Unknown"), ({}, "None")])
    def test_readonly_detail_distinguishes_missing_labels_from_empty(self, labels, expected):
        service = MagicMock()
        service.get_server_image = AsyncMock(return_value={
            "id": 201, "type": "backup", "description": "Before upgrade", "architecture": "x86",
            "status": "available", "image_size": 2.5, "disk_size": None,
            "source_server_id": None, "source_server_name": None, "delete_protected": False,
            "labels": labels,
        })
        tools = _make_tools(guard_level=GuardLevel.READONLY, hetzner_service=service)
        detail = _run(tools.hetzner_get_image(201))
        assert f"Labels: {expected}" in detail
        assert "Disk size (GB): Unknown" in detail

    @pytest.mark.parametrize(("account", "unusable", "message"), [
        ("missing", {"staging"}, "No Hetzner account named"),
        ("staging", {"staging"}, "staging' is not available"),
        ("", {"hetzner"}, "primary Hetzner account 'hetzner' is not available"),
    ])
    def test_missing_and_unavailable_projects_never_query_another(
        self, monkeypatch, account, unusable, message,
    ):
        registry, services = build_registry(
            monkeypatch, hetzner={"hetzner": [], "staging": []}, unusable=unusable,
        )
        tools = make_tools(registry, guard_level=GuardLevel.READONLY)
        result = _run(tools.hetzner_list_images(account=account))
        assert message in result
        assert all(not service.calls for service in services.values())

    def test_distinguishes_empty_missing_and_provider_failure(self):
        service = MagicMock()
        service.list_server_images = AsyncMock(side_effect=[[], HetznerError("unreachable")])
        service.get_server_image = AsyncMock(side_effect=HetznerImageNotFoundError(404))
        tools = _make_tools(guard_level=GuardLevel.READONLY, hetzner_service=service)

        assert _run(tools.hetzner_list_images()) == (
            "Hetzner project hetzner\nNo Hetzner snapshots or backups in project."
        )
        assert "image 404 not found" in _run(tools.hetzner_get_image(404))
        assert "Error reading Hetzner images: unreachable" == _run(tools.hetzner_list_images())
        assert [(row[2], row[3]) for row in audit_rows(tools)] == [
            (True, ""), (False, "image_not_found"), (False, "api_error: unreachable"),
        ]

    def test_default_images_use_the_registry_even_with_a_different_cached_default(self, monkeypatch):
        registry, services = build_registry(monkeypatch, hetzner={"Main-Archive": [], "Remote-Archive": []})
        primary = services[("hetzner", "Main-Archive")]
        primary.returns["list_server_images"] = []
        tools = make_tools(registry, guard_level=GuardLevel.READONLY)
        stale = MagicMock()
        stale.list_server_images = AsyncMock(return_value=[])
        tools._hetzner_service = stale

        listing = _run(tools.hetzner_list_images())
        assert listing.startswith("Hetzner project Main-Archive\n")
        assert primary.called("list_server_images") == [()]
        assert not stale.mock_calls
        assert audit_rows(tools) == [("hetzner_list_images", {"account": "Main-Archive"}, True, "")]

    @pytest.mark.parametrize("image_id", [False, 0, "1", None])
    def test_invalid_id_is_refused_before_the_provider_call(self, image_id):
        service = MagicMock()
        service.get_server_image = AsyncMock()
        tools = _make_tools(guard_level=GuardLevel.READONLY, hetzner_service=service)
        assert "positive integer" in _run(tools.hetzner_get_image(image_id))
        service.get_server_image.assert_not_called()

    @pytest.mark.parametrize(("name", "args"), [
        ("hetzner_list_images", ()),
        ("hetzner_get_image", (201,)),
    ])
    def test_handler_honors_guard_refusals(self, name, args):
        service = MagicMock()
        tools = _make_tools(hetzner_service=service)
        tools._guard.check_tool = MagicMock(return_value=(False, "test refusal"))
        assert _run(getattr(tools, name)(*args)) == "Blocked: test refusal"
        tools._guard.check_tool.assert_called_once_with(name)
        assert audit_rows(tools)[0][1]["account"] == "hetzner"
        assert not service.mock_calls


# ---------------------------------------------------------------------------
# Tool: hetzner_list_servers
# ---------------------------------------------------------------------------

class TestHetznerListServers:
    def test_unavailable_when_no_service(self):
        tools = _make_tools()  # hetzner_service = None
        out = _run(tools.hetzner_list_servers())
        assert "Hetzner service is not available" in out
        tools._audit.log.assert_called_once()

    def test_happy_path(self):
        svc = MagicMock()
        svc.fetch_instances_cached = AsyncMock(return_value=[SAMPLE_HETZNER_INSTANCE])
        tools = _make_tools(hetzner_service=svc)
        out = _run(tools.hetzner_list_servers())
        assert "demo-1" in out
        assert "10.20.30.40" in out
        # Audit success row
        success_calls = [
            c for c in tools._audit.log.call_args_list
            if len(c.args) >= 4 and c.args[3] is True
        ]
        assert success_calls

    def test_empty_project(self):
        svc = MagicMock()
        svc.fetch_instances_cached = AsyncMock(return_value=[])
        tools = _make_tools(hetzner_service=svc)
        out = _run(tools.hetzner_list_servers())
        assert "No Hetzner Cloud servers" in out

    def test_api_error_propagates_string(self):
        svc = MagicMock()
        svc.fetch_instances_cached = AsyncMock(side_effect=RuntimeError("auth"))
        tools = _make_tools(hetzner_service=svc)
        out = _run(tools.hetzner_list_servers())
        assert "Error listing Hetzner servers" in out

    def test_blocked_in_readonly_is_still_allowed(self):
        # readonly is the floor for hetzner_list_servers — must succeed.
        svc = MagicMock()
        svc.fetch_instances_cached = AsyncMock(return_value=[])
        tools = _make_tools(
            guard_level=GuardLevel.READONLY, hetzner_service=svc,
        )
        out = _run(tools.hetzner_list_servers())
        assert "No Hetzner Cloud servers" in out


# ---------------------------------------------------------------------------
# Tool: hetzner_list_server_types
# ---------------------------------------------------------------------------

class TestHetznerListServerTypes:
    def test_happy_path(self):
        svc = MagicMock()
        svc.list_server_types = AsyncMock(return_value=[
            {
                "id": "1", "name": "cx22", "description": "CX 22",
                "cores": 2, "memory_gb": 4, "disk_gb": 40,
                "architecture": "x86",
                "hourly_price_gross": "0.0050",
                "monthly_price_gross": "3.79",
                "currency": "EUR",
            },
        ])
        tools = _make_tools(hetzner_service=svc)
        out = _run(tools.hetzner_list_server_types())
        assert "cx22" in out
        assert "0.0050" in out

    def test_unavailable(self):
        tools = _make_tools()
        out = _run(tools.hetzner_list_server_types())
        assert "Hetzner service is not available" in out

    def test_api_error(self):
        svc = MagicMock()
        svc.list_server_types = AsyncMock(side_effect=RuntimeError("upstream"))
        tools = _make_tools(hetzner_service=svc)
        out = _run(tools.hetzner_list_server_types())
        assert "Error listing server types" in out


# ---------------------------------------------------------------------------
# Tool: hetzner_list_ssh_keys
# ---------------------------------------------------------------------------

class TestHetznerListSshKeys:
    def test_happy_path(self):
        svc = MagicMock()
        svc.list_ssh_keys = AsyncMock(return_value=[
            {"id": "1", "name": "laptop", "fingerprint": "aa:bb"},
        ])
        tools = _make_tools(hetzner_service=svc)
        out = _run(tools.hetzner_list_ssh_keys())
        assert "laptop" in out
        assert "aa:bb" in out

    def test_empty(self):
        svc = MagicMock()
        svc.list_ssh_keys = AsyncMock(return_value=[])
        tools = _make_tools(hetzner_service=svc)
        out = _run(tools.hetzner_list_ssh_keys())
        assert "No SSH keys" in out

    def test_unavailable(self):
        tools = _make_tools()
        out = _run(tools.hetzner_list_ssh_keys())
        assert "Hetzner service is not available" in out


# ---------------------------------------------------------------------------
# Tool: hetzner_create_ssh_key
# ---------------------------------------------------------------------------

class TestHetznerCreateSshKey:
    def test_happy_path(self):
        svc = MagicMock()
        svc.create_ssh_key = AsyncMock(return_value={
            "id": "42", "name": "laptop", "fingerprint": "aa:bb",
        })
        tools = _make_tools(hetzner_service=svc)
        out = _run(tools.hetzner_create_ssh_key("laptop", "ssh-ed25519 AAAA"))
        assert "Registered SSH key" in out
        assert "laptop" in out
        # Audit row should NOT contain the public_key in the payload.
        for call in tools._audit.log.call_args_list:
            assert "public_key" not in (call.args[1] or {})

    def test_validation_error(self):
        svc = MagicMock()
        svc.create_ssh_key = AsyncMock(
            side_effect=ValueError("bad prefix"),
        )
        tools = _make_tools(hetzner_service=svc)
        out = _run(tools.hetzner_create_ssh_key("laptop", "no-prefix"))
        assert "bad prefix" in out

    def test_blocked_in_readonly(self):
        svc = MagicMock()
        tools = _make_tools(
            guard_level=GuardLevel.READONLY, hetzner_service=svc,
        )
        out = _run(tools.hetzner_create_ssh_key("laptop", "ssh-ed25519 AAA"))
        assert "Blocked" in out
        svc.create_ssh_key.assert_not_called() if hasattr(
            svc.create_ssh_key, "assert_not_called",
        ) else None

    def test_unavailable(self):
        tools = _make_tools()
        out = _run(tools.hetzner_create_ssh_key("a", "ssh-ed25519 AAA"))
        assert "Hetzner service is not available" in out


# ---------------------------------------------------------------------------
# Tool: hetzner_create_server
# ---------------------------------------------------------------------------

class TestHetznerCreateServer:
    def test_happy_path(self):
        svc = MagicMock()
        svc.create_server = AsyncMock(return_value=SAMPLE_HETZNER_INSTANCE)
        tools = _make_tools(hetzner_service=svc)
        out = _run(tools.hetzner_create_server(
            name="demo-1", server_type="cx22",
        ))
        assert "Created Hetzner server" in out
        assert "demo-1" in out
        svc.create_server.assert_awaited_once()

    def test_blocked_in_standard(self):
        svc = MagicMock()
        tools = _make_tools(
            guard_level=GuardLevel.STANDARD, hetzner_service=svc,
        )
        out = _run(tools.hetzner_create_server(name="demo-1"))
        assert "Blocked" in out
        svc.create_server.assert_not_called()

    def test_validation_error(self):
        svc = MagicMock()
        svc.create_server = AsyncMock(
            side_effect=ValueError("bad name"),
        )
        tools = _make_tools(hetzner_service=svc)
        out = _run(tools.hetzner_create_server(name="bad"))
        assert "bad name" in out

    def test_api_failure(self):
        svc = MagicMock()
        svc.create_server = AsyncMock(side_effect=RuntimeError("oom"))
        tools = _make_tools(hetzner_service=svc)
        out = _run(tools.hetzner_create_server(name="demo-1"))
        assert "Error creating Hetzner server" in out

    def test_unavailable(self):
        tools = _make_tools()
        out = _run(tools.hetzner_create_server(name="x"))
        assert "Hetzner service is not available" in out


# ---------------------------------------------------------------------------
# Tool: hetzner_delete_server
# ---------------------------------------------------------------------------

class TestHetznerDeleteServer:
    def test_happy_path(self):
        svc = MagicMock()
        svc.delete_server = AsyncMock(return_value=True)
        tools = _make_tools(hetzner_service=svc)
        out = _run(tools.hetzner_delete_server("demo-1"))
        assert "Deleted Hetzner server" in out
        svc.delete_server.assert_awaited_once_with("demo-1")

    def test_blocked_in_standard(self):
        svc = MagicMock()
        tools = _make_tools(
            guard_level=GuardLevel.STANDARD, hetzner_service=svc,
        )
        out = _run(tools.hetzner_delete_server("demo-1"))
        assert "Blocked" in out
        svc.delete_server.assert_not_called()

    def test_validation_error(self):
        svc = MagicMock()
        svc.delete_server = AsyncMock(side_effect=ValueError("bad id"))
        tools = _make_tools(hetzner_service=svc)
        out = _run(tools.hetzner_delete_server(""))
        assert "bad id" in out

    def test_api_failure(self):
        svc = MagicMock()
        svc.delete_server = AsyncMock(side_effect=RuntimeError("not-found"))
        tools = _make_tools(hetzner_service=svc)
        out = _run(tools.hetzner_delete_server("ghost"))
        assert "Error deleting Hetzner server" in out


# ---------------------------------------------------------------------------
# list_instances + _find_instance integration with Hetzner
# ---------------------------------------------------------------------------

class TestInstanceMerge:
    def test_list_includes_hetzner(self):
        svc = MagicMock()
        svc.fetch_instances_cached = AsyncMock(return_value=[
            SAMPLE_HETZNER_INSTANCE,
        ])
        tools = _make_tools(hetzner_service=svc)
        out = _run(tools.list_instances())
        assert "demo-1" in out

    def test_find_instance_resolves_hetzner_by_name(self):
        svc = MagicMock()
        svc.fetch_instances_cached = AsyncMock(return_value=[
            SAMPLE_HETZNER_INSTANCE,
        ])
        tools = _make_tools(hetzner_service=svc)
        match = _run(tools._find_instance("demo-1"))
        assert match is not None
        assert match["is_hetzner"] is True

    def test_find_instance_resolves_hetzner_by_id(self):
        svc = MagicMock()
        svc.fetch_instances_cached = AsyncMock(return_value=[
            SAMPLE_HETZNER_INSTANCE,
        ])
        tools = _make_tools(hetzner_service=svc)
        match = _run(tools._find_instance("555"))
        assert match is not None
        assert match["name"] == "demo-1"


# ---------------------------------------------------------------------------
# Tool: hetzner_power_on / power_off / shutdown / reboot
#
# All four wrap the same _hetzner_lifecycle helper, so we parametrise across
# them and assert: dispatch to the right service method, audit row written,
# unavailable / guard / api-error paths.
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("tool_name,service_method,verb", [
    ("hetzner_power_on",  "power_on",  "started"),
    ("hetzner_power_off", "power_off", "powered off"),
    ("hetzner_shutdown",  "shutdown",  "shutdown sent"),
    ("hetzner_reboot",    "reboot",    "reboot sent"),
])
class TestHetznerPowerTools:
    def test_unavailable_when_no_service(
        self, tool_name, service_method, verb,
    ):
        tools = _make_tools()  # hetzner_service = None
        out = _run(getattr(tools, tool_name)("demo-1"))
        assert "Hetzner service is not available" in out
        tools._audit.log.assert_called_once()

    def test_blocked_in_readonly_mode(
        self, tool_name, service_method, verb,
    ):
        # Power management lives at the standard tier — readonly must
        # refuse it. Captures the gate, even on a "safe-looking" call.
        svc = MagicMock()
        setattr(svc, service_method, AsyncMock(return_value=True))
        tools = _make_tools(
            guard_level=GuardLevel.READONLY, hetzner_service=svc,
        )
        out = _run(getattr(tools, tool_name)("demo-1"))
        assert out.startswith("Blocked: ")
        getattr(svc, service_method).assert_not_called()
        # Failure audit row recorded with the guard reason.
        tools._audit.log.assert_called_once()

    def test_dispatches_to_correct_service_method(
        self, tool_name, service_method, verb,
    ):
        svc = MagicMock()
        # Stub all four so the parametrised test doesn't blow up if the
        # tool is wired to the wrong method — we assert exactly one was
        # called below.
        for m in ("power_on", "power_off", "shutdown", "reboot"):
            setattr(svc, m, AsyncMock(return_value=True))
        tools = _make_tools(hetzner_service=svc)
        out = _run(getattr(tools, tool_name)("demo-1"))
        assert verb in out
        assert "demo-1" in out

        getattr(svc, service_method).assert_awaited_once_with("demo-1")
        for other in ("power_on", "power_off", "shutdown", "reboot"):
            if other != service_method:
                getattr(svc, other).assert_not_called()

    def test_validation_error_is_wrapped(
        self, tool_name, service_method, verb,
    ):
        svc = MagicMock()
        setattr(
            svc, service_method,
            AsyncMock(side_effect=ValueError("identifier must be non-empty")),
        )
        tools = _make_tools(hetzner_service=svc)
        out = _run(getattr(tools, tool_name)(""))
        assert out.startswith("Error: ")
        # Failure audit row tagged "validation:".
        last_log = tools._audit.log.call_args_list[-1]
        assert last_log.args[3] is False  # success flag
        assert "validation" in last_log.args[4]

    def test_api_error_is_wrapped(
        self, tool_name, service_method, verb,
    ):
        svc = MagicMock()
        setattr(
            svc, service_method,
            AsyncMock(side_effect=HetznerError("hcloud 503")),
        )
        tools = _make_tools(hetzner_service=svc)
        out = _run(getattr(tools, tool_name)("demo-1"))
        assert "failed" in out.lower()
        assert "hcloud 503" in out
        last_log = tools._audit.log.call_args_list[-1]
        assert last_log.args[3] is False
        assert "api_error" in last_log.args[4]


# ---------------------------------------------------------------------------
# Tool: hetzner_delete_ssh_key
# ---------------------------------------------------------------------------

class TestHetznerDeleteSSHKey:
    def test_unavailable_when_no_service(self):
        tools = _make_tools()
        out = _run(tools.hetzner_delete_ssh_key("laptop"))
        assert "Hetzner service is not available" in out

    def test_blocked_in_standard_mode(self):
        # delete_ssh_key lives at the dangerous tier (asymmetric to
        # create_ssh_key at standard) — standard must refuse.
        svc = MagicMock()
        svc.delete_ssh_key = AsyncMock(return_value=True)
        tools = _make_tools(
            guard_level=GuardLevel.STANDARD, hetzner_service=svc,
        )
        out = _run(tools.hetzner_delete_ssh_key("laptop"))
        assert out.startswith("Blocked: ")
        svc.delete_ssh_key.assert_not_called()

    def test_happy_path(self):
        svc = MagicMock()
        svc.delete_ssh_key = AsyncMock(return_value=True)
        tools = _make_tools(hetzner_service=svc)
        out = _run(tools.hetzner_delete_ssh_key("laptop"))
        assert "Deleted" in out
        svc.delete_ssh_key.assert_awaited_once_with("laptop")

    def test_api_error_wrapped(self):
        svc = MagicMock()
        svc.delete_ssh_key = AsyncMock(side_effect=HetznerError("hcloud 404"))
        tools = _make_tools(hetzner_service=svc)
        out = _run(tools.hetzner_delete_ssh_key("ghost"))
        assert "hcloud 404" in out
        last_log = tools._audit.log.call_args_list[-1]
        assert last_log.args[3] is False
        assert "api_error" in last_log.args[4]
