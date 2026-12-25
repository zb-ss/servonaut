"""``server_start``, ``server_stop`` and ``server_reboot``: who they act on.

They act on the servers of registered providers only. Every refusal is decided
from the server a reference resolves to, makes no provider call and writes one
audit row.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from servonaut.config.schema import AppConfig, MCPConfig
from servonaut.mcp.guards import CommandGuard
from servonaut.mcp.tools import ServonautTools
from servonaut.providers.contract import (
    ErrorCode, ListingProblem, PowerAction, ProviderError,
)
from servonaut.services.accounts.registry import AccountRegistry, UnknownAccountError

from .contract_fakes import (  # noqa: F401
    fake_provider,
    record,
    registered_fake,
    use_private_caches,
)

ACTIONS = ("start", "stop", "reboot")
BUILTIN = ("aws", "ovh", "hetzner", "hetzner-robot")

AWS_ROW = {"id": "i-0123456789abcdef0", "name": "api-1", "region": "eu-west-1"}
OVH_ROW = {"id": "ovh-1", "name": "shop-1", "is_ovh": True, "provider": "OVH"}
HETZNER_ROW = {"id": "77", "name": "db-1", "is_hetzner": True, "provider": "Hetzner"}
ROBOT_ROW = {"id": "hetzner-robot-1", "name": "metal-1", "is_hetzner_robot": True}
CUSTOM_ROW = {"id": "custom-box-1", "name": "box-1", "is_custom": True,
              "provider": "examplecloud"}
SHARED_ROW = {"id": "i-0fedcba9876543210", "name": "team-1", "is_shared": True,
              "team_slug": "ops", "provider": "examplecloud"}
UNKNOWN_ROW = {"id": "vm-7", "name": "vm-7-name", "provider": "somewhere"}


def _run(coro):
    return asyncio.run(coro)


class _Inventory:
    """A built-in provider's inventory holding fixed rows."""

    def __init__(self, rows=()):
        self.rows = [dict(row) for row in rows]

    async def fetch_instances_cached(self, force_refresh=False):
        return [dict(row) for row in self.rows]

    def get_cached_instances(self):
        return [dict(row) for row in self.rows]


def _tools(*, rows=None, custom=(), shared=(), guard_level="standard"):
    """Tools over a real registry; the built-in providers never reach a cloud."""
    config = AppConfig(mcp=MCPConfig(guard_level=guard_level))
    config_manager = MagicMock()
    config_manager.get.return_value = config
    registry = AccountRegistry(config)
    inventories = {name: _Inventory((rows or {}).get(name, ())) for name in BUILTIN}
    fleet = registry.fleet
    registry.fleet = lambda name: inventories[name] if name in inventories else fleet(name)
    registry.service_for = MagicMock(wraps=registry.service_for)
    custom_service = MagicMock()
    custom_service.list_as_instances.return_value = [dict(row) for row in custom]
    tools = ServonautTools(
        config_manager, MagicMock(), custom_service, MagicMock(), MagicMock(),
        MagicMock(), MagicMock(), CommandGuard(config.mcp), MagicMock(),
        account_registry=registry,
    )
    # Whatever a built-in provider could be asked to do shows up on these.
    tools._aws_service = MagicMock()
    tools._ovh_service = MagicMock()
    tools._hetzner_service = MagicMock()
    tools._shared_server_rows = AsyncMock(return_value=[dict(row) for row in shared])
    if rows and "hetzner-robot" in rows:
        # Robot is only listed where an account of it is set up.
        tools._provider_inventories = lambda inner=tools._provider_inventories: {
            **inner(), "hetzner-robot": inventories["hetzner-robot"],
        }
        tools._directory = tools._new_directory()
    return tools


def _call(tools, action, identifier, account=""):
    return _run(getattr(tools, f"server_{action}")(identifier, account))


def _audit(tools):
    """``(tool, success, reason)`` of the one audit row of the call."""
    tools._audit.log.assert_called_once()
    args = tools._audit.log.call_args.args
    return args[0], args[3], args[4] if len(args) > 4 else ""


def _assert_no_provider_call(tools, fake):
    for backend in fake.backends.values():
        assert backend.power_calls == []
        assert backend.state_calls == []
    tools._accounts.service_for.assert_not_called()
    for service in (tools._aws_service, tools._ovh_service, tools._hetzner_service):
        assert service.mock_calls == []


@pytest.mark.parametrize("action", ACTIONS)
def test_the_owning_account_gets_the_native_id(registered_fake, action):  # noqa: F811
    tools = _tools()

    out = _call(tools, action, "lab/web-1")

    assert registered_fake.backends["lab"].power_calls == [("202", PowerAction(action))]
    assert registered_fake.backends["prod"].power_calls == []
    assert out == (
        f"ExampleCloud accepted the request to {action} lab/web-1. "
        "The server's state is now running."
    )
    assert registered_fake.backends["lab"].state_calls == ["202"]
    assert _audit(tools) == (f"server_{action}", True, "")
    assert tools._audit.log.call_args.args[1] == {
        "identifier": "lab/web-1", "account": "lab",
    }


def test_a_matching_account_argument_is_accepted(registered_fake):  # noqa: F811
    tools = _tools()

    _call(tools, "reboot", "examplecloud-101", "PROD")

    assert registered_fake.backends["prod"].power_calls == [("101", PowerAction.REBOOT)]
    assert registered_fake.backends["lab"].power_calls == []


def test_readonly_refuses_before_looking_anything_up(registered_fake):  # noqa: F811
    tools = _tools(guard_level="readonly")

    out = _call(tools, "reboot", "lab/web-1")

    assert out.startswith("Blocked:")
    name, success, reason = _audit(tools)
    assert (name, success) == ("server_reboot", False) and reason
    assert all(b.list_calls == 0 for b in registered_fake.backends.values())
    _assert_no_provider_call(tools, registered_fake)


@pytest.mark.parametrize("identifier", ["", "   "])
def test_no_identifier(registered_fake, identifier):  # noqa: F811
    tools = _tools()

    _call(tools, "stop", identifier)

    assert _audit(tools) == ("server_stop", False, "no_identifier")
    _assert_no_provider_call(tools, registered_fake)


def test_unknown_server(registered_fake):  # noqa: F811
    tools = _tools()

    out = _call(tools, "stop", "nope")

    assert out == "Instance not found: nope"
    assert _audit(tools) == ("server_stop", False, "instance_not_found")
    _assert_no_provider_call(tools, registered_fake)


def test_a_name_two_accounts_hold_is_ambiguous(registered_fake):  # noqa: F811
    tools = _tools()

    out = _call(tools, "reboot", "web-1")

    assert "prod/web-1" in out and "lab/web-1" in out
    assert _audit(tools) == ("server_reboot", False, "ambiguous_instance")
    _assert_no_provider_call(tools, registered_fake)


_PROVIDER_CASES = [
    (AWS_ROW, "aws", {"start": "aws_start_instance", "stop": "aws_stop_instance",
                      "reboot": "aws_reboot_instance"}),
    (OVH_ROW, "ovh", {"start": "ovh_start_instance", "stop": "ovh_stop_instance",
                      "reboot": "ovh_reboot_instance"}),
    (HETZNER_ROW, "hetzner", {"start": "hetzner_power_on", "stop": "hetzner_shutdown",
                              "reboot": "hetzner_reboot"}),
]


@pytest.mark.parametrize("action", ACTIONS)
@pytest.mark.parametrize("row,provider,names", _PROVIDER_CASES, ids=["aws", "ovh", "hetzner"])
def test_a_provider_with_its_own_tools_is_refused(
    registered_fake, row, provider, names, action,  # noqa: F811
):
    tools = _tools(rows={provider: [row]})

    out = _call(tools, action, row["name"])

    assert f"Use the {names[action]} tool" in out
    assert _audit(tools) == (f"server_{action}", False, "use_provider_tool")
    _assert_no_provider_call(tools, registered_fake)


def test_the_refusal_follows_the_server_not_the_text(registered_fake):  # noqa: F811
    # Named like a registered provider's id, but a Hetzner server.
    tools = _tools(rows={"hetzner": [dict(HETZNER_ROW, name="examplecloud-999")]})

    _call(tools, "stop", "examplecloud-999")

    assert _audit(tools) == ("server_stop", False, "use_provider_tool")
    _assert_no_provider_call(tools, registered_fake)


@pytest.mark.parametrize("action", ACTIONS)
@pytest.mark.parametrize(
    "kwargs,identifier",
    [
        ({"rows": {"hetzner-robot": [ROBOT_ROW]}}, "metal-1"),
        ({"custom": [CUSTOM_ROW]}, "box-1"),
        ({"shared": [SHARED_ROW]}, "team-1"),
        ({"rows": {"aws": [UNKNOWN_ROW]}}, "vm-7"),
    ],
    ids=["robot", "custom", "shared", "unknown"],
)
def test_servers_without_power_are_refused(
    registered_fake, kwargs, identifier, action,  # noqa: F811
):
    tools = _tools(**kwargs)

    out = _call(tools, action, identifier)

    assert "cannot be started, stopped or rebooted" in out
    assert _audit(tools) == (f"server_{action}", False, "unsupported_provider")
    _assert_no_provider_call(tools, registered_fake)


@pytest.mark.parametrize(
    "action,wording", [("start", "starting"), ("stop", "stopping")],
)
def test_an_undeclared_action_is_refused(
    tmp_path, monkeypatch, action, wording,
):
    use_private_caches(monkeypatch, tmp_path)
    with fake_provider(frozenset(("list", "power.reboot"))) as fake:
        tools = _tools()

        out = _call(tools, action, "lab/web-1")

        assert out == f"Error: ExampleCloud does not support {wording} a server."
        assert _audit(tools) == (f"server_{action}", False, "unsupported_action")
        _assert_no_provider_call(tools, fake)


def test_no_state_read_without_the_capability(tmp_path, monkeypatch):
    use_private_caches(monkeypatch, tmp_path)
    with fake_provider(frozenset(("list", "power.reboot"))) as fake:
        out = _call(_tools(), "reboot", "lab/web-1")

        assert out == "ExampleCloud accepted the request to reboot lab/web-1."
        assert fake.backends["lab"].state_calls == []


def test_an_account_the_server_is_not_in_is_refused(registered_fake):  # noqa: F811
    tools = _tools()

    out = _call(tools, "reboot", "lab/web-1", "prod")

    assert out == "Error: lab/web-1 is in the account 'lab', not 'prod'."
    _, success, reason = _audit(tools)
    assert not success and reason.startswith("validation: unknown account:")
    _assert_no_provider_call(tools, registered_fake)


def test_an_account_that_does_not_exist_is_refused(registered_fake):  # noqa: F811
    tools = _tools()

    out = _call(tools, "reboot", "lab/web-1", "nope")

    assert "No ExampleCloud account named 'nope'" in out
    _, success, reason = _audit(tools)
    assert not success and reason.startswith("validation: unknown account:")
    _assert_no_provider_call(tools, registered_fake)


def test_no_usable_service_for_the_servers_account(registered_fake):  # noqa: F811
    tools = _tools()
    tools._accounts.service_for = MagicMock(side_effect=UnknownAccountError("gone"))

    out = _call(tools, "reboot", "lab/web-1")

    assert "no account that can act on lab/web-1" in out
    assert _audit(tools) == ("server_reboot", False, "account_unavailable")
    assert all(b.power_calls == [] for b in registered_fake.backends.values())


def test_a_provider_error_is_reported_without_secrets(tmp_path, monkeypatch):
    use_private_caches(monkeypatch, tmp_path)
    with fake_provider(secrets={"lab": ("token-abc123",)}) as fake:
        tools = _tools()
        _run(tools._directory.find("lab/web-1"))
        fake.backends["lab"].fail_with = ProviderError(
            ErrorCode.CONFLICT, "Busy with token-abc123.",
        )

        out = _call(tools, "stop", "lab/web-1")

        assert out == "Error: lab/web-1 could not be stopped. Busy with <redacted>."
        assert _audit(tools) == ("server_stop", False, "provider_error:conflict")
        assert "token-abc123" not in str(tools._audit.log.call_args)


def test_any_other_failure_is_an_api_error(registered_fake):  # noqa: F811
    tools = _tools()
    service = SimpleNamespace(power=AsyncMock(side_effect=RuntimeError("boom\nagain")))
    tools._accounts.service_for = MagicMock(return_value=service)

    out = _call(tools, "start", "lab/web-1")

    assert out == "Error: lab/web-1 could not be started. boom again"
    assert _audit(tools) == ("server_start", False, "api_error: boom again")


def test_an_unreadable_state_does_not_undo_the_success(registered_fake):  # noqa: F811
    tools = _tools()
    service = SimpleNamespace(
        power=AsyncMock(),
        server_state=AsyncMock(
            side_effect=ProviderError(ErrorCode.RATE_LIMITED, "Too many requests."),
        ),
    )
    tools._accounts.service_for = MagicMock(return_value=service)

    out = _call(tools, "start", "lab/web-1")

    assert out == (
        "ExampleCloud accepted the request to start lab/web-1. "
        "Its state could not be read. Too many requests."
    )
    assert _audit(tools) == ("server_start", True, "")


def test_listing_names_registered_providers_and_their_failures(registered_fake):  # noqa: F811
    registered_fake.backends["lab"].fail_with = ProviderError(
        ErrorCode.AUTH_FAILED, "Token refused.",
    )
    tools = _tools()

    out = _run(tools.list_instances())

    assert "prod/web-1" in out
    assert "the ExampleCloud inventory" in out and "Token refused." in out


def test_a_provider_that_cannot_be_listed_keeps_the_other_servers(registered_fake):  # noqa: F811
    for backend in registered_fake.backends.values():
        backend.fail_with = ProviderError(ErrorCode.AUTH_FAILED, "Token refused.")
    tools = _tools(rows={"aws": [AWS_ROW]})

    out = _run(tools.list_instances())

    assert "api-1" in out
    assert "the ExampleCloud inventory" in out and "Token refused." in out


def _leave_an_account_partial(fake, label: str = "lab") -> None:
    """Make *label*'s listing report that part of it could not be read."""
    backend = fake.backends[label]
    backend.complete = False
    backend.problems = [
        ListingProblem("zone b", ErrorCode.PERMISSION_DENIED, "A part could not be read."),
    ]


@pytest.mark.parametrize("reference", ["web-1", "prod/web-1", "WEB-1"])
def test_a_name_is_refused_while_the_list_is_incomplete(registered_fake, reference):  # noqa: F811
    registered_fake.backends["lab"].servers = []
    _leave_an_account_partial(registered_fake)
    tools = _tools()

    out = _call(tools, "stop", reference, "prod" if "/" in reference else "")

    assert out.startswith("Error: nothing was sent. The ExampleCloud list is incomplete (")
    assert "another server may also be named" in out
    assert out.endswith("use its ID: examplecloud-101")
    assert _audit(tools) == ("server_stop", False, "partial_inventory")
    _assert_no_provider_call(tools, registered_fake)


@pytest.mark.parametrize("reference", ["examplecloud-101", "prod/examplecloud-101"])
def test_an_id_still_acts_while_the_list_is_incomplete(registered_fake, reference):  # noqa: F811
    _leave_an_account_partial(registered_fake)
    tools = _tools()

    _call(tools, "stop", reference)

    assert registered_fake.backends["prod"].power_calls == [("101", PowerAction.STOP)]


def test_a_server_not_found_in_an_incomplete_list_says_so(registered_fake):  # noqa: F811
    _leave_an_account_partial(registered_fake)
    tools = _tools()

    out = _call(tools, "stop", "examplecloud-999")

    assert out.startswith("Instance not found: examplecloud-999\n\nWarning: the ExampleCloud ")
    assert "A part could not be read." in out
    assert _audit(tools) == ("server_stop", False, "instance_not_found")


def _cancel_during(tools, service, method: str) -> None:
    """Reboot lab/web-1 and give up while *method* has not answered."""
    async def scenario() -> None:
        started = asyncio.Event()

        async def never_answers(*_args) -> None:
            started.set()
            await asyncio.Event().wait()

        setattr(service, method, never_answers)
        call = asyncio.ensure_future(tools.server_reboot("lab/web-1"))
        await started.wait()
        call.cancel()
        with pytest.raises(asyncio.CancelledError):
            await call

    tools._accounts.service_for = MagicMock(return_value=service)
    _run(scenario())


def test_an_accepted_action_is_recorded_before_its_state_is_read(registered_fake):  # noqa: F811
    tools = _tools()
    _cancel_during(tools, SimpleNamespace(power=AsyncMock()), "server_state")
    assert _audit(tools) == ("server_reboot", True, "")


def test_an_action_nobody_waited_for_is_recorded(registered_fake):  # noqa: F811
    tools = _tools()
    _cancel_during(tools, SimpleNamespace(), "power")
    assert _audit(tools) == ("server_reboot", False, "cancelled")


def test_a_server_without_an_address_shows_its_host_name(registered_fake):  # noqa: F811
    tools = _tools()

    listed = _run(tools.list_instances())
    status = _run(tools.check_status("lab/web-1"))

    lab = next(line for line in listed.splitlines() if line.startswith("lab/web-1"))
    assert "web-1.lab.example" in lab
    assert "Hostname:   web-1.lab.example" in status
    # The other account's server has an address and no host name.
    assert "Hostname" not in _run(tools.check_status("prod/web-1"))


def test_a_server_of_a_registered_provider_can_be_a_bastion(registered_fake):  # noqa: F811
    tools = _tools()
    _run(tools._accounts.fleet(registered_fake.family).fetch_instances_cached())

    _team_rows, rows = _run(tools.connection_rows())

    assert "examplecloud-202" in [row["id"] for row in rows]
