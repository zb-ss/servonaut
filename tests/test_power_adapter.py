"""The power adapters: which row gets one, and what each one calls and says."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from servonaut.providers.cached import CachedProvider
from servonaut.providers.contract import PowerAction
from servonaut.screens import _power_adapter
from servonaut.screens._power_adapter import (
    ContractPowerAdapter,
    EC2PowerAdapter,
    HetznerPowerAdapter,
    power_adapter,
)
from servonaut.services.aws_audit import AWSAuditLogger
from servonaut.services.aws_service import AWSService
from servonaut.services.hetzner_service import HetznerService
from tests.contract_fakes import fake_provider

_EC2_ROW = {"id": "i-0123456789abcdef0", "name": "web-1", "region": "eu-west-1"}
_HETZNER_ROW = {"id": "101", "name": "web-2", "is_hetzner": True}
_CONTRACT_ROW = {"id": "examplecloud-101", "native_id": "101", "provider": "examplecloud"}


def _app() -> SimpleNamespace:
    return SimpleNamespace(aws_audit=MagicMock(spec=AWSAuditLogger), demo_mode=False)


@pytest.mark.parametrize(
    "row",
    [
        {"id": "vm-7", "provider": "examplecloud"},
        {"id": "101", "is_hetzner_robot": True},
        {"id": "custom-1", "is_custom": True},
        {"id": "i-0123456789abcdef0", "is_shared": True},
    ],
    ids=["unregistered", "robot", "custom", "shared"],
)
def test_rows_that_cannot_be_powered_get_no_adapter(row: dict) -> None:
    assert power_adapter(_app(), row) is None


def test_a_provider_without_power_capabilities_gets_no_adapter() -> None:
    with fake_provider(capabilities=frozenset(("list", "state"))):
        assert power_adapter(_app(), _CONTRACT_ROW) is None


@pytest.mark.parametrize(
    "row, kind, title, label",
    [
        (_EC2_ROW, EC2PowerAdapter, "AWS", "AWS EC2"),
        (_HETZNER_ROW, HetznerPowerAdapter, "Hetzner", "Hetzner Cloud"),
    ],
    ids=["ec2", "hetzner"],
)
def test_built_in_providers_offer_all_actions(row, kind, title, label) -> None:
    adapter = power_adapter(_app(), row)

    assert type(adapter) is kind
    assert (adapter.title, adapter.progress_label) == (title, label)
    assert adapter.actions == ("start", "stop", "reboot")
    assert adapter.card_title() == f"[bold]{title}[/bold]"


def test_a_contract_adapter_offers_only_the_declared_actions() -> None:
    with fake_provider(capabilities=frozenset(("list", "power.reboot"))):
        adapter = power_adapter(_app(), _CONTRACT_ROW)

        assert type(adapter) is ContractPowerAdapter
        assert adapter.actions == ("reboot",)
        assert adapter.reads_state is False
        assert adapter.progress_label == adapter.title == "ExampleCloud"
        assert adapter.card_title().plain == "ExampleCloud"
        assert list(adapter.button_states("running")) == ["reboot"]


@pytest.mark.parametrize(
    "action, method",
    [("start", "start_instance"), ("stop", "stop_instance"), ("reboot", "reboot_instance")],
)
@pytest.mark.asyncio
async def test_ec2_calls_the_service_with_id_and_region(action: str, method: str) -> None:
    app = _app()
    service = MagicMock(spec=AWSService)
    adapter = power_adapter(app, _EC2_ROW)

    await adapter.run(action, service, _EC2_ROW)
    adapter.audit(action, _EC2_ROW, _EC2_ROW)

    getattr(service, method).assert_awaited_once_with("i-0123456789abcdef0", "eu-west-1")
    app.aws_audit.log_action.assert_called_once_with(
        action=method,
        target="i-0123456789abcdef0",
        details={"region": "eu-west-1"},
        confirmed=True,
    )


@pytest.mark.asyncio
async def test_ec2_reads_the_state_by_id_and_region() -> None:
    service = MagicMock(spec=AWSService)
    service.get_instance_state.return_value = "Running"
    adapter = power_adapter(_app(), _EC2_ROW)

    raw = await adapter.read_state(service, _EC2_ROW)

    assert adapter.normalize(raw) == "running"
    service.get_instance_state.assert_awaited_once_with("i-0123456789abcdef0", "eu-west-1")


@pytest.mark.parametrize(
    "action, method", [("start", "power_on"), ("stop", "shutdown"), ("reboot", "reboot")],
)
@pytest.mark.asyncio
async def test_hetzner_calls_the_service_with_the_id_and_keeps_no_audit(
    action: str, method: str,
) -> None:
    app = _app()
    service = MagicMock(spec=HetznerService)
    service.fetch_server_status.return_value = "off"
    adapter = power_adapter(app, _HETZNER_ROW)

    await adapter.run(action, service, _HETZNER_ROW)
    adapter.audit(action, _HETZNER_ROW, _HETZNER_ROW)
    raw = await adapter.read_state(service, _HETZNER_ROW)

    getattr(service, method).assert_awaited_once_with("101")
    service.power_off.assert_not_awaited()
    service.fetch_server_status.assert_awaited_once_with("101")
    assert adapter.normalize(raw) == "stopped"
    assert app.aws_audit.method_calls == []


@pytest.mark.asyncio
async def test_contract_passes_the_row_and_action_to_the_provider() -> None:
    app = _app()
    service = MagicMock(spec=CachedProvider)
    service.server_state.return_value = "pending"
    with fake_provider():
        adapter = power_adapter(app, _CONTRACT_ROW)
        for action in ("start", "stop", "reboot"):
            await adapter.run(action, service, _CONTRACT_ROW)
            adapter.audit(action, _CONTRACT_ROW, _CONTRACT_ROW)
        state = await adapter.read_state(service, _CONTRACT_ROW)

    assert [call.args for call in service.power.await_args_list] == [
        (_CONTRACT_ROW, PowerAction.START),
        (_CONTRACT_ROW, PowerAction.STOP),
        (_CONTRACT_ROW, PowerAction.REBOOT),
    ]
    assert state == "pending"
    assert app.aws_audit.method_calls == []


def test_contract_states() -> None:
    with fake_provider():
        adapter = power_adapter(_app(), _CONTRACT_ROW)

    assert adapter.normalize("unknown") is None
    assert adapter.normalize("shutting-down") == "shutting-down"
    assert not adapter.is_terminated("shutting-down")
    assert adapter.is_terminated("terminated")
    for action in ("start", "stop", "reboot"):
        assert not adapter.settled(action, "shutting-down")
        assert adapter.keep_polling(action, "shutting-down")
    assert adapter.settled("stop", "stopped") and adapter.settled("stop", "terminated")
    assert adapter.settled("start", "running") and adapter.settled("reboot", "running")
    assert adapter.button_states("shutting-down") == dict.fromkeys(
        ("start", "stop", "reboot"), (False, "Server is currently shutting-down."),
    )


def test_ec2_still_counts_shutting_down_as_terminated() -> None:
    adapter = power_adapter(_app(), _EC2_ROW)

    assert adapter.is_terminated("shutting-down")
    assert adapter.settled("stop", "shutting-down")


def test_which_actions_ask_first() -> None:
    with fake_provider():
        contract = power_adapter(_app(), _CONTRACT_ROW)
    for row in (_EC2_ROW, _HETZNER_ROW):
        builtin = power_adapter(_app(), row)
        assert builtin.confirmation("start", "web-1") is None
        for action in ("stop", "reboot"):
            assert builtin.confirmation(action, "web-1") == contract.confirmation(action, "web-1")

    assert contract.confirmation("start", "web-1") == "This server will be powered on."


def test_messages_name_the_server() -> None:
    adapter = power_adapter(_app(), _EC2_ROW)

    assert adapter.done_message("reboot", "web-{1}") == "Reboot sent to web-{1}."
    assert adapter.failed_message("stop", "web-1", "locked") == "Could not stop web-1: locked"
    assert adapter.unsettled_message("start", "web-1", "pending") == (
        "Start for web-1 is still in progress (pending); "
        "the instance list will update on refresh."
    )


class _ReleasesAddress(ContractPowerAdapter):
    def provider_confirmation(self, action: str, server: str):
        if action == "stop":
            return "Stopping {server} can release its public IP.".format(server=server)
        return None


def test_a_built_in_provider_adds_a_sentence_to_its_confirmation(monkeypatch) -> None:
    monkeypatch.setitem(_power_adapter.BUILTIN_ADAPTERS, "gcp", _ReleasesAddress)
    adapter = power_adapter(_app(), {"id": "gcp-1", "provider": "gcp"})

    assert adapter.confirmation("stop", "web-1") == (
        "This server will shut down and drop any active sessions.\n\n"
        "Stopping web-1 can release its public IP."
    )
    assert adapter.confirmation("reboot", "web-1") == (
        "Active sessions will disconnect while the server restarts."
    )


def test_google_cloud_says_what_stop_and_reboot_really_do() -> None:
    adapter = power_adapter(_app(), {"id": "gcp-1", "provider": "gcp"})

    assert adapter.confirmation("start", "web-1") == "This server will be powered on."
    assert adapter.confirmation("stop", "web-1") == (
        "This server will shut down and drop any active sessions.\n\n"
        "If this server has a temporary public IP address, Google Cloud releases it "
        "now and assigns a different one at the next start. A reserved address stays."
    )
    assert adapter.confirmation("reboot", "web-1") == (
        "Active sessions will disconnect while the server restarts.\n\n"
        "Google Cloud resets the server like a power cycle. The operating system is "
        "not shut down first, so unsaved data in memory is lost."
    )


def test_azure_says_what_stop_really_does() -> None:
    adapter = power_adapter(_app(), {"id": "azure-1", "provider": "azure"})

    assert adapter.confirmation("start", "web-1") == "This server will be powered on."
    assert adapter.confirmation("stop", "web-1") == (
        "This server will shut down and drop any active sessions.\n\n"
        "Azure deallocates the server: the machine is not billed while it is stopped, "
        "but its disks still are. A dynamic public IP address is released, so the "
        "server may get a different one at the next start. Data on the temporary disk "
        "is lost."
    )
    assert adapter.confirmation("reboot", "web-1") == (
        "Active sessions will disconnect while the server restarts."
    )


def test_a_connector_cannot_supply_confirmation_text(monkeypatch) -> None:
    monkeypatch.setitem(_power_adapter.BUILTIN_ADAPTERS, "examplecloud", _ReleasesAddress)
    with fake_provider():
        adapter = power_adapter(_app(), _CONTRACT_ROW)

    assert type(adapter) is ContractPowerAdapter


def test_only_a_registered_provider_acts_on_an_unreported_state() -> None:
    with fake_provider():
        contract = power_adapter(_app(), _CONTRACT_ROW)

    assert contract.reads_on_open("unknown") and contract.reads_on_open("pending")
    assert contract.button_states("unknown") == dict.fromkeys(
        ("start", "stop", "reboot"),
        (True, "The provider did not report the state of this server."),
    )
    for row in (_EC2_ROW, _HETZNER_ROW):
        builtin = power_adapter(_app(), row)
        assert not builtin.reads_on_open("unknown")
        assert {allowed for allowed, _ in builtin.button_states("unknown").values()} == {False}
