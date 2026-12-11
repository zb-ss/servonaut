"""Ordinary creation cannot bypass the reviewed repeat of a prior launch."""

from io import StringIO
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from textual.widgets import Button, DataTable, Input

from servonaut.cli import hetzner as cli_hetzner
from servonaut.screens.confirm_action import ConfirmActionScreen
from servonaut.screens.hetzner_create import HetznerCreateScreen
from servonaut.screens.instance_list import InstanceListScreen
from servonaut.services.hetzner_service import HetznerError, HetznerService
from servonaut.utils.hetzner_recovery_acknowledgement import operator_disposition
from tests._async_bounds import wait_for_screen_ready, wait_until
from tests.test_hetzner_cli import _TerminalStdin, _make_parser, _run_cli
from tests.test_hetzner_service import _bound_server, _make_config
from tests.test_hetzner_tools import _make_tools
from tests.test_workspace_cloud_managers import _CloudApp, _ready

_REVIEW = "Review and confirm the current price"
_PRICE = "6.12"


@pytest.fixture
def prior_launch(tmp_path, monkeypatch):
    pytest.importorskip("hcloud")
    monkeypatch.setattr("servonaut.config.manager.CONFIG_DIR", tmp_path)
    config = _make_config(
        tmp_path, recovery_project_id="1" * 32,
        default_server_type="small", default_image="Linux", default_location="local",
    )
    service = HetznerService(config, allow_ambient_token=False)
    client = MagicMock()
    client.servers.create.side_effect = lambda **args: SimpleNamespace(server=_bound_server(name=args["name"]))
    monkeypatch.setattr(service, "_get_image_action_client", lambda **_: client)
    monkeypatch.setattr(service, "_resolve_ssh_keys", lambda _: [SimpleNamespace(id=1, name="example-key")])
    monkeypatch.setattr(service, "_wait_for_created_server", AsyncMock(return_value=_bound_server(name="web-1")))
    client.server_types.get_by_name.return_value = SimpleNamespace(id=2, name="small", architecture="x86")
    client.images.get_all.return_value = [SimpleNamespace(id=3, name="Linux", architecture="x86")]
    client.locations.get_by_name.return_value = SimpleNamespace(id=4, name="local")

    def request(*, method, url, params=None):
        assert method == "GET"
        if url == "/servers":
            assert params["name"].casefold() in {"web-1", "web-2"}
            return {"servers": [], "meta": {"pagination": {"page": 1, "next_page": None, "total_entries": 0}}}
        assert url == "/pricing"
        return {"pricing": {"currency": "USD", "server_types": [{"name": "small", "prices": [
            {"location": "local", "price_monthly": {"gross": _PRICE}},
        ]}]}}

    client.request.side_effect = request
    journal = service._image_recovery_journal()
    receipt = journal.prepare("clone", "web-1", marker=None, server_id=None, image_id=51, name="web-1")
    assert journal.claim(receipt, "fixture-request")
    review = {
        "marker": receipt["marker"], "target": "web-1", "operation": "clone", "account": "example",
        "family": "cloud", "proof_mode": "exact_credentials", "receipt_digest": "fixture-receipt",
    }
    journal.acknowledge(
        receipt, lambda current: operator_disposition(review, journal.summary(current), surface="cli", provider_ids=[]),
        audit_path=str(tmp_path / "ack.jsonl"),
    )
    return service, client


def test_cli_yes_cannot_bypass_paid_repeat_review(prior_launch, monkeypatch) -> None:
    service, client = prior_launch
    monkeypatch.setattr(cli_hetzner, "_build_service", lambda _: service)
    code, _, err = _run_cli(_make_parser(), ["hetzner", "create", "WEB-1", "--yes", "--no-wait"])
    assert code == cli_hetzner._EXIT_GENERIC_ERROR and _REVIEW in err
    client.servers.create.assert_not_called()
    code, out, _ = _run_cli(_make_parser(), ["hetzner", "create", "web-2", "--yes", "--no-wait"])
    assert code == cli_hetzner._EXIT_SUCCESS and "web-2" in out
    client.servers.create.assert_called_once()


@pytest.mark.asyncio
async def test_mcp_create_cannot_bypass_paid_repeat_review(prior_launch) -> None:
    service, client = prior_launch
    tools = _make_tools(hetzner_service=service)
    result = await tools.hetzner_create_server("web-1", wait_until_running=False)
    assert _REVIEW in result
    client.servers.create.assert_not_called()


@pytest.mark.parametrize(("stdin", "exit_code"), [
    (StringIO("create web-1\n"), cli_hetzner._EXIT_DECLINED),
    (_TerminalStdin("y\n"), cli_hetzner._EXIT_DECLINED),
    (_TerminalStdin("create web-1\n"), cli_hetzner._EXIT_SUCCESS),
])
def test_cli_repeat_requires_the_exact_phrase_on_a_terminal(prior_launch, monkeypatch, stdin, exit_code) -> None:
    service, client = prior_launch
    monkeypatch.setattr(cli_hetzner, "_build_service", lambda _: service)
    monkeypatch.setattr("sys.stdin", stdin)
    code, out, err = _run_cli(_make_parser(), ["hetzner", "create", "web-1", "--no-wait"])
    assert code == exit_code, err
    if stdin.isatty():
        assert f"{_PRICE} USD/month gross" in out
        assert "The original server may exist and be billed" in out
    if exit_code == cli_hetzner._EXIT_SUCCESS:
        client.servers.create.assert_called_once()
        created = client.servers.create.call_args.kwargs
        assert [created[key].id for key in ("server_type", "image", "location")] == [2, 3, 4]
    else:
        client.servers.create.assert_not_called()


@pytest.mark.asyncio
async def test_repeat_declines_when_the_price_changes_after_confirmation(prior_launch, monkeypatch) -> None:
    service, client = prior_launch

    def confirm(summary: dict) -> bool:
        assert summary["monthly_price_gross"] == _PRICE
        monkeypatch.setattr(service, "_grouped_create_monthly_price", lambda *_: ("7.50", "USD"))
        return True

    with pytest.raises(HetznerError, match="catalog or price changed"):
        await service.create_server("web-1", confirm=confirm, review_stock_repeat=True)
    client.servers.create.assert_not_called()


@pytest.mark.asyncio
async def test_repeat_requires_a_current_base_price_before_confirmation(prior_launch, monkeypatch) -> None:
    service, client = prior_launch
    confirm = MagicMock()
    monkeypatch.setattr(service, "_grouped_create_monthly_price", lambda *_: (None, None))
    with pytest.raises(HetznerError, match="current price is unavailable"):
        await service.create_server("web-1", confirm=confirm, review_stock_repeat=True)
    confirm.assert_not_called()
    client.servers.create.assert_not_called()


@pytest.mark.asyncio
async def test_grouped_repeat_requires_a_current_base_price_before_confirmation(prior_launch, monkeypatch) -> None:
    service, client = prior_launch
    confirm = MagicMock(return_value=True)
    monkeypatch.setattr(service, "_review_placement_for_create", lambda _client, group_id: {
        "id": group_id, "name": "spread-1",
    })
    monkeypatch.setattr(service, "_grouped_create_monthly_price", lambda *_: (None, None))
    with pytest.raises(HetznerError, match="current price is unavailable"):
        await service.create_server("web-1", confirm=confirm, placement_group_id=7)
    confirm.assert_not_called()
    client.servers.create.assert_not_called()


@pytest.mark.asyncio
async def test_first_wizard_launch_can_confirm_without_a_quote(prior_launch, monkeypatch) -> None:
    service, client = prior_launch
    monkeypatch.setattr(service, "_grouped_create_monthly_price", lambda *_: (None, None))
    review = await service.get_server_launch_review("web-2", "small", "Linux", "local", grouped=False)
    assert review.quote == (None, None) and review.recovery_fingerprint is None

    result = await service.create_server(
        "web-2", wait_until_running=False, confirm=lambda _: True, expected_launch_review=review,
    )

    assert result["name"] == "web-2"
    client.servers.create.assert_called_once()


@pytest.mark.asyncio
@pytest.mark.usefixtures("navigation_open")
@pytest.mark.parametrize("changed", [None, "catalog", "history"])
async def test_wizard_requires_current_price_and_typed_repeat_approval(prior_launch, monkeypatch, changed) -> None:
    service, client = prior_launch
    app = _CloudApp(HetznerCreateScreen)
    app.hetzner_service.create_server = service.create_server
    app.hetzner_service.get_server_launch_review = service.get_server_launch_review
    app.hetzner_service.get_grouped_server_monthly_price = service.get_grouped_server_monthly_price
    async with app.run_test(size=(160, 50)):
        screen = await _ready(app, "hetzner_types_table")
        for table_id in ("hetzner_types_table", "hetzner_images_table", "hetzner_locations_table", "hetzner_keys_table"):
            await wait_until(lambda t=table_id: screen.query_one(f"#{t}", DataTable).row_count)
        screen.query_one("#hetzner_input_name", Input).value = "web-1"
        screen.query_one("#btn_hetzner_create_submit", Button).press()
        modal = await wait_for_screen_ready(app, ConfirmActionScreen, required=("#confirm_input", "#btn_confirm"))
        assert any(f"{_PRICE} USD/month gross" in item for item in modal._consequences)
        assert any("original server may exist and be billed" in item for item in modal._consequences)
        confirm = modal.query_one("#btn_confirm", Button)
        entry = modal.query_one("#confirm_input", Input)
        entry.value = "create"
        assert confirm.disabled
        client.servers.create.assert_not_called()
        if changed == "catalog":
            client.locations.get_by_name.return_value.id += 1
        elif changed == "history":
            monkeypatch.setattr(service, "_refuse_unresolved_server_launch", lambda _: "new-disposition-set")
        entry.value = "create another server"
        await wait_until(lambda: not confirm.disabled)
        confirm.press()
        if changed:
            problem = "catalog or price changed" if changed == "catalog" else "launch history changed"
            await wait_until(lambda: any(problem in notice.message for notice in app._notifications))
            assert app.screen is screen
            client.servers.create.assert_not_called()
        else:
            await wait_until(lambda: client.servers.create.call_count == 1)
            await wait_for_screen_ready(app, InstanceListScreen, required=("#nav_hetzner_manage",))
