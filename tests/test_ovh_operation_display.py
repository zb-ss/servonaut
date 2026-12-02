"""Demo labels must never become provider mutation targets."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, PropertyMock, patch

import pytest

from servonaut.screens.ovh_manager import OVHManagerScreen
from servonaut.screens.ovh_ip_management import OVHIPManagementScreen
from servonaut.screens.ovh_storage import OVHStorageScreen
from servonaut.services.redaction_service import RedactionService


@pytest.mark.parametrize("is_demo", [False, True])
@pytest.mark.parametrize("attachments", [{"attachedTo": ["12345"]},
                                          {"attachments": [{"serverId": "12345"}]}])
def test_volume_table_keeps_raw_targets_behind_display(is_demo: bool, attachments: dict) -> None:
    screen = OVHStorageScreen()
    volume = {"id": "volume-id", "name": "private-volume", "size": 10,
              **attachments}
    service = SimpleNamespace(list_volumes=AsyncMock(return_value=[volume]))
    app = SimpleNamespace(demo_mode=is_demo, redaction_service=RedactionService())
    # One loaded row keeps the native cursor at its initial numeric index.
    table = MagicMock(cursor_row=0, row_count=1)
    selected = MagicMock()
    widgets = {"#volumes_table": table, "#storage_selected_resource": selected,
               "#read_loading": MagicMock()}
    with (
        patch.object(OVHStorageScreen, "app", new_callable=PropertyMock, return_value=app),
        patch.object(screen, "_get_storage_service", return_value=service),
        patch.object(screen, "_get_project_ids", return_value=["project-id"]),
        patch.object(screen, "query_one", side_effect=lambda selector, *_: widgets[selector]),
    ):
        asyncio.run(screen._load_volumes())
        assert screen._get_selected_volume() is volume
    row = table.add_row.call_args.args
    assert (str(row[0]) != "private-volume") is is_demo
    assert (str(row[4]) != "12345") is is_demo
    assert screen._attachment_instance_ids(screen._volumes[0]) == ["12345"]
    assert screen._volumes[0]["id"] == "volume-id"
    assert screen._volumes[0]["name"] == "private-volume"
    assert screen._volumes[0]["_project_id"] == "project-id"
    service.list_volumes.assert_awaited_once_with("project-id")
    selected.update.assert_called_once()
    display_id = app.redaction_service.redact_name("volume-id") if is_demo else "volume-id"
    assert selected.update.call_args.args[0].plain == (
        f"{row[0]}\n{display_id}\nAttached to: {row[4]}"
    )


@pytest.mark.parametrize("operation", ["attach", "detach", "delete"])
@pytest.mark.parametrize("is_demo", [False, True])
def test_volume_confirmation_preserves_mutation_target(operation: str, is_demo: bool) -> None:
    screen = OVHStorageScreen()
    redactor = RedactionService()
    volume = {"id": "volume-id", "name": "private-volume", "_project_id": "project-id",
              "attachedTo": ["12345"]}
    app = SimpleNamespace(demo_mode=is_demo, redaction_service=redactor,
                          push_screen_wait=AsyncMock(return_value=True), ovh_audit=None)
    supplied_id = redactor.redact_instance_id("12345") if is_demo else "12345"
    widget = SimpleNamespace(value=supplied_id)
    method = "_submit_attach" if operation == "attach" else "_action_" + operation
    api_method = "_" + operation + "_volume"
    with (
        patch.object(OVHStorageScreen, "app", new_callable=PropertyMock, return_value=app),
        patch.object(screen, "_get_selected_volume", return_value=volume),
        patch.object(screen, "query_one", return_value=widget),
        patch.object(screen, "_hide_all_forms"),
        patch.object(screen, "run_worker", side_effect=lambda coro, **kw: asyncio.run(coro)),
        patch.object(screen, api_method, new_callable=AsyncMock) as mutation,
    ):
        getattr(screen, method)()
    confirmation = app.push_screen_wait.call_args.args[0]
    assert ("private-volume" not in str(confirmation._description)) is is_demo
    assert (confirmation._confirm_text != "private-volume") is is_demo
    if operation == "delete":
        mutation.assert_awaited_once_with("project-id", "volume-id", "private-volume")
    else:
        assert ("12345" not in str(confirmation._description)) is is_demo
        mutation.assert_awaited_once_with("project-id", "volume-id", "12345", "private-volume")


@pytest.mark.parametrize("fails", [False, True])
@pytest.mark.parametrize("is_demo", [False, True])
def test_manager_lifecycle_preserves_raw_target(fails: bool, is_demo: bool) -> None:
    screen = OVHManagerScreen()
    # Generated synthetic compact project ID, matching the provider's format.
    identifier = "a" * 32 + "/12345"
    call = AsyncMock(side_effect=RuntimeError(identifier) if fails else None)
    redactor = RedactionService()
    app = SimpleNamespace(demo_mode=is_demo, redaction_service=redactor,
                          ovh_service=SimpleNamespace(start_instance=call), ovh_audit=None)
    # An unnamed row is labelled by the id the table shows: a stand-in in demo mode.
    label = redactor.redact_instance_id(identifier) if is_demo else identifier
    with (
        patch.object(OVHManagerScreen, "app", new_callable=PropertyMock, return_value=app),
        patch.object(screen, "_set_status") as status,
        patch.object(screen, "notify") as notify,
        patch.object(screen, "_load_instances", new_callable=AsyncMock),
    ):
        asyncio.run(screen._do_lifecycle(
            app.ovh_service, "start_instance", identifier, "cloud", label,
        ))
    call.assert_awaited_once_with(identifier, "cloud")
    visible = str(notify.call_args_list) + str(status.call_args_list)
    assert (("a" * 32) not in visible) is is_demo


def test_compact_project_redaction_is_reversible_and_idempotent() -> None:
    service = RedactionService()
    identifier = "a" * 32 + "/12345"
    display = service.redact_instance_id(identifier)
    assert "a" * 32 not in display
    assert service.redact_instance_id(display) == display
    assert service.real_instance_id(display) == identifier


@pytest.mark.parametrize("is_demo", [False, True])
def test_ip_route_masks_cloud_project_without_changing_selection(is_demo: bool) -> None:
    screen = OVHIPManagementScreen()
    project_id = "a" * 32
    screen._ips = [{"ip": "192.0.2.1", "type": "cloud", "routedTo": {"serviceName": project_id}}]
    app = SimpleNamespace(demo_mode=is_demo, redaction_service=RedactionService())
    table = MagicMock()
    with (
        patch.object(OVHIPManagementScreen, "app", new_callable=PropertyMock, return_value=app),
        patch.object(screen, "query_one", return_value=table),
    ):
        screen._populate_table()
    assert (str(table.add_row.call_args.args[2]) != project_id) is is_demo
    assert screen._ips[0]["routedTo"]["serviceName"] == project_id


def _storage_cells(app, volume):
    screen = OVHStorageScreen()
    service = SimpleNamespace(list_volumes=AsyncMock(return_value=[volume]))
    table = MagicMock(cursor_row=0, row_count=1)
    selected = MagicMock()
    widgets = {"#volumes_table": table, "#storage_selected_resource": selected,
               "#read_loading": MagicMock()}
    with (
        patch.object(OVHStorageScreen, "app", new_callable=PropertyMock, return_value=app),
        patch.object(screen, "_get_storage_service", return_value=service),
        patch.object(screen, "_get_project_ids", return_value=["proj-1"]),
        patch.object(screen, "query_one", side_effect=lambda selector, *_: widgets[selector]),
    ):
        asyncio.run(screen._load_volumes())
    return str(table.add_row.call_args.args[4]), selected.update.call_args.args[0].plain


def test_volume_attachment_shows_fleet_server_name() -> None:
    app = SimpleNamespace(demo_mode=False, redaction_service=None,
                          instances=[{"id": "proj-1/uuid-1", "name": "web-1"}])
    cell_text, selected = _storage_cells(app, {"id": "v", "name": "data", "attachedTo": ["uuid-1"]})
    assert cell_text == "web-1"
    assert "web-1 (uuid-1)" in selected


def test_volume_panel_does_not_pass_control_sequences_through() -> None:
    app = SimpleNamespace(demo_mode=False, redaction_service=None,
                          instances=[{"id": "proj-1/uuid-1", "name": "web-1\x1b[8m"}])
    volume = {"id": "v\x1b]52;c;eA==\x07", "name": "data\x1b[8m", "attachedTo": ["uuid-1"]}
    _, selected = _storage_cells(app, volume)
    assert "\x1b" not in selected and "\x07" not in selected
    assert "web-1\\x1b[8m (uuid-1)" in selected


def test_volume_attachment_unknown_server_keeps_raw_id() -> None:
    app = SimpleNamespace(demo_mode=False, redaction_service=None,
                          instances=[{"id": "proj-1/other", "name": "web-1"}])
    cell_text, selected = _storage_cells(app, {"id": "v", "name": "data", "attachedTo": ["uuid-1"]})
    assert cell_text == "uuid-1"
    assert selected.endswith("Attached to: uuid-1")


def test_volume_attachment_demo_mode_hides_real_name() -> None:
    row = {"id": "proj-1/uuid-1", "name": "web-1"}
    app = SimpleNamespace(demo_mode=True, redaction_service=RedactionService(),
                          instances=[{"id": "fake", "name": "fake-name"}],
                          _instances_pristine=[row])
    cell_text, selected = _storage_cells(app, {"id": "v", "name": "data", "attachedTo": ["uuid-1"]})
    assert "web-1" not in cell_text
    assert "web-1" not in selected
    assert "uuid-1" not in cell_text


@pytest.mark.parametrize("known", [True, False])
def test_ip_route_shows_fleet_server_name(known: bool) -> None:
    screen = OVHIPManagementScreen()
    service_name = "vps-0000a001.example.net" if known else "b" * 32
    screen._ips = [{"ip": "192.0.2.1", "type": "failover",
                    "routedTo": {"serviceName": service_name}}]
    app = SimpleNamespace(demo_mode=False, redaction_service=None,
                          instances=[{"id": "vps-0000a001.example.net", "name": "mail-1"}])
    table = MagicMock()
    with (
        patch.object(OVHIPManagementScreen, "app", new_callable=PropertyMock, return_value=app),
        patch.object(screen, "query_one", return_value=table),
    ):
        screen._populate_table()
    assert str(table.add_row.call_args.args[2]) == ("mail-1" if known else service_name)


@pytest.mark.parametrize("has_redactor", [True, False])
def test_ip_route_demo_mode_hides_real_server_name(has_redactor: bool) -> None:
    screen = OVHIPManagementScreen()
    service_name = "vps-0000a001.example.net"
    screen._ips = [{"ip": "192.0.2.1", "type": "failover",
                    "routedTo": {"serviceName": service_name}}]
    app = SimpleNamespace(
        demo_mode=True,
        redaction_service=RedactionService() if has_redactor else None,
        instances=[{"id": "fake", "name": "fake-name"}],
        _instances_pristine=[{"id": service_name, "name": "mail-1"}],
    )
    table = MagicMock()
    with (
        patch.object(OVHIPManagementScreen, "app", new_callable=PropertyMock, return_value=app),
        patch.object(screen, "query_one", return_value=table),
    ):
        screen._populate_table()
    cell = str(table.add_row.call_args.args[2])
    assert "mail-1" not in cell
    assert service_name not in cell
    if not has_redactor:
        assert cell == "Hidden"
