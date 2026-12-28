"""Tests for :class:`servonaut.screens.bw_vault_manager.BwVaultManagerScreen`.

Covers the N-lookup join (vault items × referencing instances × verify status),
the verify/servers cell formatting, the entitlement gate, and a ``run_test``
pilot smoke that an entitled+unlocked session renders the joined table.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from servonaut.screens.bw_vault_manager import _VERIFY_WORD, BwVaultManagerScreen
from servonaut.services import bw_ssh_config_service
from servonaut.services.bw_session_service import BwAuthState, BwItemSummary
from servonaut.services.vault.personal_targets import custom_binding_id

COLO = {"id": "custom-web-1", "name": "web-1", "provider": "Colo", "is_custom": True}
LEGACY = {"id": "custom-web-2", "name": "web-2", "provider": "Hetzner", "is_custom": True}


def _ref(item_id="ssh-1", instance_id="i-1", name="web-1", status="verified"):
    return {"item_id": item_id, "provider": "aws", "instance_id": instance_id,
            "name": name, "verify_status": status}


_THEME = {"text-success": "#8AD4A1", "text-error": "#D17E92", "text-warning": "#FFC473"}


def _verify_cell(refs):
    """The verify cell the screen draws, under a fixed theme."""
    screen = MagicMock()
    screen.app.get_css_variables.return_value = _THEME
    return BwVaultManagerScreen._verify_cell(screen, refs)


class TestCells:
    def test_verify_cell_all_verified_green(self):
        cell = _verify_cell([_ref(status="verified")])
        assert cell.plain == "verified" and cell.style == "#8AD4A1"

    def test_verify_cell_failed_red(self):
        cell = _verify_cell(
            [_ref(status="verified"), _ref(status="auth_failed")]
        )
        assert cell.plain == "auth_failed" and cell.style == "#D17E92"

    def test_verify_cell_none_is_dash(self):
        assert _verify_cell([]).plain == "—"

    def test_verify_cell_unknown_is_unverified(self):
        cell = _verify_cell([_ref(status=None)])
        assert cell.plain == "unverified" and cell.style == "#FFC473"

    def test_servers_cell_counts_and_truncates(self):
        refs = [_ref(instance_id=f"i-{n}", name=f"web-{n}") for n in range(5)]
        cell = BwVaultManagerScreen._servers_cell(refs, None)
        assert cell.startswith("5:")
        assert "+2" in cell  # only first 3 shown

    def test_servers_cell_empty(self):
        assert "—" in BwVaultManagerScreen._servers_cell([], None)

    def test_short_id(self):
        assert BwVaultManagerScreen._short_id("a1b2c3d4-e5f6-7890") == "a1b2c3d4…"
        assert BwVaultManagerScreen._short_id("abc123") == "abc123"


class TestEntitlementGate:
    def test_unentitled_sets_upgrade_status_and_no_worker(self):
        screen = BwVaultManagerScreen()
        screen._set_status = MagicMock()
        screen.run_worker = MagicMock()
        app = MagicMock()
        app.entitlement_guard.check.return_value = (False, "Solo required")
        with patch.object(type(screen), "app", property(lambda self: app)):
            screen._refresh()
        screen.run_worker.assert_not_called()
        msg = screen._set_status.call_args.args[0]
        assert "Upgrade required" in msg

    def test_entitled_starts_worker(self):
        screen = BwVaultManagerScreen()
        screen._set_status = MagicMock()
        screen.run_worker = MagicMock()
        app = MagicMock()
        app.entitlement_guard.check.return_value = (True, "OK")
        app.bw_session_service = MagicMock()
        with patch.object(type(screen), "app", property(lambda self: app)):
            screen._refresh()
        screen.run_worker.assert_called_once()
        # Close the un-awaited coroutine handed to the mocked run_worker.
        coro = screen.run_worker.call_args.args[0]
        if asyncio.iscoroutine(coro):
            coro.close()


class TestJoin:
    def test_n_lookup_groups_instances_by_item(self):
        screen = BwVaultManagerScreen()
        bw_cfg = MagicMock()
        bw_cfg.get_personal_config = AsyncMock(return_value=None)
        bw_cfg.list_personal_instances = AsyncMock(
            return_value=[
                {"provider": "aws", "instance_id": "i-1", "ssh_verify_status": "verified"},
                {"provider": "aws", "instance_id": "i-2", "ssh_verify_status": "not_found"},
                {"provider": "ovh", "instance_id": "i-3", "ssh_verify_status": "verified"},
            ]
        )

        async def _ref_lookup(provider, instance_id):
            mapping = {
                "i-1": "ssh-A",
                "i-2": "ssh-A",  # two servers share one key
                "i-3": "ssh-B",
            }
            return {"ssh_credential_ref": {"item_id": mapping[instance_id]}}

        bw_cfg.get_personal_instance_ref = AsyncMock(side_effect=_ref_lookup)

        app = MagicMock()
        app.bw_ssh_config_service = bw_cfg
        app.instances = [
            {"id": "i-1", "name": "web-1"},
            {"id": "i-2", "name": "web-2"},
            {"id": "i-3", "name": "db-1"},
        ]
        with patch.object(type(screen), "app", property(lambda self: app)):
            grouped = asyncio.run(screen._join_referencing_instances())

        assert set(grouped) == {"ssh-A", "ssh-B"}
        assert len(grouped["ssh-A"]) == 2
        assert {r["instance_id"] for r in grouped["ssh-A"]} == {"i-1", "i-2"}
        assert grouped["ssh-A"][0]["name"] in {"web-1", "web-2"}
        assert grouped["ssh-B"][0]["instance_id"] == "i-3"

    def _join(self, rollup, instances):
        screen = BwVaultManagerScreen()
        bw_cfg = MagicMock()
        bw_cfg.get_personal_config = AsyncMock(return_value=None)
        bw_cfg.list_personal_instances = AsyncMock(return_value=rollup)
        bw_cfg.get_personal_instance_ref = AsyncMock(
            return_value={"ssh_credential_ref": {"item_id": "ssh-A"}}
        )
        app = MagicMock()
        app.bw_ssh_config_service = bw_cfg
        app.instances = instances
        with patch.object(type(screen), "app", property(lambda self: app)):
            return asyncio.run(screen._join_referencing_instances())

    def test_custom_rollup_row_shows_server_name(self):
        rid = custom_binding_id("web-1")
        grouped = self._join([{"provider": "custom", "instance_id": rid}], [dict(COLO)])
        assert grouped["ssh-A"][0]["name"] == "web-1"

    def test_legacy_rollup_row_shows_server_name(self):
        grouped = self._join(
            [{"provider": "hetzner", "instance_id": "custom-web-2"}], [dict(LEGACY)]
        )
        assert grouped["ssh-A"][0]["name"] == "web-2"

    def test_unmatched_rollup_row_keeps_instance_id(self):
        grouped = self._join([{"provider": "custom", "instance_id": "zz"}], [dict(COLO)])
        assert grouped["ssh-A"][0]["name"] == "zz"

    def test_edit_ref_finds_custom_instance(self):
        screen = BwVaultManagerScreen()
        rid = custom_binding_id("web-1")
        app = MagicMock()
        app.instances = [dict(COLO)]
        screen._rows = [{"refs": [{"provider": "custom", "instance_id": rid}]}]
        seen = []
        with patch.object(type(screen), "app", property(lambda self: app)), \
                patch.object(screen, "_selected_row", return_value=screen._rows[0]), \
                patch.object(screen, "run_worker") as run_worker, \
                patch.object(screen, "_do_edit_ref", new=lambda i: seen.append(i)):
            screen.action_edit_ref()
        assert seen == [COLO]
        run_worker.assert_called_once()

    def _edit(self, instance):
        screen = BwVaultManagerScreen()
        bw_cfg = MagicMock()
        bw_cfg.get_personal_instance_ref = AsyncMock(side_effect=[None, {"x": 1}])
        app = MagicMock()
        app.bw_ssh_config_service = bw_cfg
        app.push_screen_wait = AsyncMock(return_value=False)
        modal = MagicMock()
        with patch.object(type(screen), "app", property(lambda self: app)), \
                patch("servonaut.screens.ssh_ref_editor.SshRefEditorModal", modal):
            asyncio.run(screen._do_edit_ref(instance))
        return bw_cfg, modal

    def test_do_edit_ref_looks_up_custom_key(self):
        bw_cfg, _ = self._edit(dict(COLO))
        assert bw_cfg.get_personal_instance_ref.await_args_list[0].args == (
            "custom", custom_binding_id("web-1"),
        )

    def test_do_edit_ref_falls_back_to_legacy_key(self):
        bw_cfg, modal = self._edit(dict(LEGACY))
        calls = [c.args for c in bw_cfg.get_personal_instance_ref.await_args_list]
        assert calls == [("custom", custom_binding_id("web-2")), ("hetzner", "custom-web-2")]
        assert modal.call_args.kwargs["existing_ref"] == {"x": 1}

    def test_no_config_service_returns_empty(self):
        screen = BwVaultManagerScreen()
        app = MagicMock()
        app.bw_ssh_config_service = None
        with patch.object(type(screen), "app", property(lambda self: app)):
            grouped = asyncio.run(screen._join_referencing_instances())
        assert grouped == {}

    def test_caches_vault_base_from_config(self):
        screen = BwVaultManagerScreen()
        bw_cfg = MagicMock()
        bw_cfg.get_personal_config = AsyncMock(
            return_value={"config": {"vault_url": "https://vault.example.com/"}}
        )
        bw_cfg.list_personal_instances = AsyncMock(return_value=[])
        app = MagicMock()
        app.bw_ssh_config_service = bw_cfg
        app.instances = []
        with patch.object(type(screen), "app", property(lambda self: app)):
            asyncio.run(screen._join_referencing_instances())
        assert screen._vault_base == "https://vault.example.com"


class TestImportKeysAction:
    def test_import_binding_present(self):
        keys = [b.key for b in BwVaultManagerScreen.BINDINGS]
        assert "a" in keys

    def test_button_maps_to_action(self):
        screen = BwVaultManagerScreen()
        screen.action_import_keys = MagicMock()
        screen.on_button_pressed(
            SimpleNamespace(button=SimpleNamespace(id="btn_bw_vault_import"))
        )
        screen.action_import_keys.assert_called_once()

    def test_no_service_notifies_and_no_worker(self):
        screen = BwVaultManagerScreen()
        screen.run_worker = MagicMock()
        app = MagicMock()
        app.entitlement_guard.check.return_value = (True, "OK")
        app.bw_session_service = None
        with patch.object(type(screen), "app", property(lambda self: app)):
            screen.action_import_keys()
        screen.run_worker.assert_not_called()
        kwargs = app.notify.call_args.kwargs
        assert kwargs.get("markup") is False

    def test_service_present_starts_worker(self):
        screen = BwVaultManagerScreen(session_service=MagicMock())
        screen.run_worker = MagicMock()
        app = MagicMock()
        app.entitlement_guard.check.return_value = (True, "OK")
        with patch.object(type(screen), "app", property(lambda self: app)):
            screen.action_import_keys()
        screen.run_worker.assert_called_once()
        # Own worker group — must NOT share (and cancel) the _load group.
        assert screen.run_worker.call_args.kwargs.get("group") == "bw_vault_import"
        coro = screen.run_worker.call_args.args[0]
        if asyncio.iscoroutine(coro):
            coro.close()

    def test_unentitled_blocks_import_and_no_worker(self):
        screen = BwVaultManagerScreen(session_service=MagicMock())
        screen.run_worker = MagicMock()
        app = MagicMock()
        app.entitlement_guard.check.return_value = (False, "Solo required")
        with patch.object(type(screen), "app", property(lambda self: app)):
            screen.action_import_keys()
        screen.run_worker.assert_not_called()
        args, kwargs = app.notify.call_args
        assert "Upgrade required" in args[0]
        assert kwargs.get("markup") is False

    def test_no_guard_blocks_import_and_no_worker(self):
        screen = BwVaultManagerScreen(session_service=MagicMock())
        screen.run_worker = MagicMock()
        app = MagicMock(spec=["notify"])  # no entitlement_guard attribute
        with patch.object(type(screen), "app", property(lambda self: app)):
            screen.action_import_keys()
        screen.run_worker.assert_not_called()
        assert app.notify.called

    def test_import_already_running_no_second_worker(self):
        screen = BwVaultManagerScreen(session_service=MagicMock())
        screen.run_worker = MagicMock()
        screen._import_running = True
        app = MagicMock()
        app.entitlement_guard.check.return_value = (True, "OK")
        with patch.object(type(screen), "app", property(lambda self: app)):
            screen.action_import_keys()
        screen.run_worker.assert_not_called()

    def test_import_while_loading_warns_and_no_worker(self):
        # A still-running _load may be about to push its own unlock modal —
        # starting the import gate now would stack a second one.
        screen = BwVaultManagerScreen(session_service=MagicMock())
        screen.run_worker = MagicMock()
        screen._loading = True
        app = MagicMock()
        app.entitlement_guard.check.return_value = (True, "OK")
        with patch.object(type(screen), "app", property(lambda self: app)):
            screen.action_import_keys()
        screen.run_worker.assert_not_called()
        assert screen._import_running is False
        args, kwargs = app.notify.call_args
        assert "loading" in args[0]
        assert kwargs.get("markup") is False

    def test_refused_unlock_returns_without_picker(self):
        svc = MagicMock()
        svc.status = AsyncMock(return_value=BwAuthState.LOCKED)
        screen = BwVaultManagerScreen(session_service=svc)
        app = MagicMock()
        app.push_screen_wait = AsyncMock(return_value=False)  # user refused unlock
        with patch.object(type(screen), "app", property(lambda self: app)):
            asyncio.run(screen._do_import_keys())
        # Only the unlock modal was pushed — no dir picker, no import modal.
        assert app.push_screen_wait.await_count == 1
        kwargs = app.notify.call_args.kwargs
        assert kwargs.get("markup") is False

    @pytest.mark.parametrize(
        "state,fragment",
        [
            (BwAuthState.NOT_INSTALLED, "not found"),
            (BwAuthState.UNAUTHENTICATED, "bw login"),
            (BwAuthState.LOCKED, "Vault locked"),
        ],
    )
    def test_refused_unlock_message_matches_auth_state(self, state, fragment):
        # The gate-failure notify must diagnose the actual blocker — a fixed
        # "locked" message contradicts the modal for missing-CLI / logged-out.
        svc = MagicMock()
        svc.status = AsyncMock(return_value=state)
        screen = BwVaultManagerScreen(session_service=svc)
        app = MagicMock()
        app.push_screen_wait = AsyncMock(return_value=False)
        with patch.object(type(screen), "app", property(lambda self: app)):
            asyncio.run(screen._do_import_keys())
        args, kwargs = app.notify.call_args
        assert fragment in args[0]
        assert kwargs.get("markup") is False

    def test_import_summary_notified_and_refreshed(self):
        svc = MagicMock()
        svc.status = AsyncMock(return_value=BwAuthState.UNLOCKED)
        screen = BwVaultManagerScreen(session_service=svc)
        screen._refresh = MagicMock()
        app = MagicMock()
        app.push_screen_wait = AsyncMock(
            side_effect=[
                SimpleNamespace(),  # dir picker returns a directory
                {"imported": 2, "skipped": 1, "duplicates": 1, "failed": 0},
            ]
        )
        with patch.object(type(screen), "app", property(lambda self: app)):
            asyncio.run(screen._do_import_keys())
        screen._refresh.assert_called_once()
        args, kwargs = app.notify.call_args
        assert "2 imported" in args[0]
        assert kwargs.get("markup") is False

    def test_cancelled_dir_picker_stops_flow(self):
        svc = MagicMock()
        svc.status = AsyncMock(return_value=BwAuthState.UNLOCKED)
        screen = BwVaultManagerScreen(session_service=svc)
        screen._refresh = MagicMock()
        app = MagicMock()
        app.push_screen_wait = AsyncMock(return_value=None)  # dir picker cancelled
        with patch.object(type(screen), "app", property(lambda self: app)):
            asyncio.run(screen._do_import_keys())
        assert app.push_screen_wait.await_count == 1
        screen._refresh.assert_not_called()


@pytest.mark.asyncio
async def test_pilot_import_button_present():
    from textual.app import App
    from textual.widgets import Button

    svc = MagicMock()
    svc.status = AsyncMock(return_value=BwAuthState.UNLOCKED)
    svc.ensure_servonaut_folder = AsyncMock(return_value="fld-1")
    svc.list_items = AsyncMock(return_value=[])
    bw_cfg = MagicMock()
    bw_cfg.get_personal_config = AsyncMock(return_value=None)
    bw_cfg.list_personal_instances = AsyncMock(return_value=[])

    class _Host(App):
        def on_mount(self) -> None:
            self.entitlement_guard = SimpleNamespace(check=lambda f: (True, "OK"))
            self.config_manager = SimpleNamespace(
                get=lambda: SimpleNamespace(bw_vault_folder="Servonaut")
            )
            self.bw_session_service = svc
            self.bw_ssh_config_service = bw_cfg
            self.instances = []
            self.push_screen(BwVaultManagerScreen(session_service=svc))

    app = _Host()
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        await pilot.pause()
        button = app.screen.query_one("#btn_bw_vault_import", Button)
        assert "Import keys" in str(button.label)


@pytest.mark.asyncio
async def test_pilot_renders_joined_table():
    from textual.app import App
    from textual.widgets import DataTable

    svc = MagicMock()
    svc.status = AsyncMock(return_value=BwAuthState.UNLOCKED)
    svc.ensure_servonaut_folder = AsyncMock(return_value="fld-1")
    svc.list_items = AsyncMock(
        return_value=[
            BwItemSummary(id="ssh-A", name="prod key", type=5, has_ssh_key=True),
            BwItemSummary(id="ssh-B", name="bastion key", type=5, has_ssh_key=True),
        ]
    )
    bw_cfg = MagicMock()
    bw_cfg.get_personal_config = AsyncMock(return_value=None)
    bw_cfg.list_personal_instances = AsyncMock(
        return_value=[{"provider": "aws", "instance_id": "i-1", "ssh_verify_status": "verified"}]
    )
    bw_cfg.get_personal_instance_ref = AsyncMock(
        return_value={"ssh_credential_ref": {"item_id": "ssh-A"}}
    )

    class _Host(App):
        def on_mount(self) -> None:
            self.entitlement_guard = SimpleNamespace(check=lambda f: (True, "OK"))
            self.config_manager = SimpleNamespace(
                get=lambda: SimpleNamespace(bw_vault_folder="Servonaut")
            )
            self.bw_session_service = svc
            self.bw_ssh_config_service = bw_cfg
            self.instances = [{"id": "i-1", "name": "web-1"}]
            self.push_screen(BwVaultManagerScreen(session_service=svc))

    app = _Host()
    async with app.run_test() as pilot:
        await pilot.pause()
        await pilot.pause()
        await pilot.pause()
        table = app.screen.query_one("#bw_vault_mgr_table", DataTable)
        assert table.row_count == 2
    bw_cfg.get_personal_instance_ref.assert_awaited()


@pytest.mark.asyncio
async def test_selected_metadata_redacts_generic_identities_and_copies_literal_text():
    """Full metadata stays literal normally and field-redacted in demo copies."""
    from textual.app import App
    from textual.widgets import TextArea

    from servonaut.services.redaction_service import RedactionService
    from servonaut.styles import CSS_FILES
    from tests._async_bounds import wait_until

    # Generic UUIDs, a numeric provider ID and plain names evade stream patterns.
    item_id = "a31b0f5c-1111-4222-8333-222222222222"  # leak-guard:allow - synthetic fixture exercises demo redaction.
    item_name = "credential inventory [literal] Ω"
    numeric_id = "57281940"
    instance_uuid = "b42c1a6d-2222-4333-8444-333333333333"  # leak-guard:allow - synthetic fixture exercises demo redaction.
    names = ("databaseprimary", "workernode")
    identities = (item_id, item_name, numeric_id, instance_uuid, *names)
    svc = MagicMock()
    svc.status = AsyncMock(return_value=BwAuthState.UNLOCKED)
    svc.ensure_servonaut_folder = AsyncMock(return_value="folder-example")
    svc.list_items = AsyncMock(return_value=[
        BwItemSummary(id=item_id, name=item_name, type=5, has_ssh_key=True),
    ])
    bw_cfg = MagicMock()
    bw_cfg.get_personal_config = AsyncMock(return_value=None)
    bw_cfg.list_personal_instances = AsyncMock(return_value=[
        {"provider": "hetzner", "instance_id": numeric_id, "ssh_verify_status": "verified"},
        {"provider": "ovh", "instance_id": instance_uuid, "ssh_verify_status": "unverified"},
    ])
    bw_cfg.get_personal_instance_ref = AsyncMock(
        return_value={"ssh_credential_ref": {"item_id": item_id}}
    )

    class _Host(App):
        CSS_PATH = CSS_FILES

        def on_mount(self) -> None:
            self.demo_mode = False
            self.redaction_service = RedactionService()
            self.entitlement_guard = SimpleNamespace(check=lambda feature: (True, "OK"))
            self.config_manager = SimpleNamespace(
                get=lambda: SimpleNamespace(bw_vault_folder="Servonaut")
            )
            self.bw_session_service = svc
            self.bw_ssh_config_service = bw_cfg
            self.instances = [
                {"id": numeric_id, "name": names[0], "provider": "hetzner"},
                {"id": instance_uuid, "name": names[1], "provider": "ovh"},
            ]
            self.push_screen(BwVaultManagerScreen(session_service=svc))

    app = _Host()
    async with app.run_test(size=(120, 40)) as pilot:
        await wait_until(lambda: isinstance(app.screen, BwVaultManagerScreen))
        screen = app.screen
        await wait_until(lambda: len(screen._rows) == 1 and not screen._loading)
        detail = screen.query_one("#bw_vault_mgr_detail", TextArea)
        literal = (
            f"Name: {item_name}\nItem ID: {item_id}\nServer references: 2\n\n"
            f"Server: {names[0]}\nProvider: hetzner\nInstance ID: {numeric_id}\nVerify: verified\n\n"
            f"Server: {names[1]}\nProvider: ovh\nInstance ID: {instance_uuid}\nVerify: unverified"
        )
        assert detail.text == literal and detail.read_only
        detail.focus()
        # TextArea's native Select All binding is F7; Ctrl+A is line start.
        await pilot.press("f7", "ctrl+c")
        assert app.clipboard == literal

        app.demo_mode = True
        screen.refresh_after_demo_toggle()
        await pilot.pause()
        assert all(identity not in detail.text for identity in identities)
        redactor = app.redaction_service
        for value in (item_id, numeric_id, instance_uuid):
            assert redactor.redact_identifier(value) in detail.text
        for value in (item_name, *names):
            assert redactor.redact_name(value) in detail.text
        await pilot.press("f7", "ctrl+c")
        assert app.clipboard == detail.text
        assert all(identity not in app.clipboard for identity in identities)
        assert screen._rows[0]["item_id"] == item_id
        assert screen._rows[0]["refs"][0]["instance_id"] == numeric_id

        app.demo_mode = False
        screen.refresh_after_demo_toggle()
        await pilot.pause()
        assert detail.text == literal
        await pilot.press("f7", "ctrl+c")
        assert app.clipboard == literal

        svc.list_items.return_value = []
        screen.action_refresh()
        await wait_until(lambda: not screen._loading and not screen._rows)
        assert detail.text == "Select an SSH-key item to inspect its complete reference details."


@pytest.mark.asyncio
async def test_the_description_paints_its_key_letters():
    from textual.app import App

    svc = MagicMock()
    svc.status = AsyncMock(return_value=BwAuthState.UNLOCKED)
    svc.ensure_servonaut_folder = AsyncMock(return_value="fld-1")
    svc.list_items = AsyncMock(return_value=[])
    bw_cfg = MagicMock()
    bw_cfg.get_personal_config = AsyncMock(return_value=None)
    bw_cfg.list_personal_instances = AsyncMock(return_value=[])

    class _Host(App):
        def on_mount(self) -> None:
            self.entitlement_guard = SimpleNamespace(check=lambda f: (True, "OK"))
            self.config_manager = SimpleNamespace(
                get=lambda: SimpleNamespace(bw_vault_folder="Servonaut")
            )
            self.bw_session_service = svc
            self.bw_ssh_config_service = bw_cfg
            self.instances = []
            self.push_screen(BwVaultManagerScreen(session_service=svc))

    async with _Host().run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        await pilot.pause()
        text = pilot.app.screen.query_one("#bw_vault_mgr_hint").render().plain
        assert "o Open in Bitwarden" in text and "e Manage ref" in text, text


def test_every_result_of_a_key_check_has_its_word() -> None:
    results = {
        value for name, value in vars(bw_ssh_config_service).items() if name.startswith("STATUS_")
    }
    assert results and results <= set(_VERIFY_WORD)


@pytest.mark.asyncio
async def test_migrating_shows_a_loading_indicator_while_the_vaults_are_read():
    import asyncio

    from textual.app import App

    from servonaut.widgets.busy_indicator import BusyIndicator

    release = asyncio.Event()

    async def vault_choices():
        await release.wait()
        raise RuntimeError("unreachable")

    svc = MagicMock()
    svc.status = AsyncMock(return_value=BwAuthState.LOCKED)

    class _Host(App):
        def on_mount(self) -> None:
            self.entitlement_guard = SimpleNamespace(check=lambda f: (True, "OK"))
            self.config_manager = SimpleNamespace(get=lambda: SimpleNamespace(bw_vault_folder="Servonaut"))
            self.bw_session_service = svc
            self.vault_available = True
            self.vault_command_service = SimpleNamespace(vault_choices=vault_choices)
            self.push_screen(BwVaultManagerScreen(session_service=svc))

    app = _Host()
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        screen = next(item for item in app.screen_stack if isinstance(item, BwVaultManagerScreen))
        indicator = screen.query_one(BusyIndicator)
        worker = screen.run_worker(screen._do_migrate_to_vault())
        await pilot.pause()
        assert indicator.is_active and indicator.message == "Loading your vaults…"

        release.set()
        await worker.wait()
        assert not indicator.is_active
