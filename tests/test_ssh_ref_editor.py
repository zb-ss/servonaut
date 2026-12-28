"""Tests for the reworked :class:`servonaut.screens.ssh_ref_editor.SshRefEditorModal`.

Focus on the browse-and-pick rework: the picker result is applied to the form,
the Selected line shows the item NAME, and the save path still PUTs the picked
``item_id`` (with the 402 paid backstop intact).
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from servonaut.screens.ssh_ref_editor import (
    _CUSTOM_REFS_UNSUPPORTED,
    _UNSUPPORTED_SERVER,
    SshRefEditorModal,
)
from servonaut.services.vault.personal_targets import custom_binding_id
from servonaut.services.api_client import APIError


def _instance():
    return {"id": "i-123", "name": "web-1", "provider": "aws"}


class _FakeInput:
    def __init__(self, value: str = "") -> None:
        self.value = value


class _FakeStatic:
    def __init__(self) -> None:
        self.text = ""

    def update(self, markup: str) -> None:
        self.text = markup


def _wire(screen, widgets, app):
    screen.query_one = lambda sel, *a, **k: widgets[sel]
    patcher = patch.object(type(screen), "app", property(lambda self: app))
    patcher.start()
    screen._patcher = patcher
    return screen


def test_modal_is_bool_typed():
    bases = [str(b) for b in getattr(SshRefEditorModal, "__orig_bases__", [])]
    assert any("bool" in b for b in bases)


def test_selected_text_uses_name_when_set():
    screen = SshRefEditorModal(_instance())
    screen._selected_item_name = "prod web key"
    assert "prod web key" in screen._selected_text()
    assert "Selected" in screen._selected_text()


def test_selected_text_escapes_hostile_name():
    screen = SshRefEditorModal(_instance())
    screen._selected_item_name = "[red]evil[/red]"
    # Markup is escaped so the literal brackets survive (no markup injection).
    assert "\\[red]" in screen._selected_text()


class TestDoPick:
    def _setup(self, picker_result):
        screen = SshRefEditorModal(_instance())
        widgets = {
            "#collection_id": _FakeInput(),
            "#vault_url": _FakeInput(),
            "#item_id": _FakeInput(),
            "#ssh_ref_selected": _FakeStatic(),
        }
        app = MagicMock()
        app.demo_mode = False
        app.redaction_service = None
        app.push_screen_wait = AsyncMock(return_value=picker_result)
        _wire(screen, widgets, app)
        return screen, widgets

    def test_applies_picked_item(self):
        screen, widgets = self._setup(
            {
                "item_id": "ssh-1",
                "item_name": "prod key",
                "collection_id": "col-9",
                "vault_url": "https://vault.example.com",
            }
        )
        try:
            asyncio.run(screen._do_pick())
        finally:
            screen._patcher.stop()
        assert widgets["#item_id"].value == "ssh-1"
        assert screen._selected_item_name == "prod key"
        assert "prod key" in widgets["#ssh_ref_selected"].text
        assert widgets["#collection_id"].value == "col-9"
        assert widgets["#vault_url"].value == "https://vault.example.com"

    def test_cancel_leaves_form_unchanged(self):
        screen, widgets = self._setup(None)
        try:
            asyncio.run(screen._do_pick())
        finally:
            screen._patcher.stop()
        assert widgets["#item_id"].value == ""
        assert screen._selected_item_name == ""


class TestDoSave:
    def _setup(self, *, item_id="ssh-1", put_exc=None):
        screen = SshRefEditorModal(_instance())
        widgets = {
            "#item_id": _FakeInput(item_id),
            "#collection_id": _FakeInput(),
            "#vault_url": _FakeInput(),
        }
        bw = MagicMock()
        if put_exc is not None:
            bw.put_personal_instance_ref = AsyncMock(side_effect=put_exc)
        else:
            bw.put_personal_instance_ref = AsyncMock(return_value={})
        app = MagicMock()
        app.bw_ssh_config_service = bw
        app.notify = MagicMock()
        screen.query_one = lambda sel, *a, **k: widgets[sel]
        screen.dismiss = MagicMock()
        app.screen_stack = [screen]
        patcher = patch.object(type(screen), "app", property(lambda self: app))
        patcher.start()
        screen._patcher = patcher
        return screen, bw, app

    def test_save_puts_picked_item_id(self):
        screen, bw, app = self._setup()
        try:
            asyncio.run(screen._do_save())
        finally:
            screen._patcher.stop()
        bw.put_personal_instance_ref.assert_awaited_once()
        kwargs = bw.put_personal_instance_ref.call_args.kwargs
        assert kwargs["ssh_credential_ref"] == {"item_id": "ssh-1"}
        assert kwargs["instance_id"] == "i-123"
        assert kwargs["provider"] == "aws"
        screen.dismiss.assert_called_once_with(True)

    def test_empty_item_id_blocks_save(self):
        screen, bw, app = self._setup(item_id="")
        try:
            asyncio.run(screen._do_save())
        finally:
            screen._patcher.stop()
        bw.put_personal_instance_ref.assert_not_awaited()
        screen.dismiss.assert_not_called()
        assert app.notify.called

    def test_402_notifies_paid_and_no_dismiss(self):
        exc = APIError(code="payment_required", message="paid", status=402)
        screen, bw, app = self._setup(put_exc=exc)
        try:
            asyncio.run(screen._do_save())
        finally:
            screen._patcher.stop()
        screen.dismiss.assert_not_called()
        # 402 surfaces as a warning notify with markup disabled.
        assert any(
            call.kwargs.get("markup") is False for call in app.notify.call_args_list
        )


class TestForgetRefsOnEdit:
    """Saving or deleting a ref drops the provider's memoised refs."""

    def _screen(self, app, *, save=True, existing_ref=None):
        screen = SshRefEditorModal(_instance(), existing_ref=existing_ref)
        widgets = {
            "#item_id": _FakeInput("ssh-1"),
            "#collection_id": _FakeInput(),
            "#vault_url": _FakeInput(),
        }
        bw = MagicMock()
        bw.put_personal_instance_ref = AsyncMock(return_value={})
        bw.delete_personal_instance_ref = AsyncMock(return_value={})
        app.bw_ssh_config_service = bw
        app.notify = MagicMock()
        screen.query_one = lambda sel, *a, **k: widgets[sel]
        screen.dismiss = MagicMock()
        app.screen_stack = [screen]
        return screen

    def _run(self, screen, app, coro_name):
        patcher = patch.object(type(screen), "app", property(lambda self: app))
        patcher.start()
        try:
            asyncio.run(getattr(screen, coro_name)())
        finally:
            patcher.stop()

    def test_save_forgets_refs(self):
        app = MagicMock()
        screen = self._screen(app)
        self._run(screen, app, "_do_save")
        app.bw_ssh_keys.forget_refs.assert_called_once_with(["ssh-1"])
        screen.dismiss.assert_called_once_with(True)

    def test_delete_forgets_refs(self):
        app = MagicMock()
        screen = self._screen(app)
        self._run(screen, app, "_do_delete")
        app.bw_ssh_keys.forget_refs.assert_called_once_with([])
        screen.dismiss.assert_called_once_with(True)

    def test_save_forgets_the_old_and_the_new_item_keys(self):
        app = MagicMock()
        old = {"ssh_credential_ref": {"item_id": "33333333-3333-4333-8333-333333333333"}}
        screen = self._screen(app, existing_ref=old)
        self._run(screen, app, "_do_save")
        app.bw_ssh_keys.forget_refs.assert_called_once_with(
            ["ssh-1", "33333333-3333-4333-8333-333333333333"],
        )

    def test_delete_forgets_the_removed_item_key(self):
        app = MagicMock()
        old = {"ssh_credential_ref": {"item_id": "33333333-3333-4333-8333-333333333333"}}
        screen = self._screen(app, existing_ref=old)
        self._run(screen, app, "_do_delete")
        app.bw_ssh_keys.forget_refs.assert_called_once_with(
            ["33333333-3333-4333-8333-333333333333"],
        )

    def test_save_and_delete_without_provider_still_succeed(self):
        for name in ("_do_save", "_do_delete"):
            app = SimpleNamespace()
            app.notify = MagicMock()
            screen = self._screen(app)
            self._run(screen, app, name)
            screen.dismiss.assert_called_once_with(True)


COLO = {"id": "custom-web-1", "name": "web-1", "provider": "Colo", "is_custom": True}
LEGACY = {**COLO, "provider": "Hetzner"}
ROUTE_ID = custom_binding_id("web-1")


class TestCustomServerRefs:
    def _run(self, instance, name, *, put=None, delete=None, app=None):
        screen = SshRefEditorModal(instance)
        widgets = {
            "#item_id": _FakeInput("item-1"),
            "#collection_id": _FakeInput(),
            "#vault_url": _FakeInput(),
        }
        bw = MagicMock()
        bw.put_personal_instance_ref = AsyncMock(side_effect=put, return_value={})
        bw.delete_personal_instance_ref = AsyncMock(
            side_effect=delete, return_value=True
        )
        app = app or MagicMock()
        app.bw_ssh_config_service = bw
        app.notify = MagicMock()
        screen.query_one = lambda sel, *a, **k: widgets[sel]
        screen.dismiss = MagicMock()
        app.screen_stack = [screen]
        with patch.object(type(screen), "app", property(lambda self: app)):
            asyncio.run(getattr(screen, name)())
        return screen, bw, app

    @staticmethod
    def _keys(mock):
        return [
            (c.kwargs["provider"], c.kwargs["instance_id"])
            for c in mock.call_args_list
        ]

    def test_custom_save_uses_binding_route(self):
        screen, bw, app = self._run(COLO, "_do_save")
        assert self._keys(bw.put_personal_instance_ref) == [("custom", ROUTE_ID)]
        bw.delete_personal_instance_ref.assert_not_awaited()
        app.bw_ssh_keys.forget_refs.assert_called_once()
        screen.dismiss.assert_called_once_with(True)

    def test_legacy_save_puts_new_key_and_removes_legacy(self):
        screen, bw, app = self._run(LEGACY, "_do_save")
        assert self._keys(bw.put_personal_instance_ref) == [("custom", ROUTE_ID)]
        assert self._keys(bw.delete_personal_instance_ref) == [
            ("hetzner", "custom-web-1")
        ]
        screen.dismiss.assert_called_once_with(True)

    def test_legacy_cleanup_failure_still_dismisses(self):
        screen, bw, app = self._run(LEGACY, "_do_save", delete=RuntimeError("x"))
        screen.dismiss.assert_called_once_with(True)

    def test_unsupported_service_keeps_editor_open(self):
        exc = APIError(code="not_found", message="nope", status=404)
        screen, bw, app = self._run(COLO, "_do_save", put=exc)
        app.notify.assert_called_once_with(
            _CUSTOM_REFS_UNSUPPORTED, severity="error", markup=False
        )
        for leaked in ("Colo", "custom-web-1", ROUTE_ID):
            assert leaked not in _CUSTOM_REFS_UNSUPPORTED
        app.bw_ssh_keys.forget_refs.assert_not_called()
        screen.dismiss.assert_not_called()

    def test_legacy_falls_back_when_custom_refused(self):
        exc = APIError(code="not_found", message="nope", status=404)
        screen, bw, app = self._run(LEGACY, "_do_save", put=[exc, {}])
        assert self._keys(bw.put_personal_instance_ref) == [
            ("custom", ROUTE_ID),
            ("hetzner", "custom-web-1"),
        ]
        bw.delete_personal_instance_ref.assert_not_awaited()
        screen.dismiss.assert_called_once_with(True)

    def test_legacy_delete_covers_both_keys(self):
        screen, bw, app = self._run(LEGACY, "_do_delete")
        assert self._keys(bw.delete_personal_instance_ref) == [
            ("custom", ROUTE_ID),
            ("hetzner", "custom-web-1"),
        ]
        screen.dismiss.assert_called_once_with(True)

    def test_legacy_delete_attempts_second_key_after_failure(self):
        exc = APIError(code="boom", message="down", status=500)
        screen, bw, app = self._run(LEGACY, "_do_delete", delete=[exc, True])
        assert len(bw.delete_personal_instance_ref.call_args_list) == 2
        assert app.notify.called
        screen.dismiss.assert_not_called()

    def test_partial_delete_failure_still_forgets_refs(self):
        exc = APIError(code="boom", message="down", status=500)
        app = MagicMock()
        screen, bw, app = self._run(LEGACY, "_do_delete", delete=[True, exc], app=app)
        app.bw_ssh_keys.forget_refs.assert_called_once()
        assert app.notify.called
        screen.dismiss.assert_not_called()

    def test_unexpected_delete_failure_still_forgets_refs(self):
        app = MagicMock()
        screen, bw, app = self._run(
            LEGACY, "_do_delete", delete=[True, RuntimeError("x")], app=app
        )
        app.bw_ssh_keys.forget_refs.assert_called_once()
        screen.dismiss.assert_not_called()

    @pytest.mark.parametrize("name", ["_do_save", "_do_delete"])
    def test_unsupported_row_makes_no_call(self, name):
        row = {"id": "g-1", "name": "web-1", "provider": "examplecloud"}
        screen, bw, app = self._run(row, name)
        app.notify.assert_called_once_with(
            _UNSUPPORTED_SERVER, severity="error", markup=False
        )
        bw.put_personal_instance_ref.assert_not_awaited()
        bw.delete_personal_instance_ref.assert_not_awaited()
        screen.dismiss.assert_not_called()

    def test_row_without_provider_saves_under_aws(self):
        row = {"id": "i-123", "name": "web-1", "provider": None}
        screen, bw, app = self._run(row, "_do_save")
        assert self._keys(bw.put_personal_instance_ref) == [("aws", "i-123")]
        screen.dismiss.assert_called_once_with(True)

    @pytest.mark.parametrize("name", ["_do_save", "_do_delete"])
    def test_unresolved_demo_row_is_refused(self, name):
        app = MagicMock()
        app.has_real_record = MagicMock(return_value=False)
        screen, bw, app = self._run(COLO, name, app=app)
        bw.put_personal_instance_ref.assert_not_awaited()
        bw.delete_personal_instance_ref.assert_not_awaited()
        screen.dismiss.assert_not_called()
