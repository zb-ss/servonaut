"""Exact scoped confirmation and demo rendering for disposable cleanup."""

from __future__ import annotations

import asyncio
import time
from unittest.mock import AsyncMock

import pytest
from textual.widgets import Button, Input, Select, Static

from servonaut.screens.hetzner_disposable_cleanup import HetznerCleanupReview, HetznerDisposableCleanupScreen
from servonaut.services.redaction_service import RedactionService
from tests._async_bounds import wait_until
from tests.test_cloud_screens_multi_account import _config, _registry
from tests.test_workspace_cloud_managers import _CloudApp


def _preview(character: str, name: str, identifier: int) -> dict:
    return {"plan_id": character * 32, "confirmation": character * 31 + "1", "expires_at": time.time() + 180,
            "candidates": [{"id": identifier, "name": name}],
            "skipped": [{"id": 4221, "name": "private-kept", "reason": "no_creation_receipt"}]}


def _app():
    config = _config(ovh_extra=False)
    accounts = _registry(config)
    app = _CloudApp(HetznerDisposableCleanupScreen)
    app.config_manager.get.return_value = config
    app.accounts = accounts.registry
    primary, staging = accounts.hetzner["hetzner"], accounts.hetzner["staging"]
    app.hetzner_service = primary
    for service, preview in ((primary, _preview("a", "private-primary", 4220)),
                             (staging, _preview("b", "private-staging", 4320))):
        service.prepare_disposable_cleanup = AsyncMock(return_value=preview)
        service.apply_disposable_cleanup = AsyncMock(return_value={
            "plan_id": preview["plan_id"], "expires_at": preview["expires_at"], "skipped": preview["skipped"],
            "results": [{**preview["candidates"][0], "status": "deleted", "reason": "confirmed_absent"}],
        })
    return app, primary, staging


@pytest.mark.asyncio
async def test_cleanup_ignores_late_previous_project_and_applies_only_typed_current_review() -> None:
    app, primary, staging = _app()
    started, release, finished = asyncio.Event(), asyncio.Event(), asyncio.Event()

    async def delayed() -> dict:
        started.set()
        try:
            await release.wait()
            return _preview("a", "private-primary", 4220)
        finally:
            finished.set()

    primary.prepare_disposable_cleanup.side_effect = delayed
    async with app.run_test(size=(100, 30)):
        await wait_until(lambda: isinstance(app.screen, HetznerDisposableCleanupScreen) and app.screen.is_mounted)
        screen = app.screen
        preview = screen.query_one("#btn_hetzner_cleanup_preview", Button)
        preview.press()
        await asyncio.wait_for(started.wait(), timeout=5)
        assert "Preparing cleanup" in str(screen.query_one("#hetzner_cleanup_status", Static).content)
        screen.query_one("#hetzner_cleanup_project_select", Select).value = "staging"
        await wait_until(lambda: not preview.disabled)
        preview.press()
        detail = screen.query_one("#hetzner_cleanup_detail", Static)
        try:
            await wait_until(lambda: "private-staging" in str(detail.content))
        finally:
            release.set()
        await asyncio.wait_for(finished.wait(), timeout=5)
        assert "private-primary" not in str(detail.content)
        screen.query_one("#btn_hetzner_cleanup_apply", Button).press()
        await wait_until(lambda: isinstance(app.screen, HetznerCleanupReview) and app.screen.is_mounted)
        field = app.screen.query_one("#confirm_input", Input)
        action = app.screen.query_one("#btn_confirm", Button)
        field.value = "a" * 31 + "1"
        assert action.disabled
        field.value = "b" * 31 + "1"
        await wait_until(lambda: not action.disabled)
        action.press()
        await wait_until(lambda: "Confirmed" in str(detail.content) or "Absence verified" in str(detail.content))
        staging.apply_disposable_cleanup.assert_awaited_once_with("b" * 32, confirmation="b" * 31 + "1")
        primary.apply_disposable_cleanup.assert_not_awaited()


@pytest.mark.asyncio
async def test_cleanup_demo_redacts_ids_names_and_typed_secret() -> None:
    app, primary, _ = _app()
    async with app.run_test(size=(100, 30)):
        await wait_until(lambda: isinstance(app.screen, HetznerDisposableCleanupScreen) and app.screen.is_mounted)
        screen = app.screen
        screen.query_one("#btn_hetzner_cleanup_preview", Button).press()
        apply = screen.query_one("#btn_hetzner_cleanup_apply", Button)
        await wait_until(lambda: not apply.disabled)
        apply.press()
        await wait_until(lambda: isinstance(app.screen, HetznerCleanupReview) and app.screen.is_mounted)
        review = app.screen
        data = review.query_one("#hetzner_cleanup_review_detail", Static)
        code = review.query_one("#hetzner_cleanup_confirmation", Static)
        assert "private-primary" in str(data.content) and "a" * 31 + "1" in str(code.content)
        app.redaction_service = RedactionService()
        app.demo_mode = True
        review.refresh_after_demo_toggle()
        screen.refresh_after_demo_toggle()
        for sensitive in ("private-primary", "private-kept", "4220", "a" * 32):
            assert sensitive not in str(data.content)
            assert sensitive not in str(screen.query_one("#hetzner_cleanup_detail", Static).content)
        assert "a" * 31 + "1" not in str(code.content)
        assert review.query_one("#confirm_input", Input).password
        review.action_cancel()
        await wait_until(lambda: app.screen is screen)
        primary.apply_disposable_cleanup.assert_not_awaited()
