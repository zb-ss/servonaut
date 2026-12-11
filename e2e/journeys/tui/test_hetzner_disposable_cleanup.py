"""Opt in, review and resume exact disposable cleanup IDs at 100×30."""

from __future__ import annotations

import re

import pytest

from e2e.harness.controls import choose
from e2e.journeys.hetzner_cleanup import CLEANUP_KEY, seed_cleanup_projects
from e2e.journeys.hetzner_images import STAGING
from e2e.journeys.tui.test_hetzner_create_and_keys import _names, _pick
from servonaut.services.hetzner_disposable_cleanup import DISPOSABLE_SERVER_LABEL

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio]


async def _create(t, name: str, *, disposable: bool) -> None:
    await t.click("#btn_hetzner_mgr_new")
    await t.wait_for_screen("HetznerCreateScreen")
    await choose(t, "#hetzner_create_account_select", STAGING)
    await t.wait_until(lambda: CLEANUP_KEY in _names(t, "#hetzner_keys_table") and all(
        _names(t, f"#hetzner_{table}_table") for table in ("types", "images", "locations")
    ), desc="staging project catalogue loaded")
    await _pick(t, "#hetzner_keys_table", CLEANUP_KEY)
    await t.fill("#hetzner_input_name", name)
    opt_in = t.on_screen("#hetzner_create_disposable")
    assert opt_in.value is False
    if disposable:
        await t.click(opt_in)
    await t.click("#btn_hetzner_create_submit")
    await t.wait_for_screen("PlacementConfirmation")
    review = " ".join(widget.render().plain for widget in t.app.screen.query(".dialog-consequence"))
    assert ("reviewed disposable cleanup" in review) is disposable
    await t.fill("#confirm_input", "create")
    await t.wait_until(lambda: not t.on_screen("#btn_confirm").disabled, desc="typed server creation")
    await t.click("#btn_confirm")
    await t.wait_for_screen("HetznerManagerScreen")


async def _open(t) -> None:
    await t.click("#btn_hetzner_mgr_disposable_cleanup")
    await t.wait_for_screen("HetznerDisposableCleanupScreen")
    await choose(t, "#hetzner_cleanup_project_select", STAGING)


async def _open_review(t) -> str:
    await t.wait_until(lambda: not t.on_screen("#btn_hetzner_cleanup_apply").disabled, desc="exact plan available")
    await t.click("#btn_hetzner_cleanup_apply")
    await t.wait_for_screen("HetznerCleanupReview")
    prompt = t.on_screen("#hetzner_cleanup_confirmation").render().plain
    return re.search(r"[0-9a-f]{32}", prompt).group()


async def _confirm(t, code: str) -> None:
    await t.fill("#confirm_input", code)
    await t.wait_until(lambda: not t.on_screen("#btn_confirm").disabled, desc="exact cleanup confirmation")
    await t.click("#btn_confirm")
    await t.wait_for_screen("HetznerDisposableCleanupScreen")


async def test_narrow_disposable_opt_in_and_resume_keeps_original_review(tui, seed, providers) -> None:
    project = seed_cleanup_projects(seed, providers)
    async with tui(size=(100, 30)) as t:
        await t.nav("nav_hetzner_manage")
        await t.wait_for_screen("HetznerManagerScreen")
        await _create(t, "scratch-one", disposable=True)
        await _create(t, "scratch-two", disposable=True)
        await _create(t, "ordinary-one", disposable=False)
        first = project.server_named("scratch-one")
        second = project.server_named("scratch-two")
        ordinary = project.server_named("ordinary-one")
        assert all(DISPOSABLE_SERVER_LABEL in row["labels"] for row in (first, second))
        assert DISPOSABLE_SERVER_LABEL not in ordinary["labels"]

        await _open(t)
        await t.click("#btn_hetzner_cleanup_preview")
        await t.wait_for_text("Review the exact server IDs", screen_only=True)
        detail = t.on_screen("#hetzner_cleanup_detail")
        preview = detail.render().plain
        assert "Servers to delete · 2" in preview and "scratch-one" in preview and "scratch-two" in preview
        assert "ordinary-one" in preview and "No verified opted-in creation receipt" in preview
        first_code = await _open_review(t)
        await t.fill("#confirm_input", "delete")
        assert t.on_screen("#btn_confirm").disabled
        project.next_server_delete_extra_links = [{"id": 41, "type": "volume"}]
        project.fail_next_server_read.add(second["id"])
        await _confirm(t, first_code)
        await t.wait_for_text("Some deletions are unverified", screen_only=True)
        assert not t.on_screen("#btn_hetzner_cleanup_resume").disabled
        assert len(providers.requests("hetzner", method="DELETE")) == 1

        await t.click("#btn_hetzner_cleanup_back")
        await t.wait_for_screen("HetznerManagerScreen")
        await _create(t, "later-scratch", disposable=True)
        await _open(t)
        await t.wait_until(lambda: not t.on_screen("#btn_hetzner_cleanup_resume").disabled, desc="restored original ready IDs")
        await t.click("#btn_hetzner_cleanup_resume")
        next_code = await _open_review(t)
        text = t.on_screen("#hetzner_cleanup_review_detail").render().plain
        candidates = text.split("Servers to delete · 1\n", 1)[1].split("Per-server results", 1)[0]
        assert "scratch-two" in candidates and "scratch-one" not in candidates and "later-scratch" not in text
        assert first_code != next_code
        await t.fill("#confirm_input", first_code)
        assert t.on_screen("#btn_confirm").disabled
        await _confirm(t, next_code)
        await t.wait_for_text("Some deletions are unverified", "Absence verified", screen_only=True)
        assert t.on_screen("#btn_hetzner_cleanup_resume").disabled

    assert [row["api_path"] for row in providers.requests("hetzner", method="DELETE")] == [
        f"/servers/{first['id']}", f"/servers/{second['id']}",
    ]
    assert project.server(first["id"]) is not None and project.server(second["id"]) is None
    assert project.server_named("later-scratch") is not None and project.server_named("ordinary-one") is not None
