"""The typed release dialog shows what is known and only releases on confirmation."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from servonaut.screens._hetzner_recovery_acknowledgement import release_cloud_receipt

MARKER = "b" * 32
PHRASE = "staging/clone/web-1/release-unverified"


def _review(**release: object) -> dict:
    return {
        "confirmation_target": PHRASE,
        "notice": "The current token can't check the outcome of this submission.",
        "impact": "A repeat may exist and be billed.",
        "release": {
            "operation": "clone", "name": "web-1", "submitted_around": "2026-12-01 10:00 UTC",
            "provider_ids": {"server_id": 31, "action_id": 29},
            "checklist": ["Look for a server named web-1 created around that time."],
            **release,
        },
    }


def _setup(review: dict, *, confirmed: bool = False, demo: bool = False):
    service = SimpleNamespace(
        prepare_cloud_recovery_release=AsyncMock(return_value=review),
        release_cloud_recovery=AsyncMock(return_value={"released": True}),
    )
    push = AsyncMock(return_value=confirmed)
    screen = SimpleNamespace(app=SimpleNamespace(push_screen_wait=push, demo_mode=demo))
    return service, screen, push


@pytest.mark.asyncio
async def test_description_lists_known_facts() -> None:
    service, screen, push = _setup(_review())
    assert await release_cloud_receipt(screen, service, "clone", "web-1", MARKER, lambda: True) is None
    description = push.await_args.args[0]._description.plain
    for text in (
        "can't check the outcome", "Operation: clone · Name: web-1", "Submitted around 2026-12-01 10:00 UTC",
        "Saved provider IDs: server 31, action 29", "Check the Hetzner Console first:",
        "Look for a server named web-1", "may exist and be billed",
    ):
        assert text in description
    service.release_cloud_recovery.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("operation", ["snapshot", "rebuild"])
async def test_description_names_the_server_a_snapshot_or_rebuild_targets(operation: str) -> None:
    service, screen, push = _setup(_review(operation=operation, name="4300001"))
    await release_cloud_receipt(screen, service, operation, 4300001, MARKER, lambda: True)
    description = push.await_args.args[0]._description.plain
    assert f"Operation: {operation} · Server: 4300001" in description
    assert "Name:" not in description


@pytest.mark.asyncio
async def test_description_handles_missing_time_and_ids() -> None:
    service, screen, push = _setup(_review(submitted_around=None, provider_ids={}))
    await release_cloud_receipt(screen, service, "clone", "web-1", MARKER, lambda: True)
    description = push.await_args.args[0]._description.plain
    assert "Submission time was not recorded." in description
    assert "No provider IDs were saved from the original reply." in description


@pytest.mark.asyncio
async def test_demo_mode_does_not_prepare_a_review() -> None:
    service, screen, push = _setup(_review(), demo=True)
    assert await release_cloud_receipt(screen, service, "clone", "web-1", MARKER, lambda: True) is None
    service.prepare_cloud_recovery_release.assert_not_awaited()
    push.assert_not_awaited()


@pytest.mark.asyncio
async def test_confirmed_dialog_releases_from_the_tui_surface() -> None:
    review = _review()
    service, screen, _ = _setup(review, confirmed=True)
    result = await release_cloud_receipt(screen, service, "clone", "web-1", MARKER, lambda: True)
    assert result == {"released": True}
    service.release_cloud_recovery.assert_awaited_once_with(
        "clone", "web-1", marker=MARKER, review=review, confirmation=PHRASE, surface="tui",
    )
