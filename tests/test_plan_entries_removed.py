"""No plan lists, sells or shows a GCP or Azure feature."""

from __future__ import annotations

import json
import time

import pytest
from textual.app import App
from textual.widgets import Static

from servonaut.screens.login import LoginScreen
from servonaut.services import entitlement_guard, plan_labels
from servonaut.services.auth_service import AuthService

_CLOUDS = ("gcp", "azure")


def _mentions_a_cloud(keys) -> list[str]:
    return [key for key in keys if any(cloud in key.lower() for cloud in _CLOUDS)]


def test_no_feature_table_names_them():
    assert not _mentions_a_cloud(entitlement_guard.FEATURE_PLANS)
    assert not _mentions_a_cloud(plan_labels.FEATURE_LABELS)
    assert not _mentions_a_cloud(AuthService._KNOWN_BOOL_FEATURES)
    for features in AuthService._PLAN_FEATURES.values():
        assert not _mentions_a_cloud(features)


@pytest.mark.asyncio
@pytest.mark.parametrize("plan", ["solo", "teams"])
async def test_a_payload_that_still_sends_them_loads_without_listing_them(
    tmp_path, monkeypatch, plan,
):
    auth_file = tmp_path / "auth.json"
    flags = {"gcp_provider": True, "azure_provider": True}
    auth_file.write_text(json.dumps({
        "access_token": "test-access-token",
        "refresh_token": "test-refresh-token",
        "expires_at": time.time() + 3600,
        "plan": plan,
        "entitlements": {
            "plan": plan, "features": flags, "custom_limits": flags, **flags,
            "memory_sync": True,
        },
        "entitlements_fetched_at": time.time(),
    }))
    monkeypatch.setattr("servonaut.services.auth_service.AUTH_FILE", auth_file)

    auth = AuthService()

    features = auth.get_plan_features()

    assert features["memory_sync"] is True
    assert not _mentions_a_cloud(features)

    class Host(App):
        auth_service = auth

        def on_mount(self) -> None:
            self.push_screen(LoginScreen())

    # The Account screen also asks the service for a fresh session on opening.
    async def keep_the_session(*_args: object) -> None:
        return None

    monkeypatch.setattr(LoginScreen, "_validate_session", keep_the_session)
    app = Host()
    async with app.run_test() as pilot:
        await pilot.pause()
        listed = app.screen.query_one("#entitlements_info", Static).render().plain

    assert "Memory Sync" in listed
    assert not _mentions_a_cloud([listed])
