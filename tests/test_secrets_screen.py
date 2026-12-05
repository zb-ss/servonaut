"""Tests for the SecretsScreen UX (Step 9).

Two test surfaces:

1. **Pure helpers** (no Textual harness needed):
   :func:`compute_secrets_status` against mocked
   AuthService + EntitlementGuard; :func:`format_relative_age`
   coarse output buckets.

2. **Screen rendering** (Textual ``app.run_test``):
   Five state variants of :class:`SecretsScreen` produce the right
   pill text + body content + don't leak secret values.
   :class:`ConfirmClearCacheModal` returns the right bool on
   keypress.

The "secret values never leak into rendered text" invariant is the
audit-pinned guarantee (the MCP boundary). A mocked provider
returns a known sentinel value; the test asserts the sentinel never
appears in the screen's rendered text.
"""
from __future__ import annotations

import asyncio
import json
import time
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from textual.app import App
from textual.widgets import Static

from servonaut.config.schema import SecretsConfig
from servonaut.widgets.action_button import ActionButton
from servonaut.screens.secrets import SecretsScreen
from servonaut.services.secrets_status import (
    SecretsStatusSummary,
    compute_secrets_status,
    format_relative_age,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _mock_auth(
    *,
    authenticated: bool = True,
    plan: str = "solo",
    cached: SecretsConfig | None = None,
    cache_present: bool = False,
    cache_fresh: bool = False,
    fetched_at: float = 0.0,
) -> MagicMock:
    svc = MagicMock()
    svc.is_authenticated = authenticated
    svc.plan = plan
    svc.cached_secrets_config = MagicMock(
        return_value=cached if cached else SecretsConfig.local_default(),
    )
    svc.is_secrets_cache_present = MagicMock(return_value=cache_present)
    svc.is_secrets_cache_fresh = MagicMock(return_value=cache_fresh)
    svc._token = MagicMock(secrets_fetched_at=fetched_at)
    svc.active_team_slug = AsyncMock(return_value="acme")
    # Keep source consistent with the cached config: a non-local cached config
    # implies team context (real AuthService sets these together). Individual
    # tests override secrets_config_source / cached_user_secrets_config when
    # they need the personal-scope or fallthrough paths.
    _is_team = bool(cached and cached.provider != "local")
    svc.secrets_config_source = MagicMock(return_value="team" if _is_team else None)
    svc.cached_user_secrets_config = MagicMock(
        return_value=SecretsConfig.local_default(),
    )
    return svc


def _mock_guard(allow_secrets: bool = True, allow_team_shared: bool = False) -> MagicMock:
    svc = MagicMock()

    def _check(feature: str):
        if feature == "secrets_management":
            return (allow_secrets, "OK" if allow_secrets else "Requires upgrade")
        if feature == "secrets_team_shared":
            return (allow_team_shared, "OK" if allow_team_shared else "Teams plan")
        return (False, "unknown feature")

    svc.check = MagicMock(side_effect=_check)
    return svc


# ---------------------------------------------------------------------------
# format_relative_age
# ---------------------------------------------------------------------------


class TestFormatRelativeAge:
    def test_zero_is_never(self):
        assert format_relative_age(0) == "never"

    def test_negative_is_never(self):
        assert format_relative_age(-1) == "never"

    @pytest.mark.parametrize("delta,expected", [
        (0, "just now"),
        (3, "just now"),
        (10, "10s ago"),
        (59, "59s ago"),
        (60, "1m ago"),
        (300, "5m ago"),
        (3599, "59m ago"),
        (3600, "1h ago"),
        (86399, "23h ago"),
        (86400, "1 day ago"),
        (172800, "2 days ago"),
    ])
    def test_relative_buckets(self, delta, expected):
        now = 1_000_000_000.0
        assert format_relative_age(now - delta, now=now) == expected


# ---------------------------------------------------------------------------
# compute_secrets_status
# ---------------------------------------------------------------------------


class TestComputeSecretsStatus:
    def test_unauthenticated_returns_blank_snapshot(self):
        auth = _mock_auth(authenticated=False, plan="free")
        guard = _mock_guard(allow_secrets=False)
        s = compute_secrets_status(auth, guard)
        assert s.authenticated is False
        assert s.plan == "free"
        assert s.entitled_secrets_management is False
        assert s.active_provider_name is None
        assert s.cache_present is False

    def test_solo_with_no_team_returns_local_provider(self):
        from servonaut.services.secret_provider import LocalProvider

        auth = _mock_auth(plan="solo")
        guard = _mock_guard(allow_secrets=True)
        with patch(
            "servonaut.services.secret_provider_resolver.resolve_secret_provider",
            return_value=LocalProvider(),
        ):
            s = compute_secrets_status(auth, guard)
        assert s.authenticated is True
        assert s.active_provider_name == "local"
        assert s.local_secrets_path is not None
        assert s.has_health_warning is False

    def test_bitwarden_with_missing_bws_flags_health_warning(self, monkeypatch):
        from servonaut.services.bitwarden_provider import BitwardenProvider

        monkeypatch.delenv("BWS_ACCESS_TOKEN", raising=False)
        auth = _mock_auth(plan="teams", cached=SecretsConfig(
            provider="bitwarden",
            config={"project_id": "aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa", "token_env_var": "BWS_ACCESS_TOKEN"},  # leak-guard:allow (synthetic test UUID)
            updated_at="2026-05-17T00:00:00Z",
        ))
        guard = _mock_guard(allow_secrets=True, allow_team_shared=True)
        provider = BitwardenProvider(project_id="aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa", bws_path="/usr/bin/fake-bws")  # leak-guard:allow (synthetic test UUID)
        with patch("servonaut.services.secret_provider_resolver.resolve_secret_provider", return_value=provider), \
             patch("servonaut.services.secrets_status.shutil.which", return_value=None):
            s = compute_secrets_status(auth, guard)
        assert s.active_provider_name == "bitwarden"
        assert s.bitwarden_project_id == "aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa"  # leak-guard:allow (synthetic test UUID)
        assert s.bws_path is None
        assert s.bws_token_set is False
        assert s.has_health_warning is True

    def test_bitwarden_healthy_no_warning(self, monkeypatch):
        from servonaut.services.bitwarden_provider import BitwardenProvider

        monkeypatch.setenv("BWS_ACCESS_TOKEN", "live-token")
        auth = _mock_auth(plan="teams", cached=SecretsConfig(
            provider="bitwarden",
            # A healthy config carries a UUID-shaped project id — non-UUID
            # values now (deliberately) trip the placeholder health check.
            config={"project_id": "12345678-1234-4321-8765-1234567890ab", "token_env_var": "BWS_ACCESS_TOKEN"},  # leak-guard:allow (synthetic test UUID)
            updated_at="2026-05-17T00:00:00Z",
        ))
        guard = _mock_guard(allow_secrets=True, allow_team_shared=True)
        provider = BitwardenProvider(project_id="12345678-1234-4321-8765-1234567890ab", bws_path="/usr/bin/fake-bws")  # leak-guard:allow (synthetic test UUID)
        with patch("servonaut.services.secret_provider_resolver.resolve_secret_provider", return_value=provider), \
             patch("servonaut.services.secrets_status.shutil.which", return_value="/usr/local/bin/bws"):
            s = compute_secrets_status(auth, guard)
        assert s.has_health_warning is False
        assert s.bws_token_set is True
        assert s.bws_path == "/usr/local/bin/bws"


# ---------------------------------------------------------------------------
# Screen rendering — Textual app harness
# ---------------------------------------------------------------------------


class _WrapperApp(App):
    """Minimal host app that pushes SecretsScreen on mount and exposes the
    services :class:`SecretsScreen` reads via ``self.app``."""

    def __init__(self, *, auth, guard, **kwargs):
        super().__init__(**kwargs)
        self.auth_service = auth
        self.entitlement_guard = guard
        self.api_client = MagicMock()
        self.ssh_service = MagicMock()

    def on_mount(self) -> None:
        self.push_screen(SecretsScreen())


def _collect_rendered_text(app: App) -> str:
    """Concatenate every Static widget's render() output for "values never
    leak" asserts.

    ``Static.render()`` returns the resolved Rich renderable (markup
    stripped, plain text remaining). ``Static.renderable`` is None
    in Textual's current API — :meth:`render` is the right accessor.
    """
    out: list[str] = []
    for s in app.screen.query(Static):
        try:
            r = s.render()
            if r is None:
                continue
            out.append(str(r))
        except Exception:  # noqa: BLE001
            continue
    out.extend(button.words for button in app.screen.query(ActionButton))
    return "\n".join(out)


class TestSecretsScreenStates:
    @pytest.mark.asyncio
    async def test_unauthenticated_state(self):
        auth = _mock_auth(authenticated=False)
        guard = _mock_guard(allow_secrets=False)
        app = _WrapperApp(auth=auth, guard=guard)
        async with app.run_test(headless=True) as pilot:
            await pilot.pause()
            await pilot.pause(0.05)
            text = _collect_rendered_text(app)
            assert "Not signed in" in text
            assert "Open login" in text

    @pytest.mark.asyncio
    async def test_free_tier_state(self):
        auth = _mock_auth(plan="free")
        guard = _mock_guard(allow_secrets=False)
        app = _WrapperApp(auth=auth, guard=guard)
        async with app.run_test(headless=True) as pilot:
            await pilot.pause()
            await pilot.pause(0.05)
            text = _collect_rendered_text(app)
            assert "Upgrade required" in text
            assert "Open pricing" in text

    @pytest.mark.asyncio
    async def test_local_provider_state(self):
        from servonaut.services.secret_provider import LocalProvider

        auth = _mock_auth(plan="solo")
        guard = _mock_guard(allow_secrets=True)
        with patch(
            "servonaut.services.secret_provider_resolver.resolve_secret_provider",
            return_value=LocalProvider(),
        ):
            app = _WrapperApp(auth=auth, guard=guard)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                await pilot.pause(0.05)
                text = _collect_rendered_text(app)
                assert "Local" in text and "active" in text
                assert "List stored secrets" in text

    @pytest.mark.asyncio
    async def test_bitwarden_healthy_state(self, monkeypatch):
        from servonaut.services.bitwarden_provider import BitwardenProvider

        monkeypatch.setenv("BWS_ACCESS_TOKEN", "healthy")
        auth = _mock_auth(plan="teams", cached=SecretsConfig(
            provider="bitwarden",
            config={"project_id": "12345678-1234-4321-8765-1234567890ab", "token_env_var": "BWS_ACCESS_TOKEN"},  # leak-guard:allow (synthetic test UUID)
            updated_at="2026-05-17T00:00:00Z",
        ), cache_present=True, cache_fresh=True, fetched_at=time.time() - 30)
        guard = _mock_guard(allow_secrets=True, allow_team_shared=True)
        provider = BitwardenProvider(project_id="12345678-1234-4321-8765-1234567890ab", bws_path="/usr/bin/fake-bws")  # leak-guard:allow (synthetic test UUID)
        with patch("servonaut.services.secret_provider_resolver.resolve_secret_provider", return_value=provider), \
             patch("servonaut.services.secrets_status.shutil.which", return_value="/usr/local/bin/bws"):
            app = _WrapperApp(auth=auth, guard=guard)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                await pilot.pause(0.05)
                text = _collect_rendered_text(app)
                assert "Bitwarden" in text and "active" in text
                assert "12345678-1234-4321-8765-1234567890ab" in text  # project id visible  # leak-guard:allow (synthetic test UUID)
                assert "Refresh from server" in text

    @pytest.mark.asyncio
    async def test_bitwarden_needs_attention_state(self, monkeypatch):
        from servonaut.services.bitwarden_provider import BitwardenProvider

        monkeypatch.delenv("BWS_ACCESS_TOKEN", raising=False)
        auth = _mock_auth(plan="teams", cached=SecretsConfig(
            provider="bitwarden",
            config={"project_id": "bbbbbbbb-2222-4222-8222-bbbbbbbbbbbb", "token_env_var": "BWS_ACCESS_TOKEN"},  # leak-guard:allow (synthetic test UUID)
            updated_at="2026-05-17T00:00:00Z",
        ))
        guard = _mock_guard(allow_secrets=True, allow_team_shared=True)
        provider = BitwardenProvider(project_id="bbbbbbbb-2222-4222-8222-bbbbbbbbbbbb", bws_path="/usr/bin/fake-bws")  # leak-guard:allow (synthetic test UUID)
        with patch("servonaut.services.secret_provider_resolver.resolve_secret_provider", return_value=provider), \
             patch("servonaut.services.secrets_status.shutil.which", return_value=None):
            app = _WrapperApp(auth=auth, guard=guard)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                await pilot.pause(0.05)
                text = _collect_rendered_text(app)
                assert "needs attention" in text
                assert "falling back to ~/.ssh" in text


# ---------------------------------------------------------------------------
# Audit pin — secret VALUES never appear in rendered text
# ---------------------------------------------------------------------------


class TestNoValueLeaks:
    """The hardest invariant: secret VALUES (not names) never cross the
    UI boundary. Loud failure if a future refactor accidentally
    renders a value."""

    @pytest.mark.asyncio
    async def test_secret_values_never_leak(self, monkeypatch):
        """Pin: even with a provider returning ``UNIQUE_SECRET_VALUE_xyz_abc``,
        that string never appears anywhere in the rendered screen.

        SecretsScreen itself only renders metadata; this test guards
        against a future regression where someone wires the value
        column into the status display by mistake.
        """
        sentinel = "UNIQUE_SECRET_VALUE_xyz_abc_8675309"
        from servonaut.services.bitwarden_provider import BitwardenProvider

        monkeypatch.setenv("BWS_ACCESS_TOKEN", sentinel)  # token IS a value
        provider = BitwardenProvider(project_id="bbbbbbbb-2222-4222-8222-bbbbbbbbbbbb", bws_path="/usr/bin/fake-bws")  # leak-guard:allow (synthetic test UUID)
        # ALSO have provider.get_secret return the sentinel if invoked.
        provider.get_secret = AsyncMock(return_value=sentinel)
        provider.list_secrets = AsyncMock(return_value=["name1", "name2"])

        auth = _mock_auth(plan="teams", cached=SecretsConfig(
            provider="bitwarden",
            config={"project_id": "bbbbbbbb-2222-4222-8222-bbbbbbbbbbbb", "token_env_var": "BWS_ACCESS_TOKEN"},  # leak-guard:allow (synthetic test UUID)
            updated_at="2026-05-17T00:00:00Z",
        ))
        guard = _mock_guard(allow_secrets=True, allow_team_shared=True)
        with patch("servonaut.services.secret_provider_resolver.resolve_secret_provider", return_value=provider), \
             patch("servonaut.services.secrets_status.shutil.which", return_value="/usr/local/bin/bws"):
            app = _WrapperApp(auth=auth, guard=guard)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                await pilot.pause(0.05)
                text = _collect_rendered_text(app)
                # Token value (a kind of secret) must NEVER appear.
                assert sentinel not in text, (
                    "Token value leaked into the screen — the audit-fix-7 "
                    "MCP-boundary invariant is broken. Check whether "
                    "_render_bitwarden accidentally interpolates the env var "
                    "VALUE instead of just the NAME."
                )


# ---------------------------------------------------------------------------
# ConfirmClearCacheModal
# ---------------------------------------------------------------------------


class TestConfirmClearCacheModal:
    """The modal returns True/False/None via Screen.dismiss; verified by
    pushing it on a wrapper app and asserting the callback receives
    the right value."""

    @pytest.mark.asyncio
    async def test_y_keypress_returns_true(self):
        from servonaut.screens.secrets_clear_modal import ConfirmClearCacheModal

        results: list = []

        class _App(App):
            def on_mount(self) -> None:
                self.push_screen(
                    ConfirmClearCacheModal(),
                    lambda r: results.append(r),
                )

        async with _App().run_test(headless=True) as pilot:
            await pilot.pause()
            await pilot.press("y")
            await pilot.pause()
        assert results == [True]

    @pytest.mark.asyncio
    async def test_n_keypress_returns_false(self):
        from servonaut.screens.secrets_clear_modal import ConfirmClearCacheModal

        results: list = []

        class _App(App):
            def on_mount(self) -> None:
                self.push_screen(
                    ConfirmClearCacheModal(),
                    lambda r: results.append(r),
                )

        async with _App().run_test(headless=True) as pilot:
            await pilot.pause()
            await pilot.press("n")
            await pilot.pause()
        assert results == [False]

    @staticmethod
    def _modal_text(app: App) -> str:
        return str(app.screen.query_one("#confirm_clear_text", Static).render())

    @pytest.mark.asyncio
    async def test_text_names_local_store_without_personal_config(self):
        from servonaut.screens.secrets_clear_modal import ConfirmClearCacheModal

        class _App(App):
            def on_mount(self) -> None:
                self.push_screen(ConfirmClearCacheModal())

        app = _App()
        async with app.run_test(headless=True) as pilot:
            await pilot.pause()
            assert "fall back to the local store" in self._modal_text(app)

    @pytest.mark.asyncio
    async def test_clear_from_secrets_screen_names_personal_config(self):
        """Clearing drops only the TEAM cache: with a personal config cached,
        that config applies next, so the dialog must not promise the local
        store."""
        from servonaut.services.secret_provider import LocalProvider

        auth = _mock_auth(plan="solo")
        auth.is_user_secrets_cache_present = MagicMock(return_value=True)
        guard = _mock_guard(allow_secrets=True)
        with patch(
            "servonaut.services.secret_provider_resolver.resolve_secret_provider",
            return_value=LocalProvider(),
        ):
            app = _WrapperApp(auth=auth, guard=guard)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                app.screen.action_clear_cache()
                await pilot.pause()
                text = self._modal_text(app)
                assert "personal secrets-config is kept" in text
                assert "local store" not in text


# ---------------------------------------------------------------------------
# Config hygiene — placeholder project ids + team-shadowed personal config
# ---------------------------------------------------------------------------


class TestConfigHygiene:
    """A non-UUID project id (e.g. a "<uuid>" placeholder left in team web
    settings) can never resolve secrets — it must read as needs-attention,
    and a personal config it shadows must be visible."""

    UUID_TEAM = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"  # leak-guard:allow (synthetic test UUID)
    UUID_USER = "11111111-2222-4333-8444-555555555555"  # leak-guard:allow (synthetic test UUID)

    def _bitwarden_status(self, monkeypatch, project_id, *, source="team",
                          user_project=None):
        from servonaut.services.bitwarden_provider import BitwardenProvider
        from servonaut.config.schema import SecretsConfig as _SC

        monkeypatch.setenv("BWS_ACCESS_TOKEN", "live-token")
        auth = _mock_auth(plan="teams", cached=SecretsConfig(
            provider="bitwarden",
            config={"project_id": project_id, "token_env_var": "BWS_ACCESS_TOKEN"},
            updated_at="2026-05-24T00:00:00Z",
        ))
        auth.secrets_config_source = MagicMock(return_value=source)
        auth.cached_user_secrets_config = MagicMock(return_value=_SC(
            provider="bitwarden",
            config={"project_id": user_project} if user_project else {},
            updated_at="2026-07-09T00:00:00Z",
        ))
        guard = _mock_guard(allow_secrets=True, allow_team_shared=True)
        provider = BitwardenProvider(project_id=project_id, bws_path="/usr/bin/fake-bws")
        with patch("servonaut.services.secret_provider_resolver.resolve_secret_provider", return_value=provider), \
             patch("servonaut.services.secrets_status.shutil.which", return_value="/usr/local/bin/bws"):
            return compute_secrets_status(auth, guard)

    def test_placeholder_project_id_is_health_warning(self, monkeypatch):
        """The literal '<uuid>' placeholder must not read as active/healthy."""
        s = self._bitwarden_status(monkeypatch, "<uuid>")
        assert s.project_id_invalid is True
        assert s.has_health_warning is True

    def test_non_uuid_project_id_is_health_warning(self, monkeypatch):
        s = self._bitwarden_status(monkeypatch, "proj-123")
        assert s.project_id_invalid is True
        assert s.has_health_warning is True

    def test_valid_uuid_project_id_is_healthy(self, monkeypatch):
        s = self._bitwarden_status(monkeypatch, self.UUID_TEAM)
        assert s.project_id_invalid is False
        assert s.has_health_warning is False

    def test_broken_team_falls_through_to_personal(self, monkeypatch):
        """A broken team config is skipped in favour of a usable personal one:
        the personal config becomes active, and the ignored team id is flagged."""
        s = self._bitwarden_status(
            monkeypatch, "<uuid>", source="team", user_project=self.UUID_USER,
        )
        assert s.active_provider_name == "bitwarden"
        assert s.bitwarden_project_id == self.UUID_USER   # personal is live
        assert s.team_config_broken is True
        assert s.broken_team_project_id == "<uuid>"
        assert s.project_id_invalid is False              # active id is valid
        assert s.shadowed_user_project_id is None         # personal is USED, not hidden
        assert s.has_health_warning is True               # the broken team is flagged

    def test_valid_team_shadows_valid_personal(self, monkeypatch):
        """A VALID team config takes precedence over a valid personal one; the
        personal project is surfaced as shadowed so it's not silently hidden."""
        s = self._bitwarden_status(
            monkeypatch, self.UUID_TEAM, source="team", user_project=self.UUID_USER,
        )
        assert s.active_provider_name == "bitwarden"
        assert s.bitwarden_project_id == self.UUID_TEAM
        assert s.shadowed_user_project_id == self.UUID_USER
        assert s.team_config_broken is False

    def test_no_shadow_when_ids_match(self, monkeypatch):
        s = self._bitwarden_status(
            monkeypatch, self.UUID_TEAM, source="team",
            user_project=self.UUID_TEAM,
        )
        assert s.shadowed_user_project_id is None

    def test_no_shadow_when_personal_is_the_source(self, monkeypatch):
        s = self._bitwarden_status(
            monkeypatch, self.UUID_USER, source="user",
            user_project=self.UUID_USER,
        )
        assert s.shadowed_user_project_id is None

    def test_is_valid_project_id_shapes(self):
        from servonaut.services.secrets_status import is_valid_project_id
        assert is_valid_project_id("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee")  # leak-guard:allow (synthetic test UUID)
        assert not is_valid_project_id("<uuid>")
        assert not is_valid_project_id("")
        assert not is_valid_project_id(None)
        assert not is_valid_project_id("proj-123")
        assert not is_valid_project_id("aaaaaaaa-bbbb-4ccc-8ddd")  # truncated


class TestConfigHygieneRendering:
    """Panel rendering for the hygiene states."""

    async def _render(self, monkeypatch, *, team_pid, user_pid, which="/usr/local/bin/bws"):
        from servonaut.services.bitwarden_provider import BitwardenProvider
        from servonaut.services.secret_provider import LocalProvider
        from servonaut.config.schema import SecretsConfig as _SC

        monkeypatch.setenv("BWS_ACCESS_TOKEN", "healthy")
        auth = _mock_auth(plan="teams", cached=SecretsConfig(
            provider="bitwarden",
            config={"project_id": team_pid, "token_env_var": "BWS_ACCESS_TOKEN"},
            updated_at="2026-05-24T00:00:00Z",
        ), cache_present=True, cache_fresh=True, fetched_at=time.time() - 30)
        auth.secrets_config_source = MagicMock(return_value="team")
        auth.cached_user_secrets_config = MagicMock(return_value=(
            _SC(provider="bitwarden", config={"project_id": user_pid},
                updated_at="2026-07-09T00:00:00Z")
            if user_pid else _SC.local_default()
        ))
        guard = _mock_guard(allow_secrets=True, allow_team_shared=True)
        # resolve_secret_provider is used only for the local path here; return a
        # LocalProvider so the local-fallback path renders its store path.
        with patch("servonaut.services.secret_provider_resolver.resolve_secret_provider",
                   return_value=LocalProvider()), \
             patch("servonaut.services.secrets_status.shutil.which", return_value=which):
            app = _WrapperApp(auth=auth, guard=guard)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                await pilot.pause(0.05)
                return _collect_rendered_text(app)

    @pytest.mark.asyncio
    async def test_broken_team_no_personal_renders_local_fallback(self, monkeypatch):
        """Broken team, no usable personal → Local fallback, flagged invalid."""
        text = await self._render(monkeypatch, team_pid="<uuid>", user_pid=None)
        assert "needs attention" in text
        assert "not a valid project UUID" in text

    @pytest.mark.asyncio
    async def test_broken_team_with_personal_renders_fallthrough(self, monkeypatch):
        """Broken team + usable personal → personal active; team id flagged as
        ignored rather than the panel claiming a Local fallback."""
        personal = "11111111-2222-4333-8444-555555555555"  # leak-guard:allow (synthetic test UUID)
        text = await self._render(monkeypatch, team_pid="<uuid>", user_pid=personal)
        assert "needs attention" in text
        assert personal in text                       # personal config is live
        assert "using your personal config" in text   # the fallthrough note
        assert "<uuid>" in text                        # the ignored team id shows


class TestClearActionVisibility:
    """The Local fallback view must offer 'Clear cached config' when a
    server-supplied config is cached (e.g. a broken team config that forced
    the fallback) — otherwise the only way to drop it is an invisible keypress."""

    @pytest.mark.asyncio
    async def _local_view_text(self, monkeypatch, *, project_id, source):
        from servonaut.services.secret_provider import LocalProvider
        from servonaut.config.schema import SecretsConfig as _SC

        auth = _mock_auth(plan="teams", cached=_SC(
            provider="bitwarden",
            config={"project_id": project_id, "token_env_var": "BWS_ACCESS_TOKEN"},
            updated_at="2026-05-24T00:00:00Z",
        ))
        auth.secrets_config_source = MagicMock(return_value=source)
        auth.cached_user_secrets_config = MagicMock(return_value=_SC.local_default())
        guard = _mock_guard(allow_secrets=True, allow_team_shared=True)
        # Invalid project id → resolver falls back to LocalProvider.
        with patch("servonaut.services.secret_provider_resolver.resolve_secret_provider",
                   return_value=LocalProvider()), \
             patch("servonaut.services.secrets_status.shutil.which", return_value="/usr/local/bin/bws"):
            app = _WrapperApp(auth=auth, guard=guard)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                await pilot.pause(0.05)
                return _collect_rendered_text(app)

    @pytest.mark.asyncio
    async def test_clear_action_shown_on_invalid_config_fallback(self, monkeypatch):
        text = await self._local_view_text(monkeypatch, project_id="<uuid>", source="team")
        assert "Local" in text and "active" in text
        assert "Clear cached config" in text  # the c action is visible in the fallback

    @pytest.mark.asyncio
    async def test_clear_action_absent_on_pure_local(self, monkeypatch):
        # No cached server config → a genuine Local-only setup, no cache to clear.
        from servonaut.services.secret_provider import LocalProvider
        from servonaut.config.schema import SecretsConfig as _SC
        auth = _mock_auth(plan="solo", cached=_SC.local_default())
        auth.secrets_config_source = MagicMock(return_value=None)
        auth.cached_user_secrets_config = MagicMock(return_value=_SC.local_default())
        guard = _mock_guard(allow_secrets=True, allow_team_shared=False)
        with patch("servonaut.services.secret_provider_resolver.resolve_secret_provider",
                   return_value=LocalProvider()):
            app = _WrapperApp(auth=auth, guard=guard)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                await pilot.pause(0.05)
                text = _collect_rendered_text(app)
        assert "Clear cached config" not in text


class TestOpenDocsKey:
    """'Open docs' has its own key (d); o stays with the team settings."""

    @staticmethod
    def _cases():
        from servonaut.services.secret_provider import LocalProvider

        return {
            "unauthenticated": (_mock_auth(authenticated=False), _mock_guard(allow_secrets=False), None),
            "free": (_mock_auth(plan="free"), _mock_guard(allow_secrets=False), None),
            "local": (_mock_auth(plan="solo"), _mock_guard(allow_secrets=True), LocalProvider()),
        }

    @pytest.mark.asyncio
    @pytest.mark.parametrize("state", ["unauthenticated", "free", "local"])
    async def test_docs_button_carries_d_and_both_open_the_docs(self, state, monkeypatch):
        from servonaut.screens import secrets as secrets_module

        opened: list[str] = []
        monkeypatch.setattr(
            secrets_module, "open_browser_url", lambda notify, url, **kw: opened.append(url)
        )
        auth, guard, provider = self._cases()[state]
        with patch(
            "servonaut.services.secret_provider_resolver.resolve_secret_provider",
            return_value=provider,
        ):
            app = _WrapperApp(auth=auth, guard=guard)
            async with app.run_test(headless=True) as pilot:
                await pilot.pause()
                await pilot.pause(0.05)
                docs = [b for b in app.screen.query(ActionButton) if b.words == "Open docs"]
                assert [b.id for b in docs] == ["secrets_action_d"]
                assert docs[0]._key == "d"
                docs[0].press()
                await pilot.pause()
                assert opened == [secrets_module._DOCS_URL]
                await pilot.press("d")
                await pilot.pause()
                assert opened == [secrets_module._DOCS_URL] * 2
                assert not any(
                    b._key == "o" and b.words == "Open docs" for b in app.screen.query(ActionButton)
                )
