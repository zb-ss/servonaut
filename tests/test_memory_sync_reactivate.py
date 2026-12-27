"""Tests for the Memory Sync startup reactivation path in ServonautApp.

Strategy: same duck-typed stub pattern as test_app_fleet_auto_scan.py —
we bind the unbound async method onto a minimal SimpleNamespace that
provides exactly the attributes the method reads, then drive it directly
with pytest-asyncio.

Covers:
- _reactivate_memory_sync no-ops when sync service is None.
- _reactivate_memory_sync no-ops when already configured.
- _reactivate_memory_sync no-ops when not enrolled locally.
- _reactivate_memory_sync no-ops when not authenticated.
- _reactivate_memory_sync no-ops when memory_sync feature absent.
- Silent path calls bootstrap with a keychain provider when
  sync_remember_device=True + keychain available + passphrase present.
- Silent path clears keychain on failure then falls through to prompt.
- Prompt-cancel (RuntimeError from bootstrap) is swallowed (no crash).
- Successful bootstrap calls _propagate_memory_key_material + _start_memory_sync_loop
  (indirectly — we just verify bootstrap_memory_cloud is called).
"""

from __future__ import annotations

import asyncio
import inspect
import logging
import types
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

import servonaut.app as _app_module
from servonaut.app import ServonautApp
from servonaut.config.schema import AppConfig, MemoryConfig


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_memory_config(*, sync_remember_device: bool = False) -> MemoryConfig:
    return MemoryConfig(sync_remember_device=sync_remember_device)


def _make_config(memory: MemoryConfig) -> AppConfig:
    return AppConfig(memory=memory)


def _make_sync_service(
    *,
    is_configured: bool = False,
    enrolled_locally: bool = True,
) -> MagicMock:
    svc = MagicMock()
    svc.is_configured = is_configured
    svc.is_enrolled_locally = MagicMock(return_value=enrolled_locally)
    return svc


def _make_auth_service(
    *,
    is_authenticated: bool = True,
    has_memory_sync: bool = True,
) -> MagicMock:
    auth = MagicMock()
    auth.is_authenticated = is_authenticated
    auth.has_feature = MagicMock(
        side_effect=lambda slug: (
            has_memory_sync if slug in ("memory_sync", "personal_vault") else False
        )
    )
    return auth


def _make_stub(
    *,
    sync_service=None,
    auth_service=None,
    memory_config: MemoryConfig | None = None,
    bootstrap_side_effect=None,
) -> SimpleNamespace:
    if memory_config is None:
        memory_config = _make_memory_config()
    config = _make_config(memory_config)

    config_manager = MagicMock()
    config_manager.get = MagicMock(return_value=config)
    config_manager.update = MagicMock()

    stub = SimpleNamespace(
        memory_sync_service=sync_service,
        auth_service=auth_service,
        config_manager=config_manager,
        notify=MagicMock(),
        _propagate_memory_key_material=MagicMock(),
    )

    # bootstrap_memory_cloud is always async.
    if bootstrap_side_effect is not None:
        stub.bootstrap_memory_cloud = AsyncMock(side_effect=bootstrap_side_effect)
    else:
        stub.bootstrap_memory_cloud = AsyncMock(return_value=None)
    stub.memory_key_custody = None
    stub.vault_command_service = None
    for name in (
        "_memory_unlock_applies", "_after_memory_unlock",
        "_notify_vault_custody_locked", "_forget_memory_passphrase_leftovers",
        "_reactivate_memory_sync_once", "_reactivate_memory_unlock",
        "_memory_marker_says_vault", "_resolve_custody_quietly",
    ):
        setattr(stub, name, types.MethodType(getattr(ServonautApp, name), stub))
    # The start-up custody pass: a passphrase account (False) by default, so
    # the tests below exercise the remembered-passphrase path as before.
    stub._unlock_memory_from_custody = AsyncMock(return_value=False)

    # Bind the real helper methods that the orchestration coroutines call on
    # ``self`` (the silent-unlock path was extracted out of the single
    # reactivation method into these helpers).
    stub._try_silent_memory_unlock = types.MethodType(
        ServonautApp._try_silent_memory_unlock, stub
    )
    stub._clear_remember_device = types.MethodType(
        ServonautApp._clear_remember_device, stub
    )
    stub._remember_passphrase_expired = types.MethodType(
        ServonautApp._remember_passphrase_expired, stub
    )
    stub._unlock_memory_sync_with_prompt = types.MethodType(
        ServonautApp._unlock_memory_sync_with_prompt, stub
    )

    return stub


async def _run_reactivate(stub: SimpleNamespace) -> None:
    """Drive the SILENT-only startup reactivation (no modal)."""
    await ServonautApp._reactivate_memory_sync(stub)  # type: ignore[arg-type]


async def _run_prompt(stub: SimpleNamespace) -> None:
    """Drive the contextual unlock (silent then modal prompt)."""
    await ServonautApp.prompt_memory_sync_unlock(stub)  # type: ignore[arg-type]


def _scheduled_worker_coroutine_names(stub: SimpleNamespace) -> set[str]:
    """Return worker coroutine names and close each un-awaited coroutine.

    ``on_user_login_success`` intentionally hands coroutines to Textual's
    worker scheduler. These focused unit tests replace that scheduler with a
    mock, so they own closing the captured coroutines.
    """
    coroutine_names: set[str] = set()
    for worker_call in stub.run_worker.call_args_list:
        coroutine = worker_call.args[0]
        assert inspect.iscoroutine(coroutine)
        coroutine_names.add(coroutine.cr_code.co_name)
        coroutine.close()
    return coroutine_names


def _make_login_lifecycle_stub(
    *,
    relay_manager: object | None,
    enrolled_locally: bool,
) -> SimpleNamespace:
    """Build the minimal app shape consumed by ``on_user_login_success``."""
    sync_service = _make_sync_service(enrolled_locally=enrolled_locally)
    stub = SimpleNamespace(
        relay_manager=relay_manager,
        memory_sync_service=sync_service,
        auth_service=_make_auth_service(),
        run_worker=MagicMock(),
        _init_relay_manager=MagicMock(),
        _note_saved_team_options=MagicMock(),
        _refresh_navigation_and_tab_gates=MagicMock(
            spec=ServonautApp._refresh_navigation_and_tab_gates
        ),
    )
    stub._refresh_teams_after_login = types.MethodType(
        ServonautApp._refresh_teams_after_login, stub
    )
    stub._reactivate_memory_sync = types.MethodType(
        ServonautApp._reactivate_memory_sync, stub
    )
    stub._start_relay_with_toast = types.MethodType(
        ServonautApp._start_relay_with_toast, stub
    )
    return stub


# ---------------------------------------------------------------------------
# Guard conditions — must be no-ops
# ---------------------------------------------------------------------------


class TestReactivateGuards:
    @pytest.mark.asyncio
    async def test_noop_when_sync_service_is_none(self) -> None:
        stub = _make_stub(sync_service=None)
        await _run_reactivate(stub)
        stub.bootstrap_memory_cloud.assert_not_called()

    @pytest.mark.asyncio
    async def test_noop_when_already_configured(self) -> None:
        sync = _make_sync_service(is_configured=True)
        stub = _make_stub(sync_service=sync, auth_service=_make_auth_service())
        await _run_reactivate(stub)
        stub.bootstrap_memory_cloud.assert_not_called()

    @pytest.mark.asyncio
    async def test_noop_when_not_enrolled_locally(self) -> None:
        sync = _make_sync_service(is_configured=False, enrolled_locally=False)
        stub = _make_stub(sync_service=sync, auth_service=_make_auth_service())
        await _run_reactivate(stub)
        stub.bootstrap_memory_cloud.assert_not_called()

    @pytest.mark.asyncio
    async def test_noop_when_not_authenticated(self) -> None:
        sync = _make_sync_service(enrolled_locally=True)
        auth = _make_auth_service(is_authenticated=False)
        stub = _make_stub(sync_service=sync, auth_service=auth)
        await _run_reactivate(stub)
        stub.bootstrap_memory_cloud.assert_not_called()

    @pytest.mark.asyncio
    async def test_noop_when_no_memory_sync_feature(self) -> None:
        sync = _make_sync_service(enrolled_locally=True)
        auth = _make_auth_service(has_memory_sync=False)
        stub = _make_stub(sync_service=sync, auth_service=auth)
        await _run_reactivate(stub)
        stub.bootstrap_memory_cloud.assert_not_called()

    @pytest.mark.asyncio
    async def test_noop_when_auth_service_is_none(self) -> None:
        sync = _make_sync_service(enrolled_locally=True)
        stub = _make_stub(sync_service=sync, auth_service=None)
        await _run_reactivate(stub)
        stub.bootstrap_memory_cloud.assert_not_called()


# ---------------------------------------------------------------------------
# Login lifecycle — reactivation is independent from the relay listener
# ---------------------------------------------------------------------------


class TestLoginReactivatesEnrolledMemorySync:
    def test_enrolled_device_schedules_reactivation_without_relay_manager(self) -> None:
        """A live login must restore an enrolled device even without a relay."""
        stub = _make_login_lifecycle_stub(
            relay_manager=None,
            enrolled_locally=True,
        )

        ServonautApp.on_user_login_success(stub)  # type: ignore[arg-type]

        worker_coroutines = _scheduled_worker_coroutine_names(stub)
        assert worker_coroutines == {"_reactivate_memory_sync"}

    def test_enrolled_device_schedules_relay_and_memory_workers(self) -> None:
        """Relay startup must not suppress the independent Memory Sync worker."""
        stub = _make_login_lifecycle_stub(
            relay_manager=MagicMock(),
            enrolled_locally=True,
        )

        ServonautApp.on_user_login_success(stub)  # type: ignore[arg-type]

        worker_coroutines = _scheduled_worker_coroutine_names(stub)
        assert worker_coroutines == {
            "_start_relay_with_toast",
            "_reactivate_memory_sync",
        }

    def test_unenrolled_device_does_not_schedule_memory_reactivation(self) -> None:
        """Logging in alone must not create an unlock flow for a new device."""
        stub = _make_login_lifecycle_stub(
            relay_manager=MagicMock(),
            enrolled_locally=False,
        )

        ServonautApp.on_user_login_success(stub)  # type: ignore[arg-type]

        worker_coroutines = _scheduled_worker_coroutine_names(stub)
        assert worker_coroutines == {"_start_relay_with_toast"}


# ---------------------------------------------------------------------------
# Silent path (keychain)
# ---------------------------------------------------------------------------


class TestSilentPath:
    @pytest.mark.asyncio
    async def test_silent_path_calls_bootstrap_with_keychain_provider(self) -> None:
        """When remember=True and keychain has passphrase, bootstrap is called
        with a provider that returns the stored passphrase (no modal)."""
        import servonaut.services.memory.passphrase_store as ps

        sync = _make_sync_service(enrolled_locally=True)
        auth = _make_auth_service()
        mem_cfg = _make_memory_config(sync_remember_device=True)
        stub = _make_stub(sync_service=sync, auth_service=auth, memory_config=mem_cfg)

        with (
            patch.object(ps, "_HAS_KEYRING", True),
            patch.object(
                ps,
                "_keyring",
                _make_fake_keyring(backend_module="keyring.backends.SecretService", pw="my-pw"),
            ),
        ):
            await _run_reactivate(stub)

        stub.bootstrap_memory_cloud.assert_called_once()
        # The provider was passed as a keyword arg — verify it's not None
        _, kwargs = stub.bootstrap_memory_cloud.call_args
        assert kwargs.get("passphrase_provider") is not None
        # The provider is an async callable that returns the stored passphrase
        provider = kwargs["passphrase_provider"]
        pw_returned = await provider("unlock")
        assert pw_returned == "my-pw"

    @pytest.mark.asyncio
    async def test_silent_path_skipped_when_keychain_unavailable(self) -> None:
        """When keychain is unavailable, the silent path is skipped.

        Driven through the contextual unlock (``prompt_memory_sync_unlock``):
        the silent attempt finds no keychain, so the modal prompt runs with
        NO keychain provider.
        """
        import servonaut.services.memory.passphrase_store as ps

        sync = _make_sync_service(enrolled_locally=True)
        auth = _make_auth_service()
        mem_cfg = _make_memory_config(sync_remember_device=True)
        stub = _make_stub(
            sync_service=sync,
            auth_service=auth,
            memory_config=mem_cfg,
            # bootstrap raises RuntimeError to simulate user cancel on the prompt
            bootstrap_side_effect=RuntimeError("cancelled"),
        )

        with patch.object(ps, "_HAS_KEYRING", False), patch.object(ps, "_keyring", None):
            await _run_prompt(stub)

        # bootstrap_memory_cloud WAS called (the prompt path), not with a
        # keychain provider but with no args (falls back to modal prompt).
        stub.bootstrap_memory_cloud.assert_called_once()
        _, kwargs = stub.bootstrap_memory_cloud.call_args
        # No passphrase_provider means the prompt path ran
        assert kwargs.get("passphrase_provider") is None

    @pytest.mark.asyncio
    async def test_silent_path_clears_keychain_on_wrong_passphrase_then_prompts(
        self,
    ) -> None:
        """MAJOR-1: when can_unwrap_local returns False (wrong/stale passphrase),
        the keychain is cleared and the prompt path runs.

        Driven through ``prompt_memory_sync_unlock``: the silent attempt detects
        the stale passphrase locally (BEFORE any bootstrap), clears it, then the
        modal prompt runs.
        """
        import servonaut.services.memory.passphrase_store as ps

        sync = _make_sync_service(enrolled_locally=True)
        # Simulate wrong/stale passphrase detected locally
        sync.can_unwrap_local = MagicMock(return_value=False)
        sync.clear_local_keypair_cache = MagicMock()
        auth = _make_auth_service()
        mem_cfg = _make_memory_config(sync_remember_device=True)

        call_count = 0

        async def _bootstrap_side_effect(**kwargs):
            nonlocal call_count
            call_count += 1
            # can_unwrap_local=False means we skip silent bootstrap entirely.
            # The only call is from the prompt path, which the user cancels.
            raise RuntimeError("cancelled")

        stub = _make_stub(
            sync_service=sync,
            auth_service=auth,
            memory_config=mem_cfg,
            bootstrap_side_effect=_bootstrap_side_effect,
        )

        kr = _make_fake_keyring(
            backend_module="keyring.backends.SecretService", pw="stale-pw"
        )

        with (
            patch.object(ps, "_HAS_KEYRING", True),
            patch.object(ps, "_keyring", kr),
        ):
            await _run_prompt(stub)

        # Keychain was cleared (wrong passphrase detected locally)
        kr.delete_password.assert_called_once()
        # Cache was cleared
        sync.clear_local_keypair_cache.assert_called_once()
        # Only the prompt call reached bootstrap (silent path skipped)
        assert call_count == 1

    @pytest.mark.asyncio
    async def test_silent_path_success_does_not_call_prompt(self) -> None:
        """If silent reactivation succeeds, the modal prompt is NOT shown."""
        import servonaut.services.memory.passphrase_store as ps

        sync = _make_sync_service(enrolled_locally=True)
        auth = _make_auth_service()
        mem_cfg = _make_memory_config(sync_remember_device=True)
        stub = _make_stub(
            sync_service=sync,
            auth_service=auth,
            memory_config=mem_cfg,
            # Silent bootstrap succeeds (returns None)
        )

        with (
            patch.object(ps, "_HAS_KEYRING", True),
            patch.object(
                ps,
                "_keyring",
                _make_fake_keyring(backend_module="keyring.backends.SecretService", pw="pw"),
            ),
        ):
            await _run_reactivate(stub)

        # Only ONE bootstrap call (the silent one), not two
        stub.bootstrap_memory_cloud.assert_called_once()


# ---------------------------------------------------------------------------
# Prompt path
# ---------------------------------------------------------------------------


class TestPromptPath:
    @pytest.mark.asyncio
    async def test_prompt_cancel_is_swallowed_no_crash(self) -> None:
        """RuntimeError from bootstrap (user cancel) must not propagate."""
        sync = _make_sync_service(enrolled_locally=True)
        auth = _make_auth_service()
        stub = _make_stub(
            sync_service=sync,
            auth_service=auth,
            bootstrap_side_effect=RuntimeError("Memory keypair unlock cancelled by user"),
        )
        # Must not raise
        await _run_prompt(stub)
        stub.bootstrap_memory_cloud.assert_called_once()

    @pytest.mark.asyncio
    async def test_prompt_cancel_shows_info_notify(self) -> None:
        """A cancel leaves a brief info notification (not an error)."""
        sync = _make_sync_service(enrolled_locally=True)
        auth = _make_auth_service()
        stub = _make_stub(
            sync_service=sync,
            auth_service=auth,
            bootstrap_side_effect=RuntimeError("cancelled"),
        )
        await _run_prompt(stub)
        stub.notify.assert_called()
        # severity must not be "error"
        for call_args in stub.notify.call_args_list:
            kw = call_args.kwargs
            assert kw.get("severity", "information") != "error", (
                f"Expected non-error notify on cancel, got severity={kw.get('severity')}"
            )

    @pytest.mark.asyncio
    async def test_non_runtime_error_is_swallowed(self) -> None:
        """Other exceptions (network errors etc.) are also swallowed."""
        sync = _make_sync_service(enrolled_locally=True)
        auth = _make_auth_service()
        stub = _make_stub(
            sync_service=sync,
            auth_service=auth,
            bootstrap_side_effect=IOError("connection failed"),
        )
        await _run_prompt(stub)
        # Must not raise

    @pytest.mark.asyncio
    async def test_prompt_path_success_sends_no_error_notify(self) -> None:
        """Successful prompt-path reactivation does not produce an error notify."""
        sync = _make_sync_service(enrolled_locally=True)
        auth = _make_auth_service()
        stub = _make_stub(sync_service=sync, auth_service=auth)
        await _run_prompt(stub)
        for call_args in stub.notify.call_args_list:
            kw = call_args.kwargs
            assert kw.get("severity", "information") != "error"


class TestPromptPathFailures:
    """A failed unlock from the prompt is reported, never silent."""

    @pytest.fixture(autouse=True)
    def _no_passphrase_in_environment(self, monkeypatch) -> None:
        monkeypatch.delenv("SERVONAUT_MEMORY_PASSPHRASE", raising=False)

    @staticmethod
    def _wrong_passphrase() -> Exception:
        from servonaut.services.memory.crypto import DecryptionFailedError

        return DecryptionFailedError("decryption failed")

    @staticmethod
    def _notified(stub: SimpleNamespace) -> list[tuple[str, str | None, Any]]:
        return [
            (c.args[0], c.kwargs.get("severity"), c.kwargs.get("markup", True))
            for c in stub.notify.call_args_list
        ]

    @pytest.mark.asyncio
    async def test_wrong_passphrase_says_so_and_asks_again(self) -> None:
        stub = _make_stub(
            sync_service=_make_sync_service(enrolled_locally=True),
            auth_service=_make_auth_service(),
            bootstrap_side_effect=[self._wrong_passphrase(), None],
        )
        await _run_prompt(stub)

        assert stub.bootstrap_memory_cloud.await_count == 2
        assert self._notified(stub) == [
            ("Wrong passphrase — try again.", "error", False),
            ("Memory Sync unlocked.", "information", True),
        ]
        assert not getattr(stub, "_memory_sync_prompt_skipped", False)

    @pytest.mark.asyncio
    async def test_cancel_after_a_wrong_passphrase_leaves_sync_locked(self) -> None:
        stub = _make_stub(
            sync_service=_make_sync_service(enrolled_locally=True),
            auth_service=_make_auth_service(),
            bootstrap_side_effect=[self._wrong_passphrase(), RuntimeError("cancelled")],
        )
        await _run_prompt(stub)

        assert stub.bootstrap_memory_cloud.await_count == 2
        assert [message for message, _, _ in self._notified(stub)] == [
            "Wrong passphrase — try again.",
            "Memory Sync locked — open Memory Sync to unlock.",
        ]
        assert stub._memory_sync_prompt_skipped is True

    @pytest.mark.asyncio
    async def test_a_wrong_passphrase_from_the_environment_is_not_retried(
        self, monkeypatch
    ) -> None:
        monkeypatch.setenv("SERVONAUT_MEMORY_PASSPHRASE", "not-the-passphrase")
        stub = _make_stub(
            sync_service=_make_sync_service(enrolled_locally=True),
            auth_service=_make_auth_service(),
            bootstrap_side_effect=self._wrong_passphrase(),
        )
        await asyncio.wait_for(_run_prompt(stub), timeout=5)

        stub.bootstrap_memory_cloud.assert_awaited_once()
        assert self._notified(stub) == [
            (
                "The passphrase in SERVONAUT_MEMORY_PASSPHRASE does not unlock Memory Sync.",
                "error",
                False,
            )
        ]
        assert "not-the-passphrase" not in repr(stub.notify.call_args_list)

    @pytest.mark.asyncio
    async def test_other_failures_are_reported_with_their_reason(self) -> None:
        from servonaut.services.memory.interfaces import BackendMaintenance

        stub = _make_stub(
            sync_service=_make_sync_service(enrolled_locally=True),
            auth_service=_make_auth_service(),
            bootstrap_side_effect=BackendMaintenance("Server feature_disabled"),
        )
        await _run_prompt(stub)

        stub.bootstrap_memory_cloud.assert_awaited_once()
        assert self._notified(stub) == [
            ("Memory backend is in maintenance — try again later.", "error", False)
        ]
        # A failure is not a cancel: the next memory section asks again.
        assert not getattr(stub, "_memory_sync_prompt_skipped", False)

    @pytest.mark.asyncio
    async def test_an_unknown_failure_shows_its_text_without_markup(self) -> None:
        stub = _make_stub(
            sync_service=_make_sync_service(enrolled_locally=True),
            auth_service=_make_auth_service(),
            bootstrap_side_effect=OSError("[bold]connection reset[/bold]"),
        )
        await _run_prompt(stub)

        assert self._notified(stub) == [
            ("Could not unlock Memory Sync: [bold]connection reset[/bold]", "error", False)
        ]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_fake_keyring(*, backend_module: str, pw: str | None = "pw"):
    """Return a minimal keyring module stub with a known backend module.

    Uses a dynamically-created class so that ``type(backend).__module__``
    returns *backend_module* — SimpleNamespace is an immutable type and
    does not allow setting ``__module__`` on its type object.
    """
    BackendClass = type("Keyring", (), {"__module__": backend_module})
    backend = BackendClass()

    kr = MagicMock()
    kr.get_keyring.return_value = backend
    kr.get_password = MagicMock(return_value=pw)
    kr.set_password = MagicMock()
    kr.delete_password = MagicMock()
    return kr


# ---------------------------------------------------------------------------
# MAJOR-1: silent-path — wrong passphrase clears, network error does NOT clear
# ---------------------------------------------------------------------------


class TestSilentPathMajor1:
    @pytest.mark.asyncio
    async def test_wrong_passphrase_clears_keychain_and_flag(self) -> None:
        """When can_unwrap_local returns False (wrong passphrase), the keychain
        entry and the sync_remember_device flag must be cleared."""
        import servonaut.services.memory.passphrase_store as ps

        sync = _make_sync_service(enrolled_locally=True)
        sync.can_unwrap_local = MagicMock(return_value=False)
        sync.clear_local_keypair_cache = MagicMock()
        auth = _make_auth_service()
        mem_cfg = _make_memory_config(sync_remember_device=True)
        stub = _make_stub(sync_service=sync, auth_service=auth, memory_config=mem_cfg)
        # bootstrap is a RuntimeError (user cancel) if the prompt path runs
        stub.bootstrap_memory_cloud = AsyncMock(side_effect=RuntimeError("cancelled"))

        kr = _make_fake_keyring(
            backend_module="keyring.backends.SecretService", pw="stale-pw"
        )
        with (
            patch.object(ps, "_HAS_KEYRING", True),
            patch.object(ps, "_keyring", kr),
        ):
            await _run_reactivate(stub)

        # Keychain must be cleared (wrong passphrase)
        kr.delete_password.assert_called_once()
        # Local cache must be cleared
        sync.clear_local_keypair_cache.assert_called_once()
        # Config flag must be reset
        stub.config_manager.update.assert_called()

    @pytest.mark.asyncio
    async def test_network_error_after_valid_passphrase_does_not_clear(self) -> None:
        """When can_unwrap_local returns True (valid passphrase) but bootstrap
        fails with a network error, the keychain and flag must NOT be cleared."""
        import servonaut.services.memory.passphrase_store as ps

        sync = _make_sync_service(enrolled_locally=True, is_configured=False)
        sync.can_unwrap_local = MagicMock(return_value=True)
        sync.clear_local_keypair_cache = MagicMock()
        auth = _make_auth_service()
        mem_cfg = _make_memory_config(sync_remember_device=True)
        stub = _make_stub(
            sync_service=sync,
            auth_service=auth,
            memory_config=mem_cfg,
            # Simulate a network error AFTER can_unwrap_local returned True
            bootstrap_side_effect=IOError("connection refused"),
        )

        kr = _make_fake_keyring(
            backend_module="keyring.backends.SecretService", pw="valid-pw"
        )
        with (
            patch.object(ps, "_HAS_KEYRING", True),
            patch.object(ps, "_keyring", kr),
        ):
            await _run_reactivate(stub)

        # Bootstrap was called once (silent path)
        stub.bootstrap_memory_cloud.assert_called_once()
        # Keychain must NOT be cleared (passphrase was valid)
        kr.delete_password.assert_not_called()
        # Local cache must NOT be cleared
        sync.clear_local_keypair_cache.assert_not_called()
        # Config update must NOT have cleared the flag
        for call_args in stub.config_manager.update.call_args_list:
            kw = call_args.kwargs
            mem = kw.get("memory") or (call_args.args[0] if call_args.args else None)
            if mem is not None:
                # If config was updated, the flag must NOT be False
                flag = getattr(mem, "sync_remember_device", True)
                assert flag is not False, (
                    "sync_remember_device must not be reset on a network error "
                    f"after valid passphrase; got memory={mem!r}"
                )

    @pytest.mark.asyncio
    async def test_valid_passphrase_does_not_fall_to_prompt(self) -> None:
        """When can_unwrap_local returns True and bootstrap succeeds, the modal
        prompt must NOT run (return early after success)."""
        import servonaut.services.memory.passphrase_store as ps

        sync = _make_sync_service(enrolled_locally=True)
        sync.can_unwrap_local = MagicMock(return_value=True)
        auth = _make_auth_service()
        mem_cfg = _make_memory_config(sync_remember_device=True)
        stub = _make_stub(sync_service=sync, auth_service=auth, memory_config=mem_cfg)

        kr = _make_fake_keyring(
            backend_module="keyring.backends.SecretService", pw="valid-pw"
        )
        with (
            patch.object(ps, "_HAS_KEYRING", True),
            patch.object(ps, "_keyring", kr),
        ):
            await _run_reactivate(stub)

        # Exactly one call — the silent bootstrap; no second call for the prompt
        stub.bootstrap_memory_cloud.assert_called_once()


# ---------------------------------------------------------------------------
# Remember TTL — silent unlock refuses an expired passphrase
# ---------------------------------------------------------------------------


class TestRememberExpiry:
    @staticmethod
    def _iso(delta_days: int) -> str:
        from datetime import datetime, timedelta, timezone
        return (datetime.now(timezone.utc) + timedelta(days=delta_days)).isoformat()

    def _stub(self, expires_at: str) -> SimpleNamespace:
        mem = MemoryConfig(
            sync_remember_device=True, sync_remember_expires_at=expires_at
        )
        return _make_stub(
            sync_service=_make_sync_service(enrolled_locally=True),
            auth_service=_make_auth_service(),
            memory_config=mem,
        )

    def test_expired_timestamp_is_expired(self) -> None:
        stub = self._stub(self._iso(-1))
        cfg = stub.config_manager.get()
        assert ServonautApp._remember_passphrase_expired(stub, cfg) is True

    def test_future_timestamp_is_not_expired(self) -> None:
        stub = self._stub(self._iso(10))
        cfg = stub.config_manager.get()
        assert ServonautApp._remember_passphrase_expired(stub, cfg) is False

    def test_empty_timestamp_is_not_expired_legacy(self) -> None:
        """Legacy enrolment (no expiry recorded) is treated as not-expired."""
        stub = self._stub("")
        cfg = stub.config_manager.get()
        assert ServonautApp._remember_passphrase_expired(stub, cfg) is False

    def test_malformed_timestamp_fails_open(self) -> None:
        stub = self._stub("not-a-timestamp")
        cfg = stub.config_manager.get()
        assert ServonautApp._remember_passphrase_expired(stub, cfg) is False

    @pytest.mark.asyncio
    async def test_silent_unlock_clears_keychain_when_expired(self) -> None:
        """An expired remembered passphrase is cleared and NOT used to bootstrap.

        Even though ``can_unwrap_local`` would succeed, the expiry check runs
        first so no silent bootstrap happens and the keychain entry is purged.
        """
        import servonaut.services.memory.passphrase_store as ps

        sync = _make_sync_service(enrolled_locally=True)
        sync.can_unwrap_local = MagicMock(return_value=True)
        stub = self._stub(self._iso(-1))
        stub.memory_sync_service = sync
        # rebind helpers to the new sync service-bearing stub fields
        kr = _make_fake_keyring(
            backend_module="keyring.backends.SecretService", pw="old-pw"
        )
        with (
            patch.object(ps, "_HAS_KEYRING", True),
            patch.object(ps, "_keyring", kr),
        ):
            await _run_reactivate(stub)

        kr.delete_password.assert_called_once()
        stub.bootstrap_memory_cloud.assert_not_called()
        sync.can_unwrap_local.assert_not_called()
        stub.config_manager.update.assert_called()


# ---------------------------------------------------------------------------
# Remember TTL — _prompt_memory_passphrase stamps an expiry when remembering
# ---------------------------------------------------------------------------


class TestPromptStampsExpiry:
    @pytest.mark.asyncio
    async def test_remember_stores_passphrase_and_stamps_expiry(self) -> None:
        import servonaut.services.memory.passphrase_store as ps
        from servonaut.screens.memory_keys import PassphraseResult

        cfg = AppConfig(memory=MemoryConfig())
        cm = MagicMock()
        cm.get = MagicMock(return_value=cfg)
        cm.update = MagicMock()
        stub = SimpleNamespace(
            config_manager=cm,
            notify=MagicMock(),
            push_screen_wait=AsyncMock(
                return_value=PassphraseResult(passphrase="pw", remember=True)
            ),
        )
        kr = _make_fake_keyring(backend_module="keyring.backends.SecretService")
        with (
            patch.object(ps, "_HAS_KEYRING", True),
            patch.object(ps, "_keyring", kr),
        ):
            pw = await ServonautApp._prompt_memory_passphrase(stub)  # type: ignore[arg-type]

        assert pw == "pw"
        kr.set_password.assert_called_once()
        stamped = any(
            getattr(c.kwargs.get("memory"), "sync_remember_expires_at", "")
            for c in cm.update.call_args_list
            if c.kwargs.get("memory") is not None
        )
        assert stamped, "expected sync_remember_expires_at to be stamped on remember"

    @pytest.mark.asyncio
    async def test_remember_without_keychain_warns_and_does_not_persist(self) -> None:
        import servonaut.services.memory.passphrase_store as ps
        from servonaut.screens.memory_keys import PassphraseResult

        cfg = AppConfig(memory=MemoryConfig())
        cm = MagicMock()
        cm.get = MagicMock(return_value=cfg)
        cm.update = MagicMock()
        stub = SimpleNamespace(
            config_manager=cm,
            notify=MagicMock(),
            push_screen_wait=AsyncMock(
                return_value=PassphraseResult(passphrase="pw", remember=True)
            ),
        )
        with patch.object(ps, "_HAS_KEYRING", False), patch.object(ps, "_keyring", None):
            pw = await ServonautApp._prompt_memory_passphrase(stub)  # type: ignore[arg-type]

        assert pw == "pw"
        # No keychain → warn the user, do not flip the remember flag.
        stub.notify.assert_called()
        cm.update.assert_not_called()


# ---------------------------------------------------------------------------
# M4: stale sync_remember_device flag self-correction
# ---------------------------------------------------------------------------


class TestM4StaleFlagSelfCorrection:
    @pytest.mark.asyncio
    async def test_flag_cleared_when_keychain_unavailable(self) -> None:
        """When sync_remember_device=True but keychain is unavailable,
        the flag must be reset to False."""
        import servonaut.services.memory.passphrase_store as ps

        sync = _make_sync_service(enrolled_locally=True)
        auth = _make_auth_service()
        mem_cfg = _make_memory_config(sync_remember_device=True)
        stub = _make_stub(
            sync_service=sync,
            auth_service=auth,
            memory_config=mem_cfg,
            bootstrap_side_effect=RuntimeError("cancelled"),
        )

        with patch.object(ps, "_HAS_KEYRING", False), patch.object(ps, "_keyring", None):
            await _run_reactivate(stub)

        # Config must have been updated to clear the flag
        stub.config_manager.update.assert_called()

    @pytest.mark.asyncio
    async def test_flag_cleared_when_no_passphrase_stored(self) -> None:
        """When sync_remember_device=True and keychain is available but
        no passphrase is stored, the flag must be reset to False."""
        import servonaut.services.memory.passphrase_store as ps

        sync = _make_sync_service(enrolled_locally=True)
        auth = _make_auth_service()
        mem_cfg = _make_memory_config(sync_remember_device=True)
        stub = _make_stub(
            sync_service=sync,
            auth_service=auth,
            memory_config=mem_cfg,
            bootstrap_side_effect=RuntimeError("cancelled"),
        )

        # Keychain available but empty (get_passphrase returns None)
        kr = _make_fake_keyring(backend_module="keyring.backends.SecretService", pw=None)
        with (
            patch.object(ps, "_HAS_KEYRING", True),
            patch.object(ps, "_keyring", kr),
        ):
            await _run_reactivate(stub)

        stub.config_manager.update.assert_called()


# ---------------------------------------------------------------------------
# M10: keyring_available allowlist
# ---------------------------------------------------------------------------


class TestKeychainAllowlist:
    def _check_available(self, backend_module: str) -> bool:
        import servonaut.services.memory.passphrase_store as ps
        kr = _make_fake_keyring(backend_module=backend_module)
        with (
            patch.object(ps, "_HAS_KEYRING", True),
            patch.object(ps, "_keyring", kr),
        ):
            return ps.keyring_available()

    def test_secretservice_is_accepted(self) -> None:
        assert self._check_available("keyring.backends.SecretService") is True

    def test_secretservice_lowercase_is_accepted(self) -> None:
        assert self._check_available("keyring.backends.secretservice") is True

    def test_kwallet_is_accepted(self) -> None:
        assert self._check_available("keyring.backends.kwallet") is True

    def test_macos_is_accepted(self) -> None:
        assert self._check_available("keyring.backends.macOS") is True

    def test_windows_is_accepted(self) -> None:
        assert self._check_available("keyring.backends.Windows") is True

    def test_chainer_is_accepted(self) -> None:
        assert self._check_available("keyring.backends.chainer") is True

    def test_fail_backend_is_rejected(self) -> None:
        assert self._check_available("keyring.backends.fail") is False

    def test_null_backend_is_rejected(self) -> None:
        assert self._check_available("keyring.backends.null") is False

    def test_unknown_backend_is_rejected(self) -> None:
        assert self._check_available("some.unknown.backend") is False

    def test_empty_module_is_rejected(self) -> None:
        assert self._check_available("") is False


# ---------------------------------------------------------------------------
# M11: session skip — don't re-prompt after user cancels
# ---------------------------------------------------------------------------


class TestSessionSkipAfterCancel:
    @pytest.mark.asyncio
    async def test_no_reprompt_after_cancel_within_session(self) -> None:
        """If the user cancelled the modal in this session
        (_memory_sync_prompt_skipped=True), the prompt must not run again."""
        sync = _make_sync_service(enrolled_locally=True)
        auth = _make_auth_service()
        stub = _make_stub(sync_service=sync, auth_service=auth)
        # Simulate that the user already cancelled in this session
        stub._memory_sync_prompt_skipped = True

        await _run_prompt(stub)

        # bootstrap must NOT have been called
        stub.bootstrap_memory_cloud.assert_not_called()

    @pytest.mark.asyncio
    async def test_cancel_sets_skip_flag(self) -> None:
        """A RuntimeError from bootstrap (user cancel) must set
        _memory_sync_prompt_skipped=True on the stub."""
        sync = _make_sync_service(enrolled_locally=True)
        auth = _make_auth_service()
        stub = _make_stub(
            sync_service=sync,
            auth_service=auth,
            bootstrap_side_effect=RuntimeError("cancelled"),
        )
        assert not getattr(stub, "_memory_sync_prompt_skipped", False)

        await _run_prompt(stub)

        assert getattr(stub, "_memory_sync_prompt_skipped", False) is True


# ---------------------------------------------------------------------------
# MAJOR-2: logout clears cache + keychain + flag
# ---------------------------------------------------------------------------


class TestLogoutClearsMemorySyncState:
    def _make_app_stub(self, *, has_sync: bool = True) -> Any:
        """Build a minimal stub for on_user_logout."""
        from servonaut.config.schema import AppConfig, MemoryConfig

        memory_cfg = MemoryConfig(sync_remember_device=True)
        cfg = AppConfig(memory=memory_cfg)
        cm = MagicMock()
        cm.get = MagicMock(return_value=cfg)
        cm.update = MagicMock()

        sync = MagicMock()
        sync.lock = MagicMock()
        sync.clear_local_keypair_cache = MagicMock()

        stub = SimpleNamespace(
            config_sync_service=MagicMock(),
            config_manager=cm,
            memory_sync_service=sync if has_sync else None,
            _refresh_navigation_and_tab_gates=MagicMock(),
            # Logout also drops the Bitwarden key files (covered in test_vault_ssh_paths).
            _forget_bw_keys=MagicMock(),
        )
        return stub

    def test_logout_clears_local_keypair_cache(self) -> None:
        import servonaut.services.memory.passphrase_store as ps
        stub = self._make_app_stub()
        kr = _make_fake_keyring(backend_module="keyring.backends.SecretService")
        with patch.object(ps, "_HAS_KEYRING", True), patch.object(ps, "_keyring", kr):
            ServonautApp.on_user_logout(stub)  # type: ignore[arg-type]
        stub.memory_sync_service.clear_local_keypair_cache.assert_called_once()

    def test_logout_locks_in_memory_key(self) -> None:
        import servonaut.services.memory.passphrase_store as ps
        stub = self._make_app_stub()
        kr = _make_fake_keyring(backend_module="keyring.backends.SecretService")
        with patch.object(ps, "_HAS_KEYRING", True), patch.object(ps, "_keyring", kr):
            ServonautApp.on_user_logout(stub)  # type: ignore[arg-type]
        stub.memory_sync_service.lock.assert_called_once()

    def test_logout_clears_keychain_passphrase(self) -> None:
        import servonaut.services.memory.passphrase_store as ps
        stub = self._make_app_stub()
        kr = _make_fake_keyring(backend_module="keyring.backends.SecretService")
        with patch.object(ps, "_HAS_KEYRING", True), patch.object(ps, "_keyring", kr):
            ServonautApp.on_user_logout(stub)  # type: ignore[arg-type]
        kr.delete_password.assert_called_once()

    def test_logout_resets_remember_flag(self) -> None:
        import servonaut.services.memory.passphrase_store as ps
        stub = self._make_app_stub()
        kr = _make_fake_keyring(backend_module="keyring.backends.SecretService")
        with patch.object(ps, "_HAS_KEYRING", True), patch.object(ps, "_keyring", kr):
            ServonautApp.on_user_logout(stub)  # type: ignore[arg-type]
        stub.config_manager.update.assert_called()

    def test_logout_noop_when_no_sync_service(self) -> None:
        """Logout must not crash when memory_sync_service is None."""
        import servonaut.services.memory.passphrase_store as ps
        stub = self._make_app_stub(has_sync=False)
        kr = _make_fake_keyring(backend_module="keyring.backends.SecretService")
        with patch.object(ps, "_HAS_KEYRING", True), patch.object(ps, "_keyring", kr):
            ServonautApp.on_user_logout(stub)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# MAJOR-3: _do_rotate with remember=True sets sync_remember_device=True
# ---------------------------------------------------------------------------


class TestRotateWithRemember:
    """Duck-type _do_rotate to verify MAJOR-3: when the user rotates their
    keypair and ticks "remember this device", config.memory.sync_remember_device
    is set to True in addition to storing the passphrase in the keychain.
    """

    def _make_screen_stub(self, *, remember: bool) -> SimpleNamespace:
        """Build a minimal duck-typed screen stub for ``_do_rotate``.

        ``_do_rotate`` reads: self.app.memory_sync_service, self.app.push_screen_wait,
        self.app.config_manager, self.app.notify, self._set_busy, self._clear_busy,
        self._show_setup_error, and self._render_state.
        """
        from servonaut.config.schema import AppConfig, MemoryConfig
        from servonaut.screens.memory_keys import PassphraseResult

        memory_cfg = MemoryConfig(sync_remember_device=False)
        cfg = AppConfig(memory=memory_cfg)
        cm = MagicMock()
        cm.get = MagicMock(return_value=cfg)
        cm.update = MagicMock()

        sync = MagicMock()
        sync.is_configured = True
        sync.rotate_keypair = AsyncMock()

        old_result = PassphraseResult(passphrase="old-pw", remember=False)
        new_result = PassphraseResult(passphrase="new-pw", remember=remember)

        app_stub = SimpleNamespace(
            memory_sync_service=sync,
            config_manager=cm,
            notify=MagicMock(),
            # push_screen_wait is called twice: first for old_result, then new_result
            push_screen_wait=AsyncMock(side_effect=[old_result, new_result]),
        )

        stub = SimpleNamespace(
            app=app_stub,
            _set_busy=MagicMock(),
            _clear_busy=MagicMock(),
            _show_setup_error=MagicMock(),
            _render_state=MagicMock(),
        )
        return stub

    @pytest.mark.asyncio
    async def test_rotate_with_remember_sets_config_flag(self) -> None:
        """MAJOR-3: rotate + remember=True must set sync_remember_device=True."""
        import servonaut.services.memory.passphrase_store as ps
        from servonaut.screens.memory_sync_setup import MemorySyncSetupScreen

        stub = self._make_screen_stub(remember=True)
        kr = _make_fake_keyring(backend_module="keyring.backends.SecretService")

        with (
            patch.object(ps, "_HAS_KEYRING", True),
            patch.object(ps, "_keyring", kr),
        ):
            await MemorySyncSetupScreen._do_rotate(stub)  # type: ignore[arg-type]

        stub.app.config_manager.update.assert_called()
        # Find the call where sync_remember_device was set to True
        updated_to_true = any(
            getattr(
                c.kwargs.get("memory") or (c.args[0] if c.args else None),
                "sync_remember_device",
                None,
            ) is True
            for c in stub.app.config_manager.update.call_args_list
        )
        assert updated_to_true, (
            "Expected config_manager.update to set sync_remember_device=True on "
            f"rotate+remember. Calls: {stub.app.config_manager.update.call_args_list}"
        )

    @pytest.mark.asyncio
    async def test_rotate_without_remember_does_not_set_flag(self) -> None:
        """rotate + remember=False must NOT set sync_remember_device=True."""
        import servonaut.services.memory.passphrase_store as ps
        from servonaut.screens.memory_sync_setup import MemorySyncSetupScreen

        stub = self._make_screen_stub(remember=False)
        kr = _make_fake_keyring(backend_module="keyring.backends.SecretService")

        with (
            patch.object(ps, "_HAS_KEYRING", True),
            patch.object(ps, "_keyring", kr),
        ):
            await MemorySyncSetupScreen._do_rotate(stub)  # type: ignore[arg-type]

        # Either update was not called or it set flag to False (never True)
        for c in stub.app.config_manager.update.call_args_list:
            mem = c.kwargs.get("memory") or (c.args[0] if c.args else None)
            if mem is not None:
                flag = getattr(mem, "sync_remember_device", False)
                assert flag is not True, (
                    f"sync_remember_device must not be True when remember=False; "
                    f"got {flag!r}"
                )


# ---------------------------------------------------------------------------
# The unlocked key always reaches sharing and the memory reader
# ---------------------------------------------------------------------------


class TestKeyHandedOnWhenAlreadyUnlocked:
    """Memory Sync already unlocked: every unlock entry point hands the key on.

    A start-up unlock that stopped after loading the key leaves Memory Sync
    unlocked while sharing has no key. Opening a memory section must repair
    that, not return early.
    """

    @pytest.mark.asyncio
    async def test_prompt_unlock_hands_on_the_key(self) -> None:
        sync = _make_sync_service(is_configured=True)
        stub = _make_stub(sync_service=sync, auth_service=_make_auth_service())
        await _run_prompt(stub)
        stub._propagate_memory_key_material.assert_called_once()
        stub.bootstrap_memory_cloud.assert_not_called()

    @pytest.mark.asyncio
    async def test_startup_reactivation_hands_on_the_key(self) -> None:
        sync = _make_sync_service(is_configured=True)
        stub = _make_stub(sync_service=sync, auth_service=_make_auth_service())
        await _run_reactivate(stub)
        stub._propagate_memory_key_material.assert_called_once()
        stub.bootstrap_memory_cloud.assert_not_called()

    @pytest.mark.asyncio
    async def test_silent_unlock_hands_on_the_key(self) -> None:
        sync = _make_sync_service(is_configured=True)
        stub = _make_stub(sync_service=sync, auth_service=_make_auth_service())
        assert await stub._try_silent_memory_unlock() is True
        stub._propagate_memory_key_material.assert_called_once()

    @pytest.mark.asyncio
    async def test_failed_unlock_after_the_key_loaded_is_logged_and_handed_on(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        import servonaut.services.memory.passphrase_store as ps

        sync = _make_sync_service(enrolled_locally=True, is_configured=False)
        sync.can_unwrap_local = MagicMock(return_value=True)

        def load_key_then_fail(*_args: Any, **_kwargs: Any) -> None:
            sync.is_configured = True
            raise IOError("connection reset")

        stub = _make_stub(
            sync_service=sync,
            auth_service=_make_auth_service(),
            memory_config=_make_memory_config(sync_remember_device=True),
            bootstrap_side_effect=load_key_then_fail,
        )
        kr = _make_fake_keyring(
            backend_module="keyring.backends.SecretService", pw="valid-pw"
        )
        with (
            patch.object(ps, "_HAS_KEYRING", True),
            patch.object(ps, "_keyring", kr),
            caplog.at_level(logging.WARNING, logger="servonaut.app"),
        ):
            assert await stub._try_silent_memory_unlock() is True

        assert "connection reset" in caplog.text
        stub._propagate_memory_key_material.assert_called_once()


def _make_bootstrap_stub(sync: Any) -> SimpleNamespace:
    """A stub that runs the real ``bootstrap_memory_cloud`` against *sync*."""
    auth = _make_auth_service()
    auth.fetch_user_id = AsyncMock(return_value=42)
    stub = SimpleNamespace(
        memory_sync_service=sync,
        auth_service=auth,
        memory_settings_service=None,
        _prompt_memory_passphrase=AsyncMock(return_value="pw"),
        _propagate_memory_key_material=MagicMock(),
        _start_memory_sync_loop=MagicMock(),
    )
    for name in ("bootstrap_memory_cloud", "_run_memory_bootstrap"):
        if hasattr(ServonautApp, name):
            stub.__dict__[name] = types.MethodType(getattr(ServonautApp, name), stub)
    return stub


async def _settle() -> None:
    for _ in range(20):
        await asyncio.sleep(0)


class TestStartupUnlockSurvivesItsCaller:
    """Opening Fleet Memory replaces the start-up unlock worker (same exclusive
    group). The unlock itself must finish anyway: hand the key on and start
    the sync loop."""

    @pytest.mark.asyncio
    async def test_cancelled_caller_does_not_stop_the_unlock(self) -> None:
        registering = asyncio.Event()
        release = asyncio.Event()
        sync = MagicMock()

        async def bootstrap(passphrase_provider: Any) -> None:
            registering.set()
            await release.wait()

        sync.bootstrap = bootstrap
        stub = _make_bootstrap_stub(sync)

        caller = asyncio.ensure_future(stub.bootstrap_memory_cloud())
        await registering.wait()
        caller.cancel()
        with pytest.raises(asyncio.CancelledError):
            await caller
        release.set()
        await _settle()

        stub._propagate_memory_key_material.assert_called_once()
        stub._start_memory_sync_loop.assert_called_once()

    @pytest.mark.asyncio
    async def test_concurrent_callers_share_one_unlock(self) -> None:
        release = asyncio.Event()
        sync = MagicMock()
        calls = []

        async def bootstrap(passphrase_provider: Any) -> None:
            calls.append(passphrase_provider)
            await release.wait()

        sync.bootstrap = bootstrap
        stub = _make_bootstrap_stub(sync)

        first = asyncio.ensure_future(stub.bootstrap_memory_cloud())
        await _settle()
        second = asyncio.ensure_future(stub.bootstrap_memory_cloud())
        await _settle()
        release.set()
        await asyncio.gather(first, second)

        assert len(calls) == 1
        stub._propagate_memory_key_material.assert_called_once()

    @pytest.mark.asyncio
    async def test_a_failed_unlock_is_retried_by_the_next_caller(self) -> None:
        sync = MagicMock()
        sync.bootstrap = AsyncMock(side_effect=[IOError("offline"), None])
        stub = _make_bootstrap_stub(sync)

        with pytest.raises(IOError):
            await stub.bootstrap_memory_cloud()
        await stub.bootstrap_memory_cloud()

        assert sync.bootstrap.await_count == 2
        stub._propagate_memory_key_material.assert_called_once()


# ---------------------------------------------------------------------------
# Vault custody
# ---------------------------------------------------------------------------


def _vault_stub(
    *,
    enrolled_locally: bool = False,
    marker_says_vault: bool = False,
    vault_unlocked: bool = False,
    key_source: str | None = "vault",
    bootstrap_side_effect=None,
    resolution_kind: str = "vault_key",
) -> SimpleNamespace:
    """A stub whose start-up custody pass is the real one.

    ``resolution_kind`` is what the custody's quiet, local-first ``resolve``
    answers (a ``ResolutionKind`` value).
    """
    from servonaut.services.memory.key_custody import Resolution, ResolutionKind

    sync = _make_sync_service(enrolled_locally=enrolled_locally)
    sync.key_source = key_source
    sync.retry_pending_item_cleanup = AsyncMock(return_value=True)
    sync.unlock_from_vault = AsyncMock()
    stub = _make_stub(
        sync_service=sync,
        auth_service=_make_auth_service(),
        bootstrap_side_effect=bootstrap_side_effect,
    )
    custody = MagicMock()
    custody.marker_says_vault = MagicMock(return_value=marker_says_vault)
    custody.resolve = AsyncMock(return_value=Resolution(ResolutionKind(resolution_kind)))
    stub.memory_key_custody = custody
    stub.vault_command_service = SimpleNamespace(is_unlocked=vault_unlocked)
    stub._unlock_memory_from_custody = types.MethodType(
        ServonautApp._unlock_memory_from_custody, stub
    )
    stub._try_silent_memory_unlock = AsyncMock(return_value=False)
    stub._propagate_memory_key_material = MagicMock()
    return stub


class TestVaultCustodyStartup:
    @pytest.mark.asyncio
    async def test_marker_says_vault_unlocks_without_the_passphrase_path(self) -> None:
        stub = _vault_stub(marker_says_vault=True)
        await _run_reactivate(stub)
        provider = stub.bootstrap_memory_cloud.call_args.kwargs["passphrase_provider"]
        assert provider is _app_module._no_passphrase_at_startup
        assert stub.bootstrap_memory_cloud.call_args.kwargs["quiet"] is True
        stub._try_silent_memory_unlock.assert_not_called()

    @pytest.mark.asyncio
    async def test_leftovers_are_cleared_once_after_a_vault_unlock(self) -> None:
        stub = _vault_stub(marker_says_vault=True)
        await _run_reactivate(stub)
        await _run_reactivate(stub)
        stub.memory_key_custody.forget_passphrase_leftovers.assert_called_once_with(
            stub.memory_sync_service, stub.config_manager
        )
        assert stub.memory_sync_service.retry_pending_item_cleanup.await_count == 2

    @pytest.mark.asyncio
    async def test_no_cleanup_for_a_passphrase_key(self) -> None:
        stub = _vault_stub(marker_says_vault=True, key_source="passphrase")
        await _run_reactivate(stub)
        stub.memory_key_custody.forget_passphrase_leftovers.assert_not_called()
        stub.memory_sync_service.retry_pending_item_cleanup.assert_not_called()

    @pytest.mark.asyncio
    async def test_open_vault_with_a_key_starts_the_shared_bootstrap(self) -> None:
        from servonaut.services.memory.sync_service import VaultUnlock

        stub = _vault_stub(vault_unlocked=True)
        await _run_reactivate(stub)
        # No adopt-then-lock cycle: the key is only looked at, the shared
        # bootstrap loads it (A7: nothing here can lock a service another unlock filled).
        stub.memory_sync_service.lock.assert_not_called()
        stub.memory_sync_service.unlock_from_vault.assert_not_called()
        stub.bootstrap_memory_cloud.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_open_vault_without_a_key_never_enrols(self) -> None:
        from servonaut.services.memory.sync_service import VaultUnlock

        stub = _vault_stub(vault_unlocked=True, resolution_kind="not_enrolled")
        await _run_reactivate(stub)
        stub.memory_key_custody.resolve.assert_awaited_once_with(quiet=True)
        stub.bootstrap_memory_cloud.assert_not_called()
        stub._try_silent_memory_unlock.assert_not_called()

    @pytest.mark.asyncio
    async def test_locked_vault_ends_quietly(self) -> None:
        from servonaut.services.memory.interfaces import VaultCustodyLocked

        stub = _vault_stub(
            marker_says_vault=True,
            bootstrap_side_effect=VaultCustodyLocked("vault_locked"),
        )
        await _run_reactivate(stub)
        stub.notify.assert_not_called()
        stub._try_silent_memory_unlock.assert_not_called()

    @pytest.mark.asyncio
    async def test_passphrase_account_follows_the_remembered_passphrase(self) -> None:
        def _provider_check(passphrase_provider=None):
            raise _app_module._PassphraseCustodyNeeded("unlock")

        stub = _vault_stub(enrolled_locally=True, bootstrap_side_effect=_provider_check)
        await _run_reactivate(stub)
        stub._try_silent_memory_unlock.assert_awaited_once()
        stub.memory_key_custody.forget_passphrase_leftovers.assert_not_called()

    @pytest.mark.asyncio
    async def test_sentinel_provider_raises_instead_of_asking(self) -> None:
        with pytest.raises(_app_module._PassphraseCustodyNeeded):
            await _app_module._no_passphrase_at_startup("unlock")


class TestVaultUnlockListener:
    def _app(self, *, unlocked: bool) -> tuple[SimpleNamespace, MagicMock]:
        vault = MagicMock()
        vault.is_unlocked = unlocked
        app = SimpleNamespace(
            run_worker=MagicMock(), _reactivate_memory_sync=MagicMock(), _forget_memory_vault_key=MagicMock(),
        )
        app._start_memory_unlock_after_vault_unlock = types.MethodType(
            ServonautApp._start_memory_unlock_after_vault_unlock, app
        )
        return app, vault

    def test_listener_starts_the_unlock_in_its_own_exclusive_group(self) -> None:
        app, vault = self._app(unlocked=False)
        ServonautApp._watch_vault_unlock_for_memory(app, vault)  # type: ignore[arg-type]
        vault.add_vault_removed_listener.assert_called_once_with(app._forget_memory_vault_key)
        listener = vault.add_unlock_listener.call_args.args[0]
        app.run_worker.assert_not_called()
        listener()
        kwargs = app.run_worker.call_args.kwargs
        assert kwargs["group"] == "memory_vault_unlock"
        assert kwargs["exclusive"] is True
        app._reactivate_memory_sync.return_value.close()

    def test_already_unlocked_vault_starts_the_unlock_at_once(self) -> None:
        app, vault = self._app(unlocked=True)
        ServonautApp._watch_vault_unlock_for_memory(app, vault)  # type: ignore[arg-type]
        app.run_worker.assert_called_once()
        app._reactivate_memory_sync.return_value.close()


class TestVaultCustodyPrompt:
    @pytest.mark.asyncio
    async def test_locked_vault_notifies_once_and_opens_no_dialog(self) -> None:
        from servonaut.services.memory.interfaces import VaultCustodyLocked

        stub = _vault_stub(
            marker_says_vault=True,
            bootstrap_side_effect=VaultCustodyLocked("vault_locked"),
        )
        stub._prompt_memory_passphrase = AsyncMock()
        stub._try_silent_memory_unlock = types.MethodType(
            ServonautApp._try_silent_memory_unlock, stub
        )
        await _run_prompt(stub)
        stub._prompt_memory_passphrase.assert_not_called()
        stub.notify.assert_called_once()
        message = stub.notify.call_args.args[0]
        assert message.startswith("Your Memory Sync key is kept in your vault")
        assert stub.notify.call_args.kwargs["markup"] is False
        assert not getattr(stub, "_memory_sync_prompt_skipped", False)

    @pytest.mark.asyncio
    async def test_unenrolled_user_with_an_open_vault_is_not_prompted(self) -> None:
        stub = _vault_stub(vault_unlocked=True, resolution_kind="not_enrolled")
        await _run_prompt(stub)
        stub.bootstrap_memory_cloud.assert_not_called()
        stub.notify.assert_not_called()


class TestLogoutClearsVaultState:
    def test_marker_deleted_and_remember_expiry_cleared(self) -> None:
        memory = MemoryConfig(
            sync_remember_device=True, sync_remember_expires_at="2030-01-01T00:00:00+00:00"
        )
        config_manager = MagicMock()
        config_manager.get.return_value = _make_config(memory)
        custody = MagicMock()
        app = SimpleNamespace(
            relay_manager=None,
            _forget_bw_keys=MagicMock(),
            vault_command_service=None,
            config_sync_service=None,
            memory_sync_service=MagicMock(),
            memory_key_custody=custody,
            config_manager=config_manager,
            _memory_leftovers_cleared=True,
            _refresh_navigation_and_tab_gates=MagicMock(),
        )
        with patch("servonaut.services.memory.passphrase_store.clear_passphrase"):
            ServonautApp.on_user_logout(app)  # type: ignore[arg-type]
        custody.clear_marker.assert_called_once_with()
        updated = config_manager.update.call_args.kwargs["memory"]
        assert updated.sync_remember_device is False
        assert updated.sync_remember_expires_at == ""
        assert app._memory_leftovers_cleared is False


# ---------------------------------------------------------------------------
# Review round 1: offline start (A1), quiet start (A2, A5), single flight (A7), disable (A4)
# ---------------------------------------------------------------------------


class TestOfflineStartDoesNotEndTheApp:
    @pytest.mark.asyncio
    async def test_unlock_applies_swallows_a_transport_error(self) -> None:
        import httpx

        stub = _vault_stub(vault_unlocked=True)
        stub.memory_key_custody.resolve = AsyncMock(side_effect=httpx.ConnectError("offline"))
        assert await stub._memory_unlock_applies() is False

    @pytest.mark.asyncio
    async def test_reactivation_swallows_a_transport_error(self) -> None:
        import httpx

        stub = _vault_stub(vault_unlocked=True)
        stub.memory_key_custody.resolve = AsyncMock(side_effect=httpx.ConnectError("offline"))
        await _run_reactivate(stub)  # must not raise
        stub.bootstrap_memory_cloud.assert_not_called()

    @pytest.mark.asyncio
    async def test_an_unexpected_failure_in_the_run_is_logged_not_raised(self) -> None:
        stub = _vault_stub(vault_unlocked=True)
        stub._unlock_memory_from_custody = AsyncMock(side_effect=RuntimeError("boom"))
        await _run_reactivate(stub)

    @pytest.mark.asyncio
    async def test_a_real_custody_offline_with_an_open_vault_and_no_key_file(self, tmp_path) -> None:
        """A vault user who never set Memory Sync up, offline: nothing raised, no lookup."""
        import httpx
        from tests.test_memory_key_custody import Env

        env = Env(tmp_path)  # unlocked vault, no item, no keys.json, no marker
        env.items.list_error = httpx.ConnectError("offline")
        stub = _vault_stub(vault_unlocked=True)
        stub.memory_key_custody = env.custody
        await _run_reactivate(stub)
        await stub._memory_unlock_applies()
        env.api.get.assert_not_called()

    def test_the_memory_workers_do_not_exit_the_app_on_error(self) -> None:
        stub = _make_login_lifecycle_stub(relay_manager=None, enrolled_locally=True)
        ServonautApp.on_user_login_success(stub)  # type: ignore[arg-type]
        kwargs = [c.kwargs for c in stub.run_worker.call_args_list if c.kwargs.get("group") == "memory_reactivate"]
        _scheduled_worker_coroutine_names(stub)
        assert kwargs and all(k["exit_on_error"] is False for k in kwargs)

    def test_the_fleet_memory_prompt_worker_does_not_exit_the_app_on_error(self) -> None:
        import pathlib

        source = pathlib.Path(_app_module.__file__).parent / "screens" / "fleet_memory.py"
        text = source.read_text(encoding="utf-8")
        block = text[text.index('name="memory_sync_unlock_prompt"'):][:200]
        assert "exit_on_error=False" in block


class TestQuietStart:
    @pytest.mark.asyncio
    async def test_a_passphrase_account_with_a_key_file_and_no_marker_makes_no_call(self, tmp_path) -> None:
        """A5: keys.json, no marker, not remembered: not one request, no custody lookup."""
        from tests.test_memory_key_custody import Env

        env = Env(tmp_path, unlocked=True)  # an open vault must not add a vault listing
        env.keys_json.parent.mkdir(parents=True, exist_ok=True)
        env.keys_json.write_text("{}")
        stub = _vault_stub(enrolled_locally=True)
        stub.memory_key_custody = env.custody
        stub._try_silent_memory_unlock = types.MethodType(ServonautApp._try_silent_memory_unlock, stub)
        stub.memory_key_custody.marker_says_vault = env.custody.marker_says_vault
        await _run_reactivate(stub)
        for name in ("get", "post", "put", "patch", "request_signed"):
            assert not getattr(env.api, name).called
        stub.bootstrap_memory_cloud.assert_not_called()  # not remembered: stays dormant, as before
        assert env.items.created == [] and env.items.deleted == []

    @pytest.mark.asyncio
    async def test_the_silent_path_is_asked_quietly_at_start(self) -> None:
        stub = _vault_stub(enrolled_locally=True)
        await _run_reactivate(stub)
        stub._try_silent_memory_unlock.assert_awaited_once_with(quiet=True)
        stub.memory_key_custody.resolve.assert_not_called()
        stub.bootstrap_memory_cloud.assert_not_called()

    @pytest.mark.asyncio
    async def test_a_vault_user_without_memory_sync_makes_no_keys_me_call_at_start(self, tmp_path) -> None:
        """A2: an open vault, no memory key item, no marker, no key file: no GET /keys/me."""
        from tests.test_memory_key_custody import Env

        env = Env(tmp_path, unlocked=True)
        stub = _vault_stub(vault_unlocked=True)
        stub.memory_key_custody = env.custody
        await _run_reactivate(stub)
        await _run_reactivate(stub)
        await stub._memory_unlock_applies()
        env.api.get.assert_not_called()
        stub.bootstrap_memory_cloud.assert_not_called()

    @pytest.mark.asyncio
    async def test_a_quiet_silent_unlock_passes_quiet_to_the_bootstrap(self) -> None:
        stub = _make_stub(
            sync_service=_make_sync_service(),
            auth_service=_make_auth_service(),
            memory_config=_make_memory_config(sync_remember_device=True),
        )
        stub.memory_sync_service.can_unwrap_local = MagicMock(return_value=True)
        with patch("servonaut.services.memory.passphrase_store.keyring_available", return_value=True), patch(
            "servonaut.services.memory.passphrase_store.get_passphrase", return_value="pw",
        ):
            await ServonautApp._try_silent_memory_unlock(stub, quiet=True)  # type: ignore[arg-type]
        assert stub.bootstrap_memory_cloud.call_args.kwargs["quiet"] is True

    @pytest.mark.asyncio
    async def test_the_prompt_joining_a_start_up_bootstrap_that_found_a_passphrase_asks_again(self) -> None:
        stub = _vault_stub(enrolled_locally=True)
        stub.bootstrap_memory_cloud = AsyncMock(
            side_effect=[_app_module._PassphraseCustodyNeeded("unlock"), None])
        await ServonautApp._unlock_memory_sync_with_prompt(stub)  # type: ignore[arg-type]
        assert stub.bootstrap_memory_cloud.await_count == 2
        stub.notify.assert_called_once()
        assert "unlocked" in stub.notify.call_args.args[0]


class TestSingleFlightReactivation:
    @pytest.mark.asyncio
    async def test_concurrent_triggers_share_one_run_and_never_lock_the_service(self) -> None:
        stub = _vault_stub(marker_says_vault=True)
        gate = asyncio.Event()
        calls = []

        async def slow_unlock() -> bool:
            calls.append(1)
            await gate.wait()
            stub.memory_sync_service.is_configured = True
            return True

        stub._unlock_memory_from_custody = slow_unlock
        first = asyncio.ensure_future(_run_reactivate(stub))
        second = asyncio.ensure_future(_run_reactivate(stub))
        await asyncio.sleep(0.01)
        gate.set()
        await asyncio.gather(first, second)
        assert calls == [1]
        stub.memory_sync_service.lock.assert_not_called()

    @pytest.mark.asyncio
    async def test_a_cancelled_trigger_does_not_stop_the_shared_run(self) -> None:
        stub = _vault_stub(marker_says_vault=True)
        gate = asyncio.Event()
        finished = []

        async def slow_unlock() -> bool:
            await gate.wait()
            finished.append(1)
            return True

        stub._unlock_memory_from_custody = slow_unlock
        waiter = asyncio.ensure_future(_run_reactivate(stub))
        await asyncio.sleep(0.01)
        waiter.cancel()
        with pytest.raises(asyncio.CancelledError):
            await waiter
        gate.set()
        await asyncio.sleep(0.01)
        assert finished == [1]


class TestDisableHolds:
    @pytest.mark.parametrize("flags", [
        {"enrolled": True, "marker": False, "vault": False},
        {"enrolled": False, "marker": True, "vault": False},
        {"enrolled": False, "marker": False, "vault": True},
    ])
    def test_no_trigger_while_sync_is_disabled(self, flags) -> None:
        stub = _vault_stub(
            enrolled_locally=flags["enrolled"], marker_says_vault=flags["marker"],
            vault_unlocked=flags["vault"],
        )
        assert _app_module._memory_unlock_trigger(stub) is not None
        stub.config_manager.get.return_value = _make_config(MemoryConfig(sync_disabled=True))
        assert _app_module._memory_unlock_trigger(stub) is None

    @pytest.mark.asyncio
    async def test_a_disabled_device_never_unlocks_at_start_or_on_a_section_open(self) -> None:
        stub = _vault_stub(marker_says_vault=True, vault_unlocked=True)
        stub.config_manager.get.return_value = _make_config(MemoryConfig(sync_disabled=True))
        await _run_reactivate(stub)
        await _run_prompt(stub)
        stub.bootstrap_memory_cloud.assert_not_called()
        stub._try_silent_memory_unlock.assert_not_called()


class TestSectionOpenNeverEnrols:
    """A marker can outlive its key; opening a memory section must not replace it."""

    @pytest.mark.asyncio
    async def test_a_key_that_no_longer_exists_does_not_apply(self) -> None:
        stub = _vault_stub(marker_says_vault=True, vault_unlocked=True, resolution_kind="not_enrolled")
        assert await stub._memory_unlock_applies() is False
        stub.memory_key_custody.resolve.assert_awaited_once_with(quiet=False)

    @pytest.mark.asyncio
    async def test_a_locked_vault_still_applies_so_the_reason_is_told(self) -> None:
        stub = _vault_stub(marker_says_vault=True, resolution_kind="vault_locked")
        assert await stub._memory_unlock_applies() is True

    @pytest.mark.asyncio
    async def test_a_failed_lookup_still_applies(self) -> None:
        stub = _vault_stub(marker_says_vault=True)
        stub.memory_key_custody.resolve = AsyncMock(side_effect=OSError("offline"))
        assert await stub._memory_unlock_applies() is True

    @pytest.mark.asyncio
    async def test_a_start_with_the_service_unreachable_asks_nothing_and_enrols_nothing(
        self, tmp_path,
    ) -> None:
        import httpx
        from tests.test_memory_key_custody import Env

        env = Env(tmp_path)  # open vault, no key item
        env.write_marker("vault", "a" * 64, checked_at="2026-01-01T00:00:00+00:00")
        env.api.get = AsyncMock(side_effect=httpx.ConnectError("offline"))
        stub = _vault_stub(marker_says_vault=True, vault_unlocked=True)
        stub.memory_key_custody = env.custody
        await _run_reactivate(stub)
        env.api.get.assert_not_called()
        stub.bootstrap_memory_cloud.assert_not_called()
        assert env.items.created == [] and env.marker_path.exists()
