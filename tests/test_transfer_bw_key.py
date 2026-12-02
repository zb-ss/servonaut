"""Transfers use a server's Bitwarden key and name it when the login is refused."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, Mock

from servonaut.config.schema import AppConfig
from servonaut.services.connection_service import ConnectionService

import pytest

from servonaut.services import transfer_commands as tc
from servonaut.services.scp_service import SCPService
from servonaut.services.ssh_credentials import VaultLeaseCache
from tests._bw_fixtures import key_provider, no_ref_provider, unavailable_provider

LOCKED_NOTICE = (
    "Bitwarden is locked, so this server's Bitwarden key was not used. "
    "Unlock it under Settings > Bitwarden SSH and retry."
)
REFUSAL = "deploy@web-1: Permission denied (publickey)."


class RemoteCommandError(RuntimeError):
    """A failed remote command; ``returncode`` is ssh's exit code (255: ssh itself failed)."""

    def __init__(self, message: str, returncode: int) -> None:
        super().__init__(message)
        self.returncode = returncode


def _lease(tmp_path, certificate: bool = False):
    agent = tmp_path / "agent.sock"
    agent.touch()
    return SimpleNamespace(
        source="vault",
        identity_agent=str(agent),
        identity_file=str(tmp_path / "key.pub"),
        certificate_path=str(tmp_path / "key-cert.pub") if certificate else None,
        known_hosts_path=str(tmp_path / "known_hosts"),
        login_user="deploy",
        target_host="192.0.2.10",
        target_port=2222,
    )


def _vault_runtime(lease):
    runtime = MagicMock()
    runtime.agent_key_ttl_seconds = 3600
    runtime.resolve_ssh = AsyncMock(return_value=lease)
    return runtime


def _base_app() -> SimpleNamespace:
    config_manager = Mock()
    config_manager.get.return_value = AppConfig()
    ssh_service = Mock()
    ssh_service.get_key_path.return_value = None
    ssh_service.discover_key.return_value = None
    return SimpleNamespace(
        instances=[{
            "id": "i-web-1", "name": "web-1", "public_ip": "9.9.9.9", "state": "running",
            "provider": "aws", "region": "eu-west-1",
        }],
        config_manager=config_manager,
        connection_service=ConnectionService(config_manager),
        ssh_service=ssh_service,
        scp_service=SCPService(),
        vault_lease_cache=VaultLeaseCache(),
        vault_command_service=None,
        bw_ssh_keys=None,
    )


def _case_app(case: str, tmp_path) -> SimpleNamespace:
    app = _base_app()
    if case == "key_file":
        app.instances[0].update(is_custom=True, provider="custom", ssh_key="/keys/web-1")
    elif case == "vault":
        app.vault_command_service = _vault_runtime(_lease(tmp_path))
    elif case == "ca":
        app.vault_command_service = _vault_runtime(_lease(tmp_path, certificate=True))
    return app


async def _resolve(app):
    return await tc.resolved_transfer_options(app, app.instances[0])


def _argv(app, resolved):
    return tc.command_for(app, "upload", resolved.options, "/tmp/local.txt", "/srv/x")


@pytest.mark.asyncio
class TestUnchangedWithoutBitwardenRef:
    @pytest.mark.parametrize("case", ["key_file", "no_key", "vault", "ca"])
    async def test_options_and_argv_do_not_change(self, tmp_path, case):
        app = _case_app(case, tmp_path)
        assert app.bw_ssh_keys is None
        before = await _resolve(app)
        before_argv = _argv(app, before)

        app.bw_ssh_keys = no_ref_provider()
        after = await _resolve(app)

        assert after.options == before.options
        assert _argv(app, after) == before_argv
        assert after.host_key_target == before.host_key_target
        assert after.bw_key_reason is None
        if case == "key_file":
            assert before.options["key_path"] == "/keys/web-1"
            assert "-i" in before_argv and "/keys/web-1" in before_argv
            assert set(before.options) == {"host", "username", "key_path", "proxy_args", "port", "extra_options"}


@pytest.mark.asyncio
class TestBitwardenKey:
    async def test_the_bitwarden_key_reaches_the_options_and_the_argv(self, tmp_path):
        app = _case_app("key_file", tmp_path)
        app.bw_ssh_keys = key_provider("/tmp/bw-test")
        resolved = await _resolve(app)
        options = resolved.options
        assert options["key_path"] == "/tmp/bw-test"
        assert "key_source" not in options and "bw_key_unavailable" not in options
        assert "bw_item_id" not in options
        assert "/tmp/bw-test" in _argv(app, resolved)
        assert resolved.bw_key_reason is None

    async def test_an_unreadable_key_keeps_the_previous_options_and_remembers_why(self, tmp_path):
        app = _case_app("key_file", tmp_path)
        plain = await _resolve(app)
        app.bw_ssh_keys = unavailable_provider()
        resolved = await _resolve(app)
        assert resolved.options == plain.options
        assert resolved.bw_key_reason == "BwSessionMissingError"

    async def test_a_vault_lease_wins_over_the_bitwarden_key(self, tmp_path):
        app = _case_app("vault", tmp_path)
        plain = await _resolve(app)
        provider = key_provider()
        app.bw_ssh_keys = provider
        resolved = await _resolve(app)
        assert resolved.options == plain.options
        assert resolved.options["key_path"] != "/tmp/bw-test"
        assert resolved.options["identity_agent"]
        provider.apply.assert_not_awaited()


def _locked(reason):
    return tc.TransferOptions(options={}, bw_key_reason=reason)


class TestRefusedLoginNamesTheBitwardenCause:
    @pytest.mark.parametrize("reason, expected", [
        ("BwSessionMissingError", LOCKED_NOTICE),
        (None, REFUSAL + "\nscp: Connection closed"),
    ])
    def test_failed_transfer(self, reason, expected):
        app = SimpleNamespace(bw_ssh_keys=None, config_manager=_base_app().config_manager)
        text = tc.describe_failure(app, _locked(reason), 255, "", REFUSAL + "\nscp: Connection closed")
        assert text == expected

    def test_a_transfer_exception_is_named(self):
        text = tc.describe_exception(
            SimpleNamespace(bw_ssh_keys=None), _locked("BwSessionMissingError"),
            RemoteCommandError(REFUSAL, 255),
        )
        assert text == LOCKED_NOTICE

    @pytest.mark.parametrize("error_kind", ["plain", "remote_exit_2"])
    def test_refusal_words_without_ssh_s_own_failure_are_not_a_refusal(self, error_kind):
        """A remote error naming ssh's refusal (a file name, say) gets no Bitwarden text."""
        error = RuntimeError(REFUSAL) if error_kind == "plain" else RemoteCommandError(REFUSAL, 2)
        text = tc.describe_exception(SimpleNamespace(bw_ssh_keys=None), _locked("BwSessionMissingError"), error)
        assert "Bitwarden" not in text

    @pytest.mark.parametrize("code, stderr", [
        (2, REFUSAL),
        (1, "scp: /srv/" + REFUSAL + ": No such file"),
    ])
    def test_a_transfer_failure_without_a_real_refusal_is_not_a_refusal(self, code, stderr):
        app = SimpleNamespace(bw_ssh_keys=None, config_manager=_base_app().config_manager)
        text = tc.describe_failure(app, _locked("BwSessionMissingError"), code, "", stderr)
        assert "Bitwarden" not in text


@pytest.mark.asyncio
class TestRefusedBitwardenKeyIsDropped:
    def _provider(self, key_path):
        provider = key_provider(key_path)

        async def apply(conn, instance):
            return {**conn, "key_path": key_path, "key_source": "bw_personal",
                    "bw_item_id": "33333333-3333-4333-8333-333333333333"}

        provider.apply.side_effect = apply
        provider.key_refused = MagicMock()
        return provider

    async def test_a_refused_transfer_drops_the_key_and_the_next_one_reads_it_again(self, tmp_path):
        app = _case_app("key_file", tmp_path)
        provider = self._provider("/tmp/bw-test")
        app.bw_ssh_keys = provider
        resolved = await _resolve(app)
        assert "bw_item_id" not in resolved.options and "key_source" not in resolved.options
        tc.describe_failure(app, resolved, 255, "", REFUSAL)
        provider.key_refused.assert_called_once()
        refused = provider.key_refused.call_args.args[0]
        assert refused["bw_item_id"] == "33333333-3333-4333-8333-333333333333"
        await _resolve(app)
        assert provider.apply.await_count == 2

    async def test_a_working_transfer_drops_nothing(self, tmp_path):
        app = _case_app("key_file", tmp_path)
        provider = self._provider("/tmp/bw-test")
        app.bw_ssh_keys = provider
        await _resolve(app)
        provider.key_refused.assert_not_called()
