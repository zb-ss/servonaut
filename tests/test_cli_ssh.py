"""Tests for cli/ssh.py — parser registration, instance lookup, SSH dispatch."""

from __future__ import annotations

from types import SimpleNamespace

import argparse
import asyncio
import sys
from typing import Any, Dict, List, Optional
from unittest.mock import ANY, AsyncMock, MagicMock, patch, call

import pytest

from servonaut.cli.ssh import (
    add_ssh_parser,
    _find_instance,
    _resolve_username,
    _EXIT_NOT_FOUND,
    _EXIT_AMBIGUOUS,
    _EXIT_NO_CREDENTIAL,
    _EXIT_BW_ERROR,
    _EXIT_SUCCESS,
)
from servonaut.config.schema import AppConfig, ConnectionProfile, ConnectionRule
from servonaut.services.bw_resolver import (
    BwCliMissingError,
    BwSessionMissingError,
    BwItemNotFoundError,
    BwItemShapeError,
)
from servonaut.services.ssh_ref_resolver import ResolvedSshRef


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_args(
    instance: str = "i-abc",
    user: Optional[str] = None,
    port: Optional[int] = None,
    **extra,
) -> argparse.Namespace:
    return argparse.Namespace(instance=instance, user=user, port=port, **extra)


def _make_instance(
    iid: str = "i-abc",
    name: str = "prod",
    provider: str = "aws",
    username: Optional[str] = None,
    public_ip: str = "1.2.3.4",
    port: Optional[int] = None,
) -> Dict[str, Any]:
    inst: Dict[str, Any] = {
        "id": iid,
        "name": name,
        "provider": provider,
        "public_ip": public_ip,
    }
    if username:
        inst["username"] = username
    if port:
        inst["port"] = port
    return inst


def _make_config(default_username: str = "ec2-user") -> Any:
    cfg = MagicMock()
    cfg.default_username = default_username
    return cfg


def _resolved_local(path: str = "/ssh/id_rsa") -> ResolvedSshRef:
    return ResolvedSshRef(
        source="local",
        item_id=None,
        vault_url=None,
        collection_id=None,
        local_key_path=path,
        team_slug=None,
        server_id=None,
    )


def _resolved_personal(item_id: str = "uuid-bw") -> ResolvedSshRef:
    return ResolvedSshRef(
        source="personal",
        item_id=item_id,
        vault_url="https://vault.bitwarden.com",
        collection_id=None,
        local_key_path=None,
        team_slug=None,
        server_id=None,
    )


# ---------------------------------------------------------------------------
# Parser registration
# ---------------------------------------------------------------------------

class TestAddSshParser:
    def test_registers_ssh_subcommand(self):
        """add_ssh_parser registers 'ssh' with a required 'instance' argument."""
        top = argparse.ArgumentParser()
        subparsers = top.add_subparsers(dest="subcommand")
        add_ssh_parser(subparsers)

        args = top.parse_args(["ssh", "i-abc123"])
        assert args.subcommand == "ssh"
        assert args.instance == "i-abc123"

    def test_user_flag(self):
        top = argparse.ArgumentParser()
        subparsers = top.add_subparsers(dest="subcommand")
        add_ssh_parser(subparsers)

        args = top.parse_args(["ssh", "i-abc", "--user", "ubuntu"])
        assert args.user == "ubuntu"

    def test_port_flag(self):
        top = argparse.ArgumentParser()
        subparsers = top.add_subparsers(dest="subcommand")
        add_ssh_parser(subparsers)

        args = top.parse_args(["ssh", "i-abc", "--port", "2222"])
        assert args.port == 2222

    def test_user_short_flag(self):
        top = argparse.ArgumentParser()
        subparsers = top.add_subparsers(dest="subcommand")
        add_ssh_parser(subparsers)

        args = top.parse_args(["ssh", "i-abc", "-u", "root"])
        assert args.user == "root"

    def test_instance_is_required(self):
        top = argparse.ArgumentParser()
        subparsers = top.add_subparsers(dest="subcommand")
        add_ssh_parser(subparsers)

        with pytest.raises(SystemExit):
            top.parse_args(["ssh"])

    def test_defaults_are_none(self):
        top = argparse.ArgumentParser()
        subparsers = top.add_subparsers(dest="subcommand")
        add_ssh_parser(subparsers)

        args = top.parse_args(["ssh", "i-abc"])
        assert args.user is None
        assert args.port is None


# ---------------------------------------------------------------------------
# Instance lookup
# ---------------------------------------------------------------------------

class TestFindInstance:
    def test_exact_id_match(self):
        instances = [_make_instance("i-abc", "prod"), _make_instance("i-def", "dev")]
        result = _find_instance(instances, "i-abc")
        assert len(result) == 1
        assert result[0]["id"] == "i-abc"

    def test_case_insensitive_name_match(self):
        instances = [_make_instance("i-abc", "MyServer"), _make_instance("i-def", "other")]
        result = _find_instance(instances, "myserver")
        assert len(result) == 1
        assert result[0]["id"] == "i-abc"

    def test_no_match_returns_empty_list(self):
        instances = [_make_instance("i-abc", "prod")]
        result = _find_instance(instances, "i-xyz")
        assert result == []

    def test_multiple_matches_returns_all(self):
        """Same name on two instances → both returned."""
        instances = [
            _make_instance("i-abc", "prod"),
            _make_instance("i-def", "prod"),
        ]
        result = _find_instance(instances, "prod")
        assert len(result) == 2


# ---------------------------------------------------------------------------
# Username resolution
# ---------------------------------------------------------------------------

class TestResolveUsername:
    def test_args_user_takes_priority(self):
        args = _make_args(user="ec2-user")
        inst = _make_instance(username="ubuntu")
        cfg = _make_config(default_username="root")
        assert _resolve_username(args, inst, cfg) == "ec2-user"

    def test_instance_username_second_priority(self):
        args = _make_args(user=None)
        inst = _make_instance(username="ubuntu")
        cfg = _make_config(default_username="root")
        assert _resolve_username(args, inst, cfg) == "ubuntu"

    def test_config_default_third_priority(self):
        args = _make_args(user=None)
        inst = _make_instance()  # no username key
        cfg = _make_config(default_username="centos")
        assert _resolve_username(args, inst, cfg) == "centos"

    def test_final_fallback_is_ubuntu(self):
        args = _make_args(user=None)
        inst = _make_instance()
        cfg = _make_config(default_username="")
        assert _resolve_username(args, inst, cfg) == "ubuntu"


# ---------------------------------------------------------------------------
# handle_ssh_command integration (mocked subprocess + resolver)
# ---------------------------------------------------------------------------

def _patch_headless(
    config=None,
    auth_authenticated=True,
    instances=None,
    resolved=None,
):
    """Context manager factory that patches the main moving parts."""
    if config is None:
        config = _make_config()
    if instances is None:
        instances = [_make_instance()]

    ssh_svc = MagicMock()
    ssh_svc.build_ssh_command.return_value = ["ssh", "-i", "/key", "ubuntu@1.2.3.4"]

    auth_svc = MagicMock()
    auth_svc.is_authenticated = auth_authenticated

    # The headless services tuple
    headless_return = (
        config,        # config
        auth_svc,      # auth_service
        MagicMock(),   # api_client
        MagicMock(),   # bw_ssh_config_service
        MagicMock(),   # team_service
        ssh_svc,       # ssh_service
        MagicMock(),   # custom_server_service
    )

    return headless_return, ssh_svc, instances


class TestHandleSshCommand:
    def _run(self, args, headless_return, instances, resolved):
        """Run handle_ssh_command with patched internals."""
        from servonaut.cli import ssh as ssh_mod

        with (
            patch.object(ssh_mod, "_init_headless_services", return_value=headless_return),
            patch.object(ssh_mod, "_load_instances", return_value=instances),
            patch("servonaut.services.ssh_ref_resolver.SshRefResolver") as MockResolver,
        ):
            resolver_instance = MagicMock()
            resolver_instance.resolve = AsyncMock(return_value=resolved)
            MockResolver.return_value = resolver_instance
            from servonaut.cli.ssh import handle_ssh_command
            return handle_ssh_command(args)

    def test_no_match_returns_not_found(self):
        args = _make_args(instance="i-missing")
        headless, ssh_svc, _ = _patch_headless()
        result = self._run(args, headless, [], _resolved_local())
        assert result == _EXIT_NOT_FOUND

    def test_multiple_matches_returns_ambiguous(self):
        args = _make_args(instance="prod")
        instances = [
            _make_instance("i-abc", "prod"),
            _make_instance("i-def", "prod"),
        ]
        headless, ssh_svc, _ = _patch_headless(instances=instances)
        result = self._run(args, headless, instances, _resolved_local())
        assert result == _EXIT_AMBIGUOUS

    def test_none_resolved_returns_no_credential(self):
        args = _make_args(instance="i-abc")
        instances = [_make_instance("i-abc")]
        headless, ssh_svc, _ = _patch_headless(instances=instances)
        result = self._run(args, headless, instances, None)
        assert result == _EXIT_NO_CREDENTIAL

    def test_shared_server_is_loaded_before_cli_target_resolution(self):
        """A shared native-Vault binding is selectable without CachedFleet."""
        args = _make_args(instance="shared-web")
        headless, ssh_svc, _ = _patch_headless(instances=[])
        team_service = MagicMock()
        team_service.list_teams = AsyncMock(return_value=[{"slug": "team-a"}])
        shared = {
            "id": "shared-1",
            "name": "shared-web",
            "provider": "aws",
            "public_ip": "1.1.1.1",
            "credential_binding": {"vault_id": "vault-1"},
        }
        team_service.list_shared_servers = AsyncMock(return_value=[shared])
        headless = (*headless[:4], team_service, *headless[5:])
        resolved = _resolved_local("/home/user/.ssh/id_rsa")

        from servonaut.cli import ssh as ssh_mod

        with (
            patch.object(ssh_mod, "_init_headless_services", return_value=headless),
            patch.object(ssh_mod, "_load_instances", return_value=[]),
            patch("servonaut.services.ssh_ref_resolver.SshRefResolver") as MockResolver,
            patch("subprocess.run", return_value=MagicMock(returncode=0)),
        ):
            resolver_instance = MagicMock()
            resolver_instance.resolve = AsyncMock(return_value=resolved)
            MockResolver.return_value = resolver_instance

            from servonaut.cli.ssh import handle_ssh_command

            assert handle_ssh_command(args) == _EXIT_SUCCESS

        team_service.list_shared_servers.assert_awaited_once_with("team-a")
        assert resolver_instance.resolve.await_args.args[0]["credential_binding"] == {"vault_id": "vault-1"}

    def _run_with_team(self, reference, own_rows, shared_rows):
        """Connect to *reference* with the team sharing *shared_rows*; the resolved row back."""
        args = _make_args(instance=reference)
        headless, _ssh_svc, _ = _patch_headless(instances=own_rows)
        team_service = MagicMock()
        team_service.list_teams = AsyncMock(return_value=[{"slug": "ops", "name": "Ops"}])
        team_service.list_shared_servers = AsyncMock(return_value=shared_rows)
        headless = (*headless[:4], team_service, *headless[5:])

        from servonaut.cli import ssh as ssh_mod

        with (
            patch.object(ssh_mod, "_init_headless_services", return_value=headless),
            patch.object(ssh_mod, "_load_instances", return_value=list(own_rows)),
            # "ops" names no provider account: the real check lets it through
            # (the stand-in config here cannot build an account registry).
            patch("servonaut.services.accounts.headless.check_configured_reference"),
            patch("servonaut.services.ssh_ref_resolver.SshRefResolver") as MockResolver,
            patch("subprocess.run", return_value=MagicMock(returncode=0)),
        ):
            resolver_instance = MagicMock()
            resolver_instance.resolve = AsyncMock(return_value=_resolved_local())
            MockResolver.return_value = resolver_instance

            from servonaut.cli.ssh import handle_ssh_command

            result = handle_ssh_command(args)
        resolved = resolver_instance.resolve.await_args
        return result, (resolved.args[0] if resolved else None)

    def test_a_shared_copy_of_an_own_server_connects_as_the_own_server(self):
        own = _make_instance("i-abc", "web-1", public_ip="9.9.9.9")
        shared = {"id": "srv-1", "name": "web-1", "hostname": "9.9.9.9", "instance_id": "i-abc"}
        result, row = self._run_with_team("web-1", [own], [shared])
        assert result == _EXIT_SUCCESS
        assert row["id"] == "i-abc"

    def test_the_team_s_name_for_an_own_server_still_finds_the_team_row(self):
        own = _make_instance("i-abc", "web-1", public_ip="9.9.9.9")
        shared = {"id": "srv-1", "name": "team-web", "hostname": "9.9.9.9", "instance_id": "i-abc"}
        result, row = self._run_with_team("team-web", [own], [shared])
        assert result == _EXIT_SUCCESS
        assert row["id"] == "srv-1"
        assert row["is_shared"] is True

    def test_team_slash_name_picks_the_team_s_server(self):
        own = _make_instance("i-abc", "web-1", public_ip="9.9.9.9")
        shared = {"id": "srv-1", "name": "web-1", "hostname": "web.example.com"}
        result, row = self._run_with_team("ops/web-1", [own], [shared])
        assert result == _EXIT_SUCCESS
        assert row["id"] == "srv-1"

    def test_an_own_server_without_its_key_pair_connects_with_the_team_s_key(self, capsys):
        """No key here for the AWS key pair: the vault key of the team sharing it."""
        args = _make_args(instance="web-1")
        own = {**_make_instance("i-abc", "web-1", public_ip="9.9.9.9"), "key_name": "prod-key"}
        headless, ssh_svc, _ = _patch_headless(instances=[own])
        team_service = MagicMock()
        team_service.list_teams = AsyncMock(return_value=[{"slug": "ops", "name": "Ops"}])
        shared = {
            "id": "srv-1", "name": "web-1", "hostname": "9.9.9.9", "instance_id": "i-abc",
            "credential_binding": {"source": "servonaut_vault", "vault_id": "vault-1"},
        }
        team_service.list_shared_servers = AsyncMock(return_value=[shared])
        headless = (*headless[:4], team_service, *headless[5:])
        lease = MagicMock(target_host="9.9.9.9", target_port=22)
        team_ref = ResolvedSshRef(
            source="vault", lease=lease, login_user="deploy", identity_agent="/agent.sock",
            identity_file="/key.pub", known_hosts_path="/known_hosts",
        )

        async def resolve(row):
            return team_ref if row.get("is_shared") is True else None

        from servonaut.cli import ssh as ssh_mod

        with (
            patch.object(ssh_mod, "_init_headless_services", return_value=headless),
            patch.object(ssh_mod, "_load_instances", return_value=[own]),
            patch("servonaut.services.ssh_ref_resolver.SshRefResolver") as MockResolver,
            patch("subprocess.run", return_value=MagicMock(returncode=0)),
        ):
            MockResolver.return_value = MagicMock(resolve=AsyncMock(side_effect=resolve))

            from servonaut.cli.ssh import handle_ssh_command

            assert handle_ssh_command(args) == _EXIT_SUCCESS

        kwargs = ssh_svc.build_ssh_command.call_args.kwargs
        assert (kwargs["host"], kwargs["username"]) == ("9.9.9.9", "deploy")
        assert kwargs["identity_agent"] == "/agent.sock"
        assert "connecting with team Ops's key (ops/web-1)" in capsys.readouterr().err

    def test_without_a_vault_identity_the_team_s_key_says_how_to_get_one(self, capsys):
        args = _make_args(instance="web-1")
        own = {**_make_instance("i-abc", "web-1", public_ip="9.9.9.9"), "key_name": "prod-key"}
        headless, ssh_svc, _ = _patch_headless(instances=[own])
        team_service = MagicMock()
        team_service.list_teams = AsyncMock(return_value=[{"slug": "ops", "name": "Ops"}])
        team_service.list_shared_servers = AsyncMock(return_value=[{
            "id": "srv-1", "name": "web-1", "hostname": "9.9.9.9", "instance_id": "i-abc",
            "ssh_ca": {"enrolled": True},
        }])
        headless = (*headless[:4], team_service, *headless[5:])

        from servonaut.cli import ssh as ssh_mod

        with (
            patch.object(ssh_mod, "_init_headless_services", return_value=headless),
            patch.object(ssh_mod, "_load_instances", return_value=[own]),
            patch.object(ssh_mod, "_vault_runtime_for_cli", return_value=None),
            patch("servonaut.services.ssh_ref_resolver.SshRefResolver") as MockResolver,
        ):
            MockResolver.return_value = MagicMock(resolve=AsyncMock(return_value=None))

            from servonaut.cli.ssh import handle_ssh_command

            assert handle_ssh_command(args) == _EXIT_NO_CREDENTIAL

        err = capsys.readouterr().err
        assert "No SSH key for 'web-1' here. Team Ops shares this server with its own key" in err
        assert "servonaut vault status" in err and "Bitwarden" not in err
        ssh_svc.build_ssh_command.assert_not_called()

    def test_vault_login_to_a_shared_server_goes_to_the_pinned_destination(self):
        """A shared row from the API carries ``hostname``, not an IP field."""
        args = _make_args(instance="qa-host")
        headless, _ssh_svc, _ = _patch_headless(instances=[])
        team_service = MagicMock()
        team_service.list_teams = AsyncMock(return_value=[{"slug": "team-a"}])
        shared = {
            "id": "c2a4e6f8-1b3d-4f5a-9c7e-0a2b4c6d8e1f", "name": "qa-host",
            "hostname": "web-1.example.com", "port": 2222, "username": "deploy",
        }
        team_service.list_shared_servers = AsyncMock(return_value=[shared])
        headless = (*headless[:4], team_service, *headless[5:])
        lease = MagicMock(target_host="web-1.example.com", target_port=2222)
        resolved = ResolvedSshRef(
            source="vault", lease=lease, login_user="deploy", identity_agent="/agent.sock",
            identity_file="/key.pub", known_hosts_path="/known_hosts",
        )

        from servonaut.cli import ssh as ssh_mod

        with (
            patch.object(ssh_mod, "_init_headless_services", return_value=headless),
            patch.object(ssh_mod, "_load_instances", return_value=[]),
            patch("servonaut.services.ssh_ref_resolver.SshRefResolver") as MockResolver,
            patch("subprocess.run", return_value=MagicMock(returncode=0)),
        ):
            resolver_instance = MagicMock()
            resolver_instance.resolve = AsyncMock(return_value=resolved)
            MockResolver.return_value = resolver_instance
            ssh_svc = headless[5]
            ssh_svc.build_ssh_command.return_value = ["ssh", "-l", "deploy", "-p", "2222", "web-1.example.com"]

            from servonaut.cli.ssh import handle_ssh_command

            assert handle_ssh_command(args) == _EXIT_SUCCESS

        kwargs = ssh_svc.build_ssh_command.call_args.kwargs
        assert (kwargs["host"], kwargs["port"]) == ("web-1.example.com", 2222)
        assert kwargs["identity_agent"] == "/agent.sock"
        lease.close.assert_called_once()

    @pytest.mark.parametrize(
        "extra, is_shown",
        [({}, False), ({"verbose": True}, True), ({"debug": True}, True)],
    )
    def test_local_source_calls_subprocess_with_local_key_and_reports_fallback(
        self, capsys, extra, is_shown
    ):
        args = _make_args(instance="i-abc", **extra)
        instances = [_make_instance("i-abc")]
        headless, ssh_svc, _ = _patch_headless(instances=instances)
        resolved = _resolved_local("/home/user/.ssh/id_rsa")

        from servonaut.cli import ssh as ssh_mod

        with (
            patch.object(ssh_mod, "_init_headless_services", return_value=headless),
            patch.object(ssh_mod, "_load_instances", return_value=instances),
            patch("servonaut.services.ssh_ref_resolver.SshRefResolver") as MockResolver,
            patch("subprocess.run") as mock_subproc,
        ):
            resolver_instance = MagicMock()
            resolver_instance.resolve = AsyncMock(return_value=resolved)
            MockResolver.return_value = resolver_instance
            mock_subproc.return_value = MagicMock(returncode=0)

            # ssh_service is the one inside headless_return
            ssh_svc = headless[5]
            ssh_svc.build_ssh_command.return_value = ["ssh", "ubuntu@1.2.3.4"]

            from servonaut.cli.ssh import handle_ssh_command
            rc = handle_ssh_command(args)

        assert rc == 0
        # ssh_service.build_ssh_command was called with local key path
        ssh_svc.build_ssh_command.assert_called_once()
        call_kwargs = ssh_svc.build_ssh_command.call_args
        assert call_kwargs.kwargs.get("key_path") == "/home/user/.ssh/id_rsa"
        mock_subproc.assert_called_once()
        notice = capsys.readouterr().err
        assert ("SSH resolution tier: local" in notice) is is_shown
        assert ("local ~/.ssh fallback" in notice) is is_shown

    def test_successful_connection_reports_personal_winning_tier_after_ssh(self):
        args = _make_args(instance="i-abc")
        instances = [_make_instance("i-abc")]
        headless, ssh_svc, _ = _patch_headless(instances=instances)
        bw_service = headless[3]
        bw_service.report_personal_instance_verify = AsyncMock()
        resolved = _resolved_local("/home/user/.ssh/id_rsa")
        events = []

        def successful_ssh(command, **kwargs):
            events.append("ssh")
            return MagicMock(returncode=0)

        async def report(*args, **kwargs):
            events.append("report")

        bw_service.report_personal_instance_verify.side_effect = report
        from servonaut.cli import ssh as ssh_mod

        with (
            patch.object(ssh_mod, "_init_headless_services", return_value=headless),
            patch.object(ssh_mod, "_load_instances", return_value=instances),
            patch("servonaut.services.ssh_ref_resolver.SshRefResolver") as MockResolver,
            patch("subprocess.run", side_effect=successful_ssh),
        ):
            MockResolver.return_value.resolve = AsyncMock(return_value=resolved)
            assert ssh_mod.handle_ssh_command(args) == _EXIT_SUCCESS

        assert events == ["ssh", "report"]
        bw_service.report_personal_instance_verify.assert_awaited_once_with(
            "aws", "i-abc", "verified",
            checked_by_client=ANY,
            resolution_tier="local",
        )

    @staticmethod
    def _connect_custom(provider, held_keys):
        """Connect to a custom server; return (exit code, bw_service)."""
        instance = {
            **_make_instance("custom-web-1", "web-1", provider=provider),
            "is_custom": True,
        }
        args = _make_args(instance="web-1")
        headless, _, _ = _patch_headless(instances=[instance])
        bw_service = headless[3]
        bw_service.report_personal_instance_verify = AsyncMock()
        bw_service.get_personal_instance_ref = AsyncMock(
            side_effect=lambda p, i: {"ssh_credential_ref": {}}
            if (p, i) in held_keys
            else None
        )
        from servonaut.cli import ssh as ssh_mod

        with (
            patch.object(ssh_mod, "_init_headless_services", return_value=headless),
            patch.object(ssh_mod, "_load_instances", return_value=[instance]),
            patch("servonaut.services.ssh_ref_resolver.SshRefResolver") as MockResolver,
            patch("subprocess.run", return_value=MagicMock(returncode=0)),
        ):
            MockResolver.return_value.resolve = AsyncMock(
                return_value=_resolved_local("/home/user/.ssh/id_rsa")
            )
            rc = ssh_mod.handle_ssh_command(args)
        return rc, bw_service

    def test_custom_server_reports_under_custom_key_without_lookup(self):
        from servonaut.services.vault.personal_targets import custom_binding_id

        rc, bw_service = self._connect_custom("Colo", set())

        assert rc == _EXIT_SUCCESS
        bw_service.get_personal_instance_ref.assert_not_awaited()
        bw_service.report_personal_instance_verify.assert_awaited_once_with(
            "custom", custom_binding_id("web-1"), "verified",
            checked_by_client=ANY,
            resolution_tier="local",
        )

    def test_legacy_labelled_server_on_a_local_key_reports_under_primary(self):
        from servonaut.services.vault.personal_targets import custom_binding_id

        rc, bw_service = self._connect_custom(
            "Hetzner", {("hetzner", "custom-web-1")}
        )
        assert rc == _EXIT_SUCCESS
        bw_service.get_personal_instance_ref.assert_not_awaited()
        bw_service.report_personal_instance_verify.assert_awaited_once_with(
            "custom", custom_binding_id("web-1"), "verified",
            checked_by_client=ANY,
            resolution_tier="local",
        )

    @pytest.mark.parametrize("tier", ["ca", "vault", "team", "local"])
    def test_non_personal_tiers_report_under_primary_without_lookup(self, tier):
        from servonaut.cli import ssh as ssh_mod
        from servonaut.services.vault.personal_targets import custom_binding_id

        instance = {
            **_make_instance("custom-web-1", "web-1", provider="Hetzner"),
            "is_custom": True,
        }
        bw_service = MagicMock()
        bw_service.get_personal_instance_ref = AsyncMock(
            return_value={"ssh_credential_ref": {}}
        )
        bw_service.report_personal_instance_verify = AsyncMock()

        asyncio.run(ssh_mod._report_successful_ssh(instance, tier, bw_service, MagicMock()))

        bw_service.get_personal_instance_ref.assert_not_awaited()
        bw_service.report_personal_instance_verify.assert_awaited_once_with(
            "custom", custom_binding_id("web-1"), "verified",
            checked_by_client=ANY,
            resolution_tier=tier,
        )

    def test_personal_tier_reports_where_the_legacy_ref_is(self):
        from servonaut.cli import ssh as ssh_mod

        instance = {
            **_make_instance("custom-web-1", "web-1", provider="Hetzner"),
            "is_custom": True,
        }
        bw_service = MagicMock()
        bw_service.get_personal_instance_ref = AsyncMock(
            side_effect=lambda p, i: {"ssh_credential_ref": {}} if p == "hetzner" else None
        )
        bw_service.report_personal_instance_verify = AsyncMock()

        asyncio.run(ssh_mod._report_successful_ssh(instance, "personal", bw_service, MagicMock()))

        bw_service.report_personal_instance_verify.assert_awaited_once_with(
            "hetzner", "custom-web-1", "verified",
            checked_by_client=ANY,
            resolution_tier="personal",
        )

    def test_report_error_does_not_change_exit_code_or_retry(self):
        from servonaut.cli import ssh as ssh_mod
        from servonaut.services.api_client import APIError

        instance = {
            **_make_instance("custom-web-1", "web-1", provider="Hetzner"),
            "is_custom": True,
        }
        bw_service = MagicMock()
        bw_service.get_personal_instance_ref = AsyncMock(return_value=None)
        bw_service.report_personal_instance_verify = AsyncMock(
            side_effect=APIError(code="boom", message="boom", status=500)
        )

        asyncio.run(
            ssh_mod._report_successful_ssh(instance, "local", bw_service, MagicMock())
        )

        bw_service.report_personal_instance_verify.assert_awaited_once()

    def test_failed_connection_does_not_report_verification(self):
        args = _make_args(instance="i-abc")
        instances = [_make_instance("i-abc")]
        headless, ssh_svc, _ = _patch_headless(instances=instances)
        bw_service = headless[3]
        bw_service.report_personal_instance_verify = AsyncMock()
        resolved = _resolved_local("/home/user/.ssh/id_rsa")
        from servonaut.cli import ssh as ssh_mod

        with (
            patch.object(ssh_mod, "_init_headless_services", return_value=headless),
            patch.object(ssh_mod, "_load_instances", return_value=instances),
            patch("servonaut.services.ssh_ref_resolver.SshRefResolver") as MockResolver,
            patch("subprocess.run", return_value=MagicMock(returncode=255)),
        ):
            MockResolver.return_value.resolve = AsyncMock(return_value=resolved)
            assert ssh_mod.handle_ssh_command(args) == 255

        bw_service.report_personal_instance_verify.assert_not_awaited()

    def test_successful_shared_connection_reports_team_winning_tier(self):
        args = _make_args(instance="shared-1")
        shared = {
            **_make_instance("shared-1", "shared-web"),
            "is_shared": True,
            "team_slug": "team-a",
            "shared_server_id": "shared-1",
        }
        headless, ssh_svc, _ = _patch_headless(instances=[shared])
        team_service = headless[4]
        team_service.list_teams = AsyncMock(return_value=[])
        team_service.report_team_server_ssh_verify = AsyncMock()
        resolved = _resolved_local("/home/user/.ssh/id_rsa")
        from servonaut.cli import ssh as ssh_mod

        with (
            patch.object(ssh_mod, "_init_headless_services", return_value=headless),
            patch.object(ssh_mod, "_load_instances", return_value=[shared]),
            patch("servonaut.services.ssh_ref_resolver.SshRefResolver") as MockResolver,
            patch("subprocess.run", return_value=MagicMock(returncode=0)),
        ):
            MockResolver.return_value.resolve = AsyncMock(return_value=resolved)
            assert ssh_mod.handle_ssh_command(args) == _EXIT_SUCCESS

        team_service.report_team_server_ssh_verify.assert_awaited_once_with(
            "team-a", "shared-1", "verified",
            checked_by_client=ANY,
            resolution_tier="local",
        )

    def test_personal_source_calls_bw_resolver_and_ephemeral_key(self):
        """BW source: BwResolver.resolve_ssh_key called, subprocess called with tmpfile."""
        args = _make_args(instance="i-abc")
        instances = [_make_instance("i-abc")]
        headless, ssh_svc, _ = _patch_headless(instances=instances)
        resolved = _resolved_personal("uuid-bw-item")

        from servonaut.cli import ssh as ssh_mod

        with (
            patch.object(ssh_mod, "_init_headless_services", return_value=headless),
            patch.object(ssh_mod, "_load_instances", return_value=instances),
            patch("servonaut.services.ssh_ref_resolver.SshRefResolver") as MockResolver,
            patch("servonaut.services.bw_resolver.BwResolver") as MockBwResolver,
            patch("servonaut.utils.ephemeral_key.ephemeral_ssh_key") as mock_eph,
            patch("subprocess.run") as mock_subproc,
        ):
            resolver_instance = MagicMock()
            resolver_instance.resolve = AsyncMock(return_value=resolved)
            MockResolver.return_value = resolver_instance

            bw_instance = MagicMock()
            bw_instance.resolve_ssh_key.return_value = "-----BEGIN OPENSSH PRIVATE KEY-----\n..."
            MockBwResolver.return_value = bw_instance

            # ephemeral_ssh_key context manager
            mock_eph.return_value.__enter__ = MagicMock(return_value="/tmp/servonaut-ssh-abc")
            mock_eph.return_value.__exit__ = MagicMock(return_value=False)
            mock_subproc.return_value = MagicMock(returncode=0)

            ssh_svc_inner = headless[5]
            ssh_svc_inner.build_ssh_command.return_value = ["ssh", "ubuntu@1.2.3.4"]

            from servonaut.cli.ssh import handle_ssh_command
            rc = handle_ssh_command(args)

        bw_instance.resolve_ssh_key.assert_called_once_with("uuid-bw-item")
        mock_eph.assert_called_once()
        mock_subproc.assert_called_once()

    def test_bw_cli_missing_prints_friendly_message_and_exits_nonzero(self, capsys):
        args = _make_args(instance="i-abc")
        instances = [_make_instance("i-abc")]
        headless, ssh_svc, _ = _patch_headless(instances=instances)
        resolved = _resolved_personal("uuid-bw-item")

        from servonaut.cli import ssh as ssh_mod

        with (
            patch.object(ssh_mod, "_init_headless_services", return_value=headless),
            patch.object(ssh_mod, "_load_instances", return_value=instances),
            patch("servonaut.services.ssh_ref_resolver.SshRefResolver") as MockResolver,
            patch("servonaut.services.bw_resolver.BwResolver") as MockBwResolver,
        ):
            resolver_instance = MagicMock()
            resolver_instance.resolve = AsyncMock(return_value=resolved)
            MockResolver.return_value = resolver_instance

            bw_instance = MagicMock()
            bw_instance.resolve_ssh_key.side_effect = BwCliMissingError("bw not found")
            MockBwResolver.return_value = bw_instance

            from servonaut.cli.ssh import handle_ssh_command
            rc = handle_ssh_command(args)

        assert rc == _EXIT_BW_ERROR
        captured = capsys.readouterr()
        assert "Bitwarden CLI not found" in captured.err or "not found" in captured.err.lower()

    def test_bw_session_missing_prints_unlock_hint(self, capsys):
        args = _make_args(instance="i-abc")
        instances = [_make_instance("i-abc")]
        headless, ssh_svc, _ = _patch_headless(instances=instances)
        resolved = _resolved_personal("uuid-bw")

        from servonaut.cli import ssh as ssh_mod

        with (
            patch.object(ssh_mod, "_init_headless_services", return_value=headless),
            patch.object(ssh_mod, "_load_instances", return_value=instances),
            patch("servonaut.services.ssh_ref_resolver.SshRefResolver") as MockResolver,
            patch("servonaut.services.bw_resolver.BwResolver") as MockBwResolver,
        ):
            resolver_instance = MagicMock()
            resolver_instance.resolve = AsyncMock(return_value=resolved)
            MockResolver.return_value = resolver_instance

            bw_instance = MagicMock()
            bw_instance.resolve_ssh_key.side_effect = BwSessionMissingError("vault locked")
            MockBwResolver.return_value = bw_instance

            from servonaut.cli.ssh import handle_ssh_command
            rc = handle_ssh_command(args)

        assert rc == _EXIT_BW_ERROR
        captured = capsys.readouterr()
        assert "bw unlock" in captured.err

    def test_bw_item_not_found_friendly_message(self, capsys):
        args = _make_args(instance="i-abc")
        instances = [_make_instance("i-abc")]
        headless, _, _ = _patch_headless(instances=instances)
        resolved = _resolved_personal("uuid-bw")

        from servonaut.cli import ssh as ssh_mod

        with (
            patch.object(ssh_mod, "_init_headless_services", return_value=headless),
            patch.object(ssh_mod, "_load_instances", return_value=instances),
            patch("servonaut.services.ssh_ref_resolver.SshRefResolver") as MockResolver,
            patch("servonaut.services.bw_resolver.BwResolver") as MockBwResolver,
        ):
            resolver_instance = MagicMock()
            resolver_instance.resolve = AsyncMock(return_value=resolved)
            MockResolver.return_value = resolver_instance

            bw_instance = MagicMock()
            bw_instance.resolve_ssh_key.side_effect = BwItemNotFoundError("not found")
            MockBwResolver.return_value = bw_instance

            from servonaut.cli.ssh import handle_ssh_command
            rc = handle_ssh_command(args)

        assert rc == _EXIT_BW_ERROR

    def test_port_override_via_flag(self):
        """--port flag is forwarded to build_ssh_command."""
        args = _make_args(instance="i-abc", port=2222)
        instances = [_make_instance("i-abc")]
        headless, _, _ = _patch_headless(instances=instances)
        resolved = _resolved_local()

        from servonaut.cli import ssh as ssh_mod

        with (
            patch.object(ssh_mod, "_init_headless_services", return_value=headless),
            patch.object(ssh_mod, "_load_instances", return_value=instances),
            patch("servonaut.services.ssh_ref_resolver.SshRefResolver") as MockResolver,
            patch("subprocess.run") as mock_subproc,
        ):
            resolver_instance = MagicMock()
            resolver_instance.resolve = AsyncMock(return_value=resolved)
            MockResolver.return_value = resolver_instance
            mock_subproc.return_value = MagicMock(returncode=0)

            ssh_svc_inner = headless[5]
            ssh_svc_inner.build_ssh_command.return_value = ["ssh", "-p", "2222", "u@h"]

            from servonaut.cli.ssh import handle_ssh_command
            handle_ssh_command(args)

        call_kwargs = ssh_svc_inner.build_ssh_command.call_args
        assert call_kwargs.kwargs.get("port") == 2222

    def test_subprocess_return_code_propagated(self):
        """SSH exit code is forwarded as the CLI exit code."""
        args = _make_args(instance="i-abc")
        instances = [_make_instance("i-abc")]
        headless, _, _ = _patch_headless(instances=instances)
        resolved = _resolved_local()

        from servonaut.cli import ssh as ssh_mod

        with (
            patch.object(ssh_mod, "_init_headless_services", return_value=headless),
            patch.object(ssh_mod, "_load_instances", return_value=instances),
            patch("servonaut.services.ssh_ref_resolver.SshRefResolver") as MockResolver,
            patch("subprocess.run") as mock_subproc,
        ):
            resolver_instance = MagicMock()
            resolver_instance.resolve = AsyncMock(return_value=resolved)
            MockResolver.return_value = resolver_instance
            mock_subproc.return_value = MagicMock(returncode=255)

            ssh_svc_inner = headless[5]
            ssh_svc_inner.build_ssh_command.return_value = ["ssh", "ubuntu@h"]

            from servonaut.cli.ssh import handle_ssh_command
            rc = handle_ssh_command(args)

        assert rc == 255


# ---------------------------------------------------------------------------
# Hints must point at commands that exist
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Connection rules: the profile the TUI and the MCP tools apply
# ---------------------------------------------------------------------------

def _rule_config(**profile: Any) -> AppConfig:
    """A config whose one rule routes servers named ``app-*`` through a bastion."""
    config = AppConfig(default_username="ec2-user")
    config.connection_profiles = [ConnectionProfile(
        name="via-bastion", bastion_host="bastion-1", bastion_user="hop", **profile,
    )]
    config.connection_rules = [ConnectionRule(
        name="private", match_conditions={"name_contains": "app-"}, profile_name="via-bastion",
    )]
    return config


def _app_instance(**extra: Any) -> Dict[str, Any]:
    return {"id": "i-0a1b2c3d4e5f60718", "name": "app-1", "provider": "aws",
            "region": "eu-west-1", "public_ip": "9.9.9.9", "private_ip": "10.0.0.7", **extra}


def _ssh_argv(args, instance, config, resolved=None, team_service=None) -> List[str]:
    """The argv ``servonaut ssh`` runs, built by the real SSHService."""
    from servonaut.cli import ssh as ssh_mod
    from servonaut.services.ssh_service import SSHService

    config_manager = MagicMock()
    config_manager.get.return_value = config
    headless = (config, MagicMock(is_authenticated=True), MagicMock(), MagicMock(),
                team_service or MagicMock(), SSHService(config_manager), MagicMock())
    with (
        patch.object(ssh_mod, "_init_headless_services", return_value=headless),
        patch.object(ssh_mod, "_load_instances", return_value=[instance]),
        patch("servonaut.services.ssh_ref_resolver.SshRefResolver") as MockResolver,
        patch("servonaut.services.bw_resolver.BwResolver") as MockBwResolver,
        patch("servonaut.utils.ephemeral_key.ephemeral_ssh_key") as mock_eph,
        patch("subprocess.run") as mock_subproc,
    ):
        MockResolver.return_value.resolve = AsyncMock(
            return_value=resolved or _resolved_local("/keys/app.pem"),
        )
        MockBwResolver.return_value.resolve_ssh_key.return_value = "key body"
        mock_eph.return_value.__enter__ = MagicMock(return_value="/tmp/ephemeral-key")
        mock_eph.return_value.__exit__ = MagicMock(return_value=False)
        mock_subproc.return_value = MagicMock(returncode=0)
        assert ssh_mod.handle_ssh_command(args) == _EXIT_SUCCESS
    return mock_subproc.call_args.args[0]


def _options(argv: List[str]) -> List[str]:
    return [argv[i + 1] for i, word in enumerate(argv[:-1]) if word == "-o"]


class TestConnectionRules:
    def test_without_a_matching_rule_it_connects_directly(self):
        argv = _ssh_argv(_make_args("web-1"), _app_instance(name="web-1"), _rule_config())

        assert argv[-1] == "ec2-user@9.9.9.9"
        assert "-J" not in argv
        assert not any(o.startswith("ProxyCommand=") for o in _options(argv))
        assert "HostKeyAlias=aws:eu-west-1:i-0a1b2c3d4e5f60718" in _options(argv)

    def test_a_matching_rule_routes_through_its_bastion(self):
        config = _rule_config(username="deploy", extra_ssh_options=["HostKeyAlgorithms=+ssh-rsa"])

        argv = _ssh_argv(_make_args("app-1"), _app_instance(), config)

        # The private address, reached through the bastion hop.
        assert argv[-1] == "deploy@10.0.0.7"
        proxy = [o for o in _options(argv) if o.startswith("ProxyCommand=")]
        assert len(proxy) == 1 and "hop@bastion-1" in proxy[0]
        options = _options(argv)
        alias = next(i for i, o in enumerate(options) if o.startswith("HostKeyAlias="))
        assert alias < options.index("HostKeyAlgorithms=+ssh-rsa")
        assert argv[argv.index("-i") + 1] == "/keys/app.pem"

    def test_explicit_user_and_port_still_win(self):
        config = _rule_config(username="deploy")

        argv = _ssh_argv(_make_args("app-1", user="root", port=2222), _app_instance(), config)

        assert argv[-1] == "root@10.0.0.7"
        assert argv[argv.index("-p") + 1] == "2222"
        assert any(o.startswith("ProxyCommand=") for o in _options(argv))

    def test_a_bitwarden_key_is_routed_the_same_way(self):
        argv = _ssh_argv(
            _make_args("app-1"), _app_instance(), _rule_config(), _resolved_personal("uuid-bw"),
        )

        assert argv[-1] == "ec2-user@10.0.0.7"
        assert argv[argv.index("-i") + 1] == "/tmp/ephemeral-key"
        assert any(o.startswith("ProxyCommand=") for o in _options(argv))

    def test_a_custom_server_keeps_its_own_username_and_options(self):
        custom = {"id": "custom-app-c", "name": "app-c", "provider": "custom",
                  "public_ip": "10.0.0.9", "private_ip": "10.0.0.9", "username": "admin",
                  "port": 2200, "is_custom": True,
                  "extra_ssh_options": ["ServerAliveCountMax=9"]}

        argv = _ssh_argv(_make_args("app-c"), custom, _rule_config(username="deploy"))

        assert argv[-1] == "admin@10.0.0.9"
        assert argv[argv.index("-p") + 1] == "2200"
        assert "ServerAliveCountMax=9" in _options(argv)
        assert any(o.startswith("ProxyCommand=") for o in _options(argv))


class TestBastionVaultHop:
    def test_the_hop_uses_the_bastions_vault_key_and_closes_it(self, tmp_path, capsys):
        from servonaut.cli import ssh as ssh_mod

        hop = SimpleNamespace(
            identity_agent=str(tmp_path / "bastion.sock"), identity_file=str(tmp_path / "bastion.pub"),
            certificate_path=None, known_hosts_path=str(tmp_path / "bastion_known_hosts"),
            login_user="admin", target_host="198.51.100.20", target_port=22, close=MagicMock(),
        )
        seen: list = []

        async def lease(profile, rows, **_kwargs):
            seen.append((profile.bastion_host, [row["name"] for row in rows]))
            return hop

        with patch.object(ssh_mod, "bastion_lease", side_effect=lease), \
                patch("servonaut.services.connection_service.get_os", return_value="linux"):
            argv = _ssh_argv(_make_args("app-1"), _app_instance(), _rule_config())

        proxy = next(o for o in _options(argv) if o.startswith("ProxyCommand="))
        assert "admin@bastion-1" in proxy and "IdentityAgent=" in proxy
        assert "HostKeyAlias=198.51.100.20" in proxy
        assert seen == [("bastion-1", ["app-1"])]
        hop.close.assert_called_once_with()
        assert "Bastion bastion-1: its Servonaut Vault key, as admin." in capsys.readouterr().err

    def test_a_bastion_key_that_must_not_be_used_stops_the_connection(self, capsys):
        from servonaut.cli import ssh as ssh_mod
        from servonaut.services.ssh_credentials import VaultCredentialError
        from servonaut.services.ssh_service import SSHService

        config = _rule_config()
        config_manager = MagicMock()
        config_manager.get.return_value = config
        headless = (config, MagicMock(is_authenticated=True), MagicMock(), MagicMock(),
                    MagicMock(), SSHService(config_manager), MagicMock())
        with (
            patch.object(ssh_mod, "_init_headless_services", return_value=headless),
            patch.object(ssh_mod, "_load_instances", return_value=[_app_instance()]),
            patch("servonaut.services.ssh_ref_resolver.SshRefResolver") as MockResolver,
            patch.object(ssh_mod, "bastion_lease", AsyncMock(
                side_effect=VaultCredentialError("The bastion bastion-1: binding signature is invalid"),
            )),
            patch("subprocess.run") as mock_subproc,
        ):
            MockResolver.return_value.resolve = AsyncMock(return_value=_resolved_local("/keys/app.pem"))
            assert ssh_mod.handle_ssh_command(_make_args("app-1")) != _EXIT_SUCCESS

        mock_subproc.assert_not_called()
        assert "The bastion bastion-1" in capsys.readouterr().err


    def test_a_bastion_you_list_as_your_own_hops_with_the_teams_key(self, tmp_path, capsys):
        # Regression: the user's own row of the bastion had no vault key, so
        # the hop offered the agent's keys and the bastion refused them all
        # ("Too many authentication failures"), though a team shares the
        # same server with its key.
        from servonaut.cli import ssh as ssh_mod
        from servonaut.services.ssh_service import SSHService

        own_bastion = {"id": "i-0b", "name": "bastion-1", "provider": "aws", "region": "eu-west-1",
                       "public_ip": "8.8.4.4"}
        team_bastion = {"id": "srv-9", "name": "jump", "is_shared": True, "team_slug": "devs",
                        "team_name": "Devs", "hostname": "8.8.4.4", "public_ip": "8.8.4.4", "port": 22,
                        "credential_binding": {"source": "servonaut_vault"}}
        agent = tmp_path / "bastion.sock"
        agent.touch()
        hop = SimpleNamespace(
            source="vault", identity_agent=str(agent), identity_file=str(tmp_path / "bastion.pub"),
            certificate_path=None, known_hosts_path=str(tmp_path / "bastion_known_hosts"),
            login_user="admin", target_host="8.8.4.4", target_port=22, close=MagicMock(),
        )
        runtime = SimpleNamespace(is_unlocked=True, asked=[])

        async def resolve_ssh(instance):
            runtime.asked.append(instance["id"])
            return hop if instance["id"] == "srv-9" else None

        runtime.resolve_ssh = resolve_ssh
        config = _rule_config()
        config_manager = MagicMock()
        config_manager.get.return_value = config
        team_service = MagicMock(list_teams=AsyncMock(return_value=[{"slug": "devs", "name": "Devs"}]))
        headless = (config, MagicMock(is_authenticated=True), MagicMock(), MagicMock(),
                    team_service, SSHService(config_manager), MagicMock())
        with (
            patch.object(ssh_mod, "_init_headless_services", return_value=headless),
            patch.object(ssh_mod, "_load_instances", return_value=[_app_instance(), own_bastion]),
            patch.object(ssh_mod, "_load_shared_instances", AsyncMock(return_value=[team_bastion])),
            patch.object(ssh_mod, "_vault_runtime_for_cli", return_value=runtime),
            patch("servonaut.services.ssh_ref_resolver.SshRefResolver") as MockResolver,
            patch("servonaut.services.connection_service.get_os", return_value="linux"),
            patch("servonaut.utils.platform_utils.get_os", return_value="linux"),
            patch("subprocess.run") as mock_subproc,
        ):
            MockResolver.return_value.resolve = AsyncMock(return_value=_resolved_local("/keys/app.pem"))
            mock_subproc.return_value = MagicMock(returncode=0)
            assert ssh_mod.handle_ssh_command(_make_args("app-1")) == _EXIT_SUCCESS

        proxy = next(o for o in _options(mock_subproc.call_args.args[0]) if o.startswith("ProxyCommand="))
        assert f'IdentityAgent="{agent}"' in proxy and "admin@bastion-1" in proxy
        assert runtime.asked == ["i-0b", "srv-9"]
        hop.close.assert_called_once_with()
        assert "Bastion bastion-1: its Servonaut Vault key, as admin." in capsys.readouterr().err


    def test_a_team_key_for_the_bastion_with_a_locked_vault_says_what_to_do(self, capsys):
        from servonaut.cli import ssh as ssh_mod

        team_bastion = {"id": "srv-9", "name": "bastion-1", "is_shared": True, "team_slug": "devs",
                        "team_name": "Devs", "hostname": "8.8.4.4", "public_ip": "8.8.4.4", "port": 22,
                        "credential_binding": {"source": "servonaut_vault"}}
        locked = SimpleNamespace(is_unlocked=False)
        with patch.object(ssh_mod, "_vault_runtime_for_cli", return_value=locked), \
                patch.object(ssh_mod, "_load_shared_instances", AsyncMock(return_value=[team_bastion])), \
                patch("servonaut.utils.platform_utils.get_os", return_value="linux"):
            argv = _ssh_argv(_make_args("app-1"), _app_instance(), _rule_config(), team_service=MagicMock(
                list_teams=AsyncMock(return_value=[{"slug": "devs", "name": "Devs"}]),
            ))

        # The connection still runs: the user's own SSH setup may log the hop in.
        assert any(o.startswith("ProxyCommand=") and "hop@bastion-1" in o for o in _options(argv))
        err = capsys.readouterr().err
        assert "Team Devs shares the bastion bastion-1 with its own key" in err
        assert "`servonaut vault status` says what to do" in err


class TestResolveUsernameWithARule:
    def test_the_rule_username_outranks_a_cloud_rows_default(self):
        profile = ConnectionProfile(name="p", username="deploy")
        hetzner = _make_instance(username="root")
        assert _resolve_username(_make_args(), hetzner, _make_config(), profile) == "deploy"
        assert _resolve_username(_make_args(user="me"), hetzner, _make_config(), profile) == "me"

    def test_a_custom_server_ignores_the_rule_username(self):
        profile = ConnectionProfile(name="p", username="deploy")
        custom = {**_make_instance(username="admin"), "is_custom": True}
        assert _resolve_username(_make_args(), custom, _make_config(), profile) == "admin"


class TestHintsNameRealCommands:
    """``servonaut ssh`` error hints may only suggest commands a user can run."""

    def test_not_found_hint_points_at_the_instance_list(self, capsys):
        args = _make_args(instance="i-missing")
        headless, _, _ = _patch_headless()
        TestHandleSshCommand()._run(args, headless, [], _resolved_local())

        err = capsys.readouterr().err
        assert "Run `servonaut` to see the available instances." in err
        assert "servers list" not in err

    def test_no_credential_hint_points_at_the_ssh_ref_editor(self, capsys):
        args = _make_args(instance="i-abc")
        instances = [_make_instance("i-abc")]
        headless, _, _ = _patch_headless(instances=instances)
        TestHandleSshCommand()._run(args, headless, instances, None)

        err = capsys.readouterr().err
        assert "press k" in err
        assert "ssh-ref" not in err

    @pytest.mark.parametrize("module_name", ["servonaut.cli.ssh", "servonaut.cli.servers"])
    def test_every_command_quoted_in_the_module_parses(self, module_name):
        """Run each quoted ``servonaut ...`` through the real argument parser."""
        import importlib
        import json
        import os
        import re
        import subprocess
        from pathlib import Path

        from tests.test_docs_cli_commands import _RUNNER, SRC_DIR

        module = importlib.import_module(module_name)
        source = Path(module.__file__).read_text(encoding="utf-8")
        token = r"(?:\s+([a-z][a-z0-9-]*))?"
        quoted = re.finditer(rf"`servonaut{token}{token}", source)
        candidates = sorted({tuple(t for t in m.groups() if t) for m in quoted})
        assert candidates, "expected the module to quote at least one command"

        env = {"PYTHONPATH": SRC_DIR, "PATH": ""}
        if "SYSTEMROOT" in os.environ:  # Windows needs it to start Python
            env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
        result = subprocess.run(
            [sys.executable, "-c", _RUNNER, json.dumps(candidates)],
            capture_output=True,
            text=True,
            env=env,
            timeout=60,
        )
        assert result.returncode == 0, f"{result.stdout}\n{result.stderr}"
        marker = [line for line in result.stdout.splitlines() if line.startswith("RESULT:")]
        failures = json.loads(marker[0][len("RESULT:"):])
        assert failures == [], failures


# ---------------------------------------------------------------------------
# Remote command after ``--``
# ---------------------------------------------------------------------------

def _ssh_parser() -> argparse.ArgumentParser:
    top = argparse.ArgumentParser(prog="servonaut")
    top.add_argument("--debug", action="store_true")
    subparsers = top.add_subparsers(dest="subcommand")
    add_ssh_parser(subparsers)
    return top


class TestRemoteCommandParsing:
    """``servonaut ssh <instance> -- <command>`` parses on every Python version."""

    @pytest.mark.parametrize(
        "argv, user, expected",
        [
            (["ssh", "web-1", "--", "uname", "-a"], None, ["uname", "-a"]),
            # Options after the instance, then the command: the case that
            # argparse alone rejects on Python 3.10/3.11.
            (["ssh", "web-1", "--user", "root", "--", "ls", "-la"], "root", ["ls", "-la"]),
            (["ssh", "-u", "root", "web-1", "--", "ls", "-la"], "root", ["ls", "-la"]),
            # Everything after the first `--` is verbatim, flags and `--` included.
            (["ssh", "web-1", "--", "grep", "--", "-v", "x"], None, ["grep", "--", "-v", "x"]),
            (["ssh", "web-1", "--", "--user", "x"], None, ["--user", "x"]),
            # A flag-free command needs no `--`.
            (["ssh", "web-1", "uptime"], None, ["uptime"]),
            (["--debug", "ssh", "web-1", "--", "echo", "hi"], None, ["echo", "hi"]),
        ],
    )
    def test_remote_command_is_captured(self, argv, user, expected):
        args = _ssh_parser().parse_args(argv)
        assert args.instance == "web-1"
        assert args.user == user
        assert args.remote_command == expected

    @pytest.mark.parametrize(
        "tokens, expected",
        [
            (["web-1", "-v", "uptime"], ["-v", "web-1", "uptime"]),
            (
                ["web-1", "-u", "root", "-p", "2222", "uptime"],
                ["-u", "root", "-p", "2222", "web-1", "uptime"],
            ),
            (["-v", "web-1", "--user=root", "uptime"], ["-v", "--user=root", "web-1", "uptime"]),
            (["web-1", "uptime"], ["web-1", "uptime"]),
        ],
    )
    def test_options_after_the_instance_move_before_it(self, tokens, expected):
        # Pre-3.12 argparse leaves the command unmatched when an option
        # follows the instance, so the parser normalises the order itself.
        sub_parser = _ssh_parser()._subparsers._group_actions[0].choices["ssh"]
        assert sub_parser._normalise_options(tokens) == expected

    def test_user_and_port_between_instance_and_command(self):
        args = _ssh_parser().parse_args(["ssh", "web-1", "-u", "root", "-p", "2222", "uptime"])
        assert args.user == "root"
        assert args.port == 2222
        assert args.remote_command == ["uptime"]

    def test_no_command_means_interactive(self):
        args = _ssh_parser().parse_args(["ssh", "web-1", "--port", "2222"])
        assert args.remote_command == []
        assert args.port == 2222

    def test_help_after_separator_is_part_of_the_command(self):
        args = _ssh_parser().parse_args(["ssh", "web-1", "--", "ls", "-h"])
        assert args.remote_command == ["ls", "-h"]

    def test_verbose_flag_before_separator_is_not_part_of_the_command(self):
        args = _ssh_parser().parse_args(["ssh", "-v", "web-1", "--", "ls", "-v"])
        assert args.verbose is True
        assert args.remote_command == ["ls", "-v"]

    @pytest.mark.parametrize(
        "argv",
        [
            ["ssh", "web-1", "php", "-v"],
            ["ssh", "web-1", "docker", "compose", "down", "--verbose"],
            ["ssh", "web-1", "uptime", "-u", "root"],
            ["ssh", "web-1", "uptime", "--user=root"],
            ["ssh", "web-1", "uptime", "-p", "2222"],
            ["ssh", "-u", "root", "web-1", "grep", "x", "-v"],
            # An option before a later `--` is still ours to parse.
            ["ssh", "web-1", "grep", "-v", "--", "x"],
            ["ssh", "web-1", "sudo", "-u", "www-data", "--", "id"],
        ],
    )
    def test_option_after_the_command_is_refused(self, argv, capsys):
        with pytest.raises(SystemExit) as exc:
            _ssh_parser().parse_args(argv)
        assert exc.value.code == 2
        assert "--" in capsys.readouterr().err

    def test_command_flags_after_separator_with_leading_separator_work(self):
        args = _ssh_parser().parse_args(["ssh", "web-1", "--", "grep", "-v", "x"])
        assert args.verbose is False
        assert args.remote_command == ["grep", "-v", "x"]

    def test_help_after_the_command_is_not_refused(self, capsys):
        with pytest.raises(SystemExit) as exc:
            _ssh_parser().parse_args(["ssh", "web-1", "uptime", "-h"])
        assert exc.value.code == 0

    def test_verbose_between_instance_and_command_still_works(self):
        args = _ssh_parser().parse_args(["ssh", "web-1", "-v", "uptime"])
        assert args.verbose is True
        assert args.remote_command == ["uptime"]

    def test_command_flags_after_separator_are_untouched(self):
        args = _ssh_parser().parse_args(["ssh", "web-1", "--", "php", "-v"])
        assert args.verbose is False
        assert args.remote_command == ["php", "-v"]

    def test_real_cli_entry_point_accepts_a_remote_command(self, monkeypatch):
        """The full ``servonaut`` parser used to exit 2 with 'unrecognized arguments'."""
        from servonaut import main as main_mod
        from servonaut.cli import ssh as ssh_mod

        seen = {}

        def _fake_handle(args):
            seen["args"] = args
            return 0

        monkeypatch.setattr(ssh_mod, "handle_ssh_command", _fake_handle)
        monkeypatch.setattr(main_mod, "_setup_logging", lambda debug=False: None)
        monkeypatch.setattr(
            sys, "argv",
            ["servonaut", "ssh", "web-1", "--user", "deploy", "--", "uname", "-a"],
        )

        with pytest.raises(SystemExit) as exc:
            main_mod.main()

        assert exc.value.code == 0
        assert seen["args"].instance == "web-1"
        assert seen["args"].user == "deploy"
        assert seen["args"].remote_command == ["uname", "-a"]


# Arguments that would take the user's terminal away from ssh.
_STDIO_KWARGS = {"stdin", "stdout", "stderr", "capture_output", "input"}


class TestRemoteCommandDispatch:
    def _dispatch(self, args, resolved=None):
        instances = [_make_instance("i-abc", "web-1")]
        headless, _, _ = _patch_headless(instances=instances)
        ssh_svc = headless[5]
        ssh_svc.build_ssh_command.return_value = ["ssh", "ubuntu@1.2.3.4"]

        from servonaut.cli import ssh as ssh_mod

        with (
            patch.object(ssh_mod, "_init_headless_services", return_value=headless),
            patch.object(ssh_mod, "_load_instances", return_value=instances),
            patch("servonaut.services.ssh_ref_resolver.SshRefResolver") as MockResolver,
            patch("subprocess.run") as mock_subproc,
        ):
            MockResolver.return_value.resolve = AsyncMock(
                return_value=resolved or _resolved_local()
            )
            mock_subproc.return_value = MagicMock(returncode=3)
            rc = ssh_mod.handle_ssh_command(args)
        return rc, ssh_svc, mock_subproc

    def test_remote_command_reaches_ssh_and_exit_status_propagates(self):
        args = _make_args(instance="web-1")
        args.remote_command = ["uname", "-a"]

        rc, ssh_svc, run = self._dispatch(args)

        assert rc == 3
        assert ssh_svc.build_ssh_command.call_args.kwargs["remote_command"] == "uname -a"
        # stdin/stdout/stderr stay inherited so piped input reaches the command.
        assert not _STDIO_KWARGS & set(run.call_args.kwargs)

    def test_without_command_the_session_stays_interactive(self):
        args = _make_args(instance="web-1")
        args.remote_command = []

        _, ssh_svc, run = self._dispatch(args)

        assert ssh_svc.build_ssh_command.call_args.kwargs["remote_command"] is None
        assert not _STDIO_KWARGS & set(run.call_args.kwargs)

    def test_namespace_without_the_attribute_is_interactive(self):
        """Callers that build a Namespace by hand (older shape) still work."""
        _, ssh_svc, _ = self._dispatch(_make_args(instance="web-1"))
        assert ssh_svc.build_ssh_command.call_args.kwargs["remote_command"] is None

    def test_bitwarden_key_path_forwards_the_command(self):
        args = _make_args(instance="web-1")
        args.remote_command = ["systemctl", "is-active", "nginx"]
        instances = [_make_instance("i-abc", "web-1")]
        headless, _, _ = _patch_headless(instances=instances)
        ssh_svc = headless[5]
        ssh_svc.build_ssh_command.return_value = ["ssh", "ubuntu@1.2.3.4"]

        from servonaut.cli import ssh as ssh_mod

        with (
            patch.object(ssh_mod, "_init_headless_services", return_value=headless),
            patch.object(ssh_mod, "_load_instances", return_value=instances),
            patch("servonaut.services.ssh_ref_resolver.SshRefResolver") as MockResolver,
            patch("servonaut.services.bw_resolver.BwResolver") as MockBw,
            patch("servonaut.utils.ephemeral_key.ephemeral_ssh_key") as mock_eph,
            patch("subprocess.run") as mock_subproc,
        ):
            MockResolver.return_value.resolve = AsyncMock(return_value=_resolved_personal())
            MockBw.return_value.resolve_ssh_key.return_value = "key-body"
            mock_eph.return_value.__enter__ = MagicMock(return_value="/tmp/key")
            mock_eph.return_value.__exit__ = MagicMock(return_value=False)
            mock_subproc.return_value = MagicMock(returncode=0)
            ssh_mod.handle_ssh_command(args)

        assert (
            ssh_svc.build_ssh_command.call_args.kwargs["remote_command"]
            == "systemctl is-active nginx"
        )
