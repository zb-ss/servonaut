"""A Vault SSH credential that cannot be used is explained in words, never by a class name."""
from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

from servonaut.services.shared_servers import shared_row
from servonaut.services.ssh_credentials import VaultCredentialError
from servonaut.services.ssh_ref_resolver import (
    SshRefResolver,
    VaultResolutionError,
    resolve_target,
)
from servonaut.services.vault.command_service import VaultCommandService

BINDING = {"source": "servonaut_vault", "vault_id": "vault-1", "vault_item_id": "item-1"}
TEAM = {"slug": "example-team", "name": "Example team", "role": "member", "id": "team-1"}


def native_failure_message(*args, **kwargs):
    from servonaut.services.ssh_ref_resolver import native_failure_message as message

    return message(*args, **kwargs)


def _row(**team_changes):
    server = {"id": "srv-1", "name": "web-1", "hostname": "9.9.9.9", "credential_binding": dict(BINDING)}
    return shared_row(server, {**TEAM, **team_changes})


def _locked_failure(row):
    """What the resolver raises for *row* when this computer has no unlocked Vault identity."""
    service = SimpleNamespace(store=SimpleNamespace(identity=None))
    resolver = SshRefResolver(
        MagicMock(), MagicMock(), MagicMock(),
        vault_runtime=SimpleNamespace(resolve_ssh=lambda instance: VaultCommandService.resolve_ssh(service, instance)),
    )
    try:
        asyncio.run(resolve_target(resolver, row, []))
    except Exception as exc:  # noqa: BLE001 - the failure is what is under test
        return exc
    raise AssertionError("the resolver did not fail")


def test_no_vault_identity_names_the_team_and_the_vault_screen():
    exc = _locked_failure(_row())
    assert native_failure_message(exc, _row(), surface="tui") == (
        "Team Example team shares this server with its own key, which needs this computer's "
        "Servonaut Vault identity. Open Vault and choose Setup (or unlock it there), then connect again."
    )


def test_no_vault_identity_keeps_the_command_for_the_cli():
    message = native_failure_message(_locked_failure(_row()), _row(), surface="cli")
    assert message.endswith("set it up with `servonaut vault setup` (or unlock it), then connect again.")
    assert "Team Example team shares" in message


def test_the_team_slug_stands_in_for_a_missing_display_name():
    row = _row(name="")
    assert "Team example-team shares" in native_failure_message(_locked_failure(row), row)


def test_an_own_server_falling_back_to_a_team_key_names_that_team():
    own = {"id": "i-abc123", "name": "web-1", "provider": "aws", "public_ip": "9.9.9.9", "key_name": "k"}
    exc = _locked_failure(_row())
    assert "Team Example team shares" in native_failure_message(exc, own, [_row()])


def test_a_wrapper_without_a_user_safe_cause_reads_as_a_sentence():
    exc = VaultResolutionError("Native Vault SSH credential could not be verified")
    exc.__cause__ = ValueError("boom")
    message = native_failure_message(exc, _row())
    assert "VaultResolutionError" not in message
    assert "ValueError" not in message
    assert "Native Vault SSH credential could not be verified" in message


def test_connecting_without_a_vault_identity_shows_the_next_step_in_the_tui():
    from servonaut.screens.server_actions import ServerActionsScreen

    row = _row()
    screen = object.__new__(ServerActionsScreen)
    screen._instance = dict(row)
    app = MagicMock()
    app.demo_mode = False
    app.redaction_service = None
    app.instances = [row]
    resolver = SimpleNamespace(resolve=AsyncMock(side_effect=_locked_failure(row)))
    with patch.object(type(screen), "app", new_callable=lambda: property(lambda self: app)), \
            patch.object(screen, "_ssh_ref_resolver", AsyncMock(return_value=resolver)):
        asyncio.run(screen._resolve_and_launch_ssh(MagicMock()))

    message = app.notify.call_args.args[0]
    assert message.startswith("Team Example team shares this server with its own key")
    assert "Open Vault and choose Setup" in message
    assert "VaultResolutionError" not in message
    assert app.notify.call_args.kwargs["markup"] is False


def test_a_lease_lookup_without_a_vault_identity_has_a_plain_message():
    from servonaut.services.ssh_credentials import _fetch_lease

    service = SimpleNamespace(store=SimpleNamespace(identity=None))
    runtime = SimpleNamespace(resolve_ssh=lambda instance: VaultCommandService.resolve_ssh(service, instance))
    try:
        asyncio.run(_fetch_lease(_row(), runtime, True, None, ("k",)))
    except VaultCredentialError as exc:
        # Leases serve every surface, so both ways to set it up are named.
        assert str(exc) == (
            "Team Example team shares this server with its own key, which needs this computer's "
            "Servonaut Vault identity: set it up (or unlock it) on Servonaut's Vault screen or with "
            "`servonaut vault setup`, then try again."
        )
    else:
        raise AssertionError("the lookup did not fail")
