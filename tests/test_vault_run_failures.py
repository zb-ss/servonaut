"""One vault that fails does not stop a run over the others."""
from __future__ import annotations

import argparse
import asyncio
import logging
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest

from servonaut.cli import vault as cli_vault
from servonaut.services.api_client import (
    APIError,
    ClientUpdateRequiredError,
    NotFoundError,
    RateLimitedError,
    SignInEndedError,
)
from servonaut.services.vault import background
from servonaut.services.vault.command_service import VaultCommandService
from servonaut.services.vault.display import grant_summary
from servonaut.services.vault.identity_store import IdentityStoreError
from servonaut.services.vault.team_vault_client import (
    VaultIdentityMissingError,
    VaultRotationBlockedError,
    VaultStateError,
)

_IDS = [f"11111111-1111-1111-1111-11111111111{n}" for n in (1, 2, 3)]
_SERVER_TEXT = "made-up server detail"


def _vault(vault_id: str, **extra) -> dict:
    return {"vault_id": vault_id, "name": f"team-{vault_id[-1]}", "my_role": "member", **extra}


def _service(failures: dict | None = None, **vault_fields) -> VaultCommandService:
    failures = failures or {}

    async def fetch(vault_id: str) -> dict:
        if vault_id in failures:
            raise failures[vault_id]
        return _vault(vault_id, **vault_fields)

    service = VaultCommandService.__new__(VaultCommandService)
    service.store = SimpleNamespace(identity=object())
    service.config = SimpleNamespace(vault=SimpleNamespace(auto_grant=True))
    service.vaults = MagicMock()
    service.vaults.list_vaults = AsyncMock(return_value=[_vault(item) for item in _IDS])
    service.vaults.fetch_vault = AsyncMock(side_effect=fetch)
    service.vaults.access_blockers.return_value = []
    service.vaults.newer_chain.return_value = None
    service.vaults.pending_identities.return_value = []
    service.identity_review = MagicMock()
    service.identity_review.review = AsyncMock(return_value={"approved": [], "pending": []})
    service.rotation = MagicMock()
    service.rotation.rotate = AsyncMock()
    return service


def _run(service: VaultCommandService, **kwargs) -> list:
    return asyncio.run(service.process_grants(**kwargs))


@pytest.mark.parametrize("error", [
    NotFoundError(code="not_found", message=_SERVER_TEXT, status=404),
    ClientUpdateRequiredError(details={"minimum_version": "99.0.0"}),
    APIError(code="conflict", message=_SERVER_TEXT, status=409),
    APIError(code="unavailable", message=_SERVER_TEXT, status=503),
    VaultStateError("vault kind does not match its signed scope"),
])
def test_the_other_vaults_are_processed_after_one_failed(error):
    runs = _run(_service({_IDS[0]: error}))

    assert [run["vault"]["vault_id"] for run in runs] == _IDS
    assert ["vault_failed" in run for run in runs] == [True, False, False]
    assert runs[0]["vault_failed"]["kind"].startswith(type(error).__name__)
    assert _SERVER_TEXT not in str(runs[0])


@pytest.mark.parametrize(("error", "reason"), [
    (httpx.ConnectError(_SERVER_TEXT), "the Servonaut service did not answer"),
    (httpx.ReadTimeout(_SERVER_TEXT), "the Servonaut service did not answer"),
    (ConnectionError(_SERVER_TEXT), "the Servonaut service did not answer"),
    (RateLimitedError(code="rate_limited", message=_SERVER_TEXT, status=429),
     "too many requests; try again later; HTTP 429, rate_limited"),
])
def test_no_answer_or_the_read_limit_leaves_the_later_vaults_unasked(error, reason):
    service = _service({_IDS[0]: error})

    runs = _run(service)

    assert service.vaults.fetch_vault.await_count == 1
    service.identity_review.review.assert_not_awaited()
    assert [run["vault"]["vault_id"] for run in runs] == _IDS
    assert [run["vault_failed"]["reason"] for run in runs] == [reason] * 3
    assert _SERVER_TEXT not in str(runs)


@pytest.mark.parametrize("error", [
    SignInEndedError(code="unauthenticated", message="", status=401),
    APIError(code="unauthenticated", message="", status=401),
    APIError(code="device_not_active", message="", status=403),
    IdentityStoreError("the local vault identity cannot be read"),
    VaultIdentityMissingError("unlock your vault identity"),
    asyncio.CancelledError(),
])
def test_a_failure_of_this_computer_or_sign_in_stops_the_run(error):
    service = _service({_IDS[0]: error})

    with pytest.raises(type(error)):
        _run(service)

    assert service.vaults.fetch_vault.await_count == 1


def test_a_run_of_one_named_vault_still_raises():
    error = NotFoundError(code="not_found", message="", status=404)

    with pytest.raises(NotFoundError):
        _run(_service({_IDS[0]: error}), vault_id=_IDS[0])


def test_a_response_cannot_say_a_vault_failed():
    service = _service(my_role="admin", permissions={"grant": True}, roster=[])
    service.grants = MagicMock()
    service.grants.process_auto_grants = AsyncMock(return_value={"vault_failed": {"reason": "x"}})

    assert all("vault_failed" not in run for run in _run(service))


def test_a_rotation_retried_after_an_approval_fails_only_its_vault():
    service = _service(my_role="admin", rotation={"required": True})
    refused = VaultRotationBlockedError("an item could not be verified")
    service.rotation.rotate = AsyncMock(side_effect=[refused, None, None, ConnectionError("x")])
    service.vaults.pending_identities.return_value = []

    async def review(vault, blockers, ask, answers):
        if vault["vault_id"] == _IDS[2]:
            await ask({"user_id": 1, "status": "identity_changed"}, "sas", True)
        return {"approved": [], "pending": []}

    service.identity_review.review = AsyncMock(side_effect=review)

    runs = _run(service, approval=lambda *args: True)

    assert ["vault_failed" in run for run in runs] == [True, False, False]
    assert "rotation_blocked" not in runs[0]


def test_the_log_names_a_failed_vault_once_until_it_succeeds(caplog):
    background._LOGGED_FAILED_VAULTS.clear()
    failed = _run(_service({_IDS[0]: RuntimeError(_SERVER_TEXT)}))
    clean = _run(_service())

    with caplog.at_level(logging.WARNING):
        background.log_failed_vaults(failed)
        background.log_failed_vaults(failed)
        background.log_failed_vaults(clean)
        background.log_failed_vaults(failed)

    lines = [record.getMessage() for record in caplog.records]
    assert lines == [f"Vault {_IDS[0]} was not processed (RuntimeError); the next run tries it again."] * 2


def test_the_summary_names_the_failed_vault_and_keeps_the_others():
    error = NotFoundError(code="not_found", message=_SERVER_TEXT, status=404)

    summary = grant_summary(_run(_service({_IDS[0]: error})))

    assert summary.startswith("No one is waiting for access. ")
    assert 'The vault "team-1" was not processed: HTTP 404, not_found.' in summary
    assert _SERVER_TEXT not in summary


@pytest.mark.parametrize(("status", "code"), [(429, "rate_limited"), (500, "server_error")])
def test_the_summary_does_not_say_to_run_again_at_once_after_a_limit_or_a_fault(status, code):
    error = APIError(code=code, message=_SERVER_TEXT, status=status)

    summary = grant_summary(_run(_service({_IDS[0]: error})))

    assert f"; HTTP {status}, {code}" in summary
    assert "Run this again" not in summary


def test_the_summary_of_an_unexpected_failure_shows_no_exception():
    summary = grant_summary(_run(_service({_IDS[0]: KeyError(_SERVER_TEXT)})))

    assert 'The vault "team-1" was not processed. Run this again to retry it.' in summary
    assert "KeyError" not in summary


def test_the_command_fails_when_a_vault_failed(capsys):
    service = _service({_IDS[0]: RuntimeError(_SERVER_TEXT)})
    parser = argparse.ArgumentParser()
    cli_vault.add_vault_parser(parser.add_subparsers(dest="subcommand"))
    cli_vault.set_vault_service_factory(lambda: service)
    try:
        code = cli_vault.handle_vault_command(parser.parse_args(["vault", "grants", "process", "--yes"]))
    finally:
        cli_vault.set_vault_service_factory(None)

    assert code == cli_vault._EXIT_ERROR
    assert "was not processed" in capsys.readouterr().out
