"""The switch of vault format 2: what requests carry, and what a 426 about the format means."""
from __future__ import annotations

import base64
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest

from tests.format2_position import only_off
from servonaut.services import format2_switch
from servonaut.services.api_client import (
    APIClient,
    APIError,
    ClientUpdateRequiredError,
    VaultFormatRequiredError,
    find_client_update_required,
)
from servonaut.services.client_identity import response_is_update_required
from servonaut.services.format2_switch import HEADER, Format2Switch
from servonaut.services.vault import vault_runs
from servonaut.services.vault.errors import vault_failure_reason

OFF = Format2Switch(False)
ON = Format2Switch(True, usable=lambda: True)
CANNOT = Format2Switch(True, usable=lambda: False)

_ROUTES = [
    "/api/v1/vault/identity/me", "/api/v1/vault/devices", "/api/v1/vault/personal", "/api/v1/vaults",
    "/api/v1/vaults?cursor=next", "/api/v1/vaults/one/items/two", "/api/v1/teams/a-team/vaults",
    "/api/v1/configs", "/api/v1/configs/latest", "/api/v1/configs?limit=5",
    # The routes with a signed device request, as the header's section of the contract lists them.
    "/api/v1/vault/identity/me/keys", "/api/v1/vault/devices/one/approval",
    "/api/v1/vault/devices/one/approval/challenge", "/api/v1/vault/devices/one/approve",
    "/api/v1/vaults/one/grants", "/api/v1/vaults/one/rotate", "/api/v1/vaults/one/recipients/7/approve",
    "/api/v1/vaults/one/escrow", "/api/v1/vaults/one/escrow/two/recovery-challenge",
    "/api/v1/vaults/one/escrow/two/recover", "/api/v1/vaults/one/items",
]
_OTHER_ROUTES = [
    "", "/api/v1/me", "/api/v1/vaultsx", "/api/v1/vaultsomething", "/api/v1/teams", "/api/v1/teams/a-team/ssh-ca",
    "/api/v1/teams/a-team/members/vaults", "/api/v1/memory/keys/me", "/api/v1/configsync",
]


@only_off("it is about the released switch being off")
def test_the_released_switch_is_off_and_tries_nothing() -> None:
    def tried() -> bool:
        raise AssertionError("the algorithms were tried")

    assert format2_switch.FORMAT2_READY is False
    assert format2_switch.release_switch().ready is False
    off = Format2Switch(False, usable=tried)
    assert not off.usable() and all(off.headers(path) == {} for path in _ROUTES)


@pytest.mark.parametrize("ready", [1, "yes", None])
def test_only_true_switches_it_on(ready: Any) -> None:
    assert not Format2Switch(ready).ready


@pytest.mark.parametrize("switch, value", [(ON, "2"), (CANNOT, "1")])
def test_the_header_is_on_the_vault_device_and_config_routes_only(switch: Format2Switch, value: str) -> None:
    for path in _ROUTES:
        assert switch.headers(path) == {HEADER: value}
    for path in _OTHER_ROUTES:
        assert switch.headers(path) == {}


def test_without_the_injection_the_library_itself_is_asked(monkeypatch: pytest.MonkeyPatch) -> None:
    from servonaut.services.vault import hybrid_kem

    monkeypatch.setattr(hybrid_kem, "is_usable", lambda: False)
    assert Format2Switch(True).headers("/api/v1/vaults") == {HEADER: "1"}
    monkeypatch.setattr(hybrid_kem, "is_usable", lambda: True)
    assert Format2Switch(True).headers("/api/v1/vaults") == {HEADER: "2"}


def _client(switch: Format2Switch | None, seen: list[httpx.Request], answer: httpx.Response | None = None) -> APIClient:
    auth = MagicMock()
    auth.access_token = "test-token"
    auth.refresh_token = AsyncMock(return_value=False)
    client = APIClient(auth) if switch is None else APIClient(auth, format2=switch)

    def handle(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return answer or httpx.Response(200, json={})

    client.transport = httpx.MockTransport(handle)
    return client


async def _ask(client: APIClient, path: str) -> None:
    device = MagicMock()
    device.device_id = "0b6b1f3e-2c4d-4e5f-8a9b-0c1d2e3f4a5b"
    device.sign.return_value = base64.b64decode("AAAA")
    await client.get(path)
    await client.post(path, json={})
    await client.request_signed("GET", path, device=device)


@pytest.mark.asyncio
@pytest.mark.parametrize("switch, value", [(ON, "2"), (CANNOT, "1"), (OFF, None),
    pytest.param(None, None, marks=only_off("the client's own switch is the released one"))])
async def test_every_request_of_the_client_follows_its_switch(switch, value: str | None) -> None:
    seen: list[httpx.Request] = []
    client = _client(switch, seen)
    await _ask(client, "/api/v1/vaults")
    await _ask(client, "/api/v1/me")
    assert [request.headers.get(HEADER) for request in seen] == [value] * 3 + [None] * 3


def _refusal(details: dict[str, Any]) -> httpx.Response:
    return httpx.Response(426, json={"error": {
        "code": "client_update_required", "message": "server words", "details": details}})


async def _refused(switch: Format2Switch, details: dict[str, Any]) -> Exception:
    client = _client(switch, [], _refusal(details))
    with pytest.raises(Exception) as caught:
        await client.get("/api/v1/vaults/one/items")
    return caught.value


@pytest.mark.asyncio
@pytest.mark.parametrize("switch", [OFF, ON])
async def test_each_reason_has_its_own_sentence(switch: Format2Switch) -> None:
    sentences = {}
    for reason in ("vault_format_2", "header_required", "approver_outdated", "new_device_outdated"):
        error = await _refused(switch, {"reason": reason, "required_vault_format": 2, "minimum_version": "9.9.9"})
        assert isinstance(error, VaultFormatRequiredError) and error.reason == reason
        assert str(error) == vault_failure_reason(error) and "server words" not in str(error)
        assert "version 9.9.9 or newer" in str(error)
        sentences[reason] = str(error)
    assert len(set(sentences.values())) == 4


@pytest.mark.asyncio
@pytest.mark.parametrize("reason", ["a_later_reason", None, 7])
async def test_an_unknown_reason_reads_like_a_format_2_vault(reason: Any) -> None:
    known = await _refused(OFF, {"reason": "vault_format_2", "required_vault_format": 2})
    error = await _refused(OFF, {"reason": reason, "required_vault_format": 2})
    assert isinstance(error, VaultFormatRequiredError)
    assert (error.reason, str(error)) == ("vault_format_2", str(known))


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [400, 403, 409, 422, 503])
async def test_only_the_upgrade_status_makes_it_a_format_refusal(status: int) -> None:
    details = {"reason": "vault_format_2", "required_vault_format": 2}
    answer = httpx.Response(status, json={"error": {
        "code": "client_update_required", "message": "no", "details": details}})
    seen: list[httpx.Request] = []
    with pytest.raises(APIError) as error:
        await _ask(_client(OFF, seen, answer), "/api/v1/vaults")
    assert not isinstance(error.value, VaultFormatRequiredError)


@pytest.mark.asyncio
@pytest.mark.parametrize("reason", ["vault_format_2", "header_required", "approver_outdated"])
async def test_an_install_without_the_algorithms_says_what_is_missing(reason: str) -> None:
    details = {"reason": reason, "required_vault_format": 2, "minimum_version": "9.9.9"}
    error = await _refused(CANNOT, details)
    assert "encryption library" in str(error) and "9.9.9" not in str(error)
    assert "encryption library" not in str(await _refused(ON, details))


@pytest.mark.asyncio
async def test_a_format_refusal_ends_one_vault_not_the_client() -> None:
    error = await _refused(OFF, {"reason": "vault_format_2", "required_vault_format": 2})
    assert not isinstance(error, ClientUpdateRequiredError) and find_client_update_required(error) is None
    assert not vault_runs.stops_every_vault(error) and not vault_runs.ends_the_requests(error)
    failed = vault_runs.failed_run({"vault_id": "one"}, error)
    assert failed["vault_failed"]["reason"] == str(error)


@pytest.mark.asyncio
async def test_the_minimum_version_refusal_is_what_it_was() -> None:
    error = await _refused(OFF, {"minimum_version": "9.9.9"})
    assert isinstance(error, ClientUpdateRequiredError) and not isinstance(error, VaultFormatRequiredError)


@pytest.mark.asyncio
@pytest.mark.parametrize("details", [
    {"reason": "vault_format_2"}, {"required_vault_format": None}, {"required_vault_format": "2"},
    {"required_vault_format": True},
])
async def test_only_a_required_format_number_makes_it_a_format_refusal(details: dict[str, Any]) -> None:
    error = await _refused(OFF, {**details, "minimum_version": "9.9.9"})
    assert not isinstance(error, VaultFormatRequiredError)


@pytest.mark.asyncio
@pytest.mark.parametrize("reason", ["vault_format_2", "header_required", "approver_outdated", "new_device_outdated"])
async def test_a_refusal_without_a_version_names_none(reason: str) -> None:
    details = {"reason": reason, "required_vault_format": 2, "minimum_version": None}
    for switch in (OFF, CANNOT):
        text = str(await _refused(switch, details))
        assert "None" not in text and "null" not in text and "or newer" not in text
    # An install that lacks the algorithms is not sent to an update that would not help.
    assert "update" not in str(await _refused(CANNOT, details)).lower() or reason == "approver_outdated"


def test_the_update_required_search_never_takes_a_format_refusal() -> None:
    refusal = VaultFormatRequiredError(details={"required_vault_format": 2})
    wrapper = RuntimeError("wrapped")
    wrapper.__cause__ = refusal
    assert refusal.code == "client_update_required"
    assert find_client_update_required(refusal) is None and find_client_update_required(wrapper) is None


@pytest.mark.parametrize("required, stops", [(2, False), (None, True)])
def test_the_relay_stops_for_the_minimum_version_only(required: int | None, stops: bool) -> None:
    details = {"minimum_version": "9.9.9"} | ({} if required is None else {"required_vault_format": required})
    answer = httpx.Response(426, headers={"Upgrade": "servonaut/9.9.9"}, json={"error": {
        "code": "client_update_required", "message": "words", "details": details}})
    assert response_is_update_required(answer) is stops
