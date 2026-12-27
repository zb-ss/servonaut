"""A registered recovery key gets the vault key at once, or in a later grant run of the owner."""
from __future__ import annotations

import base64
from types import SimpleNamespace

import pytest

from servonaut.services.api_client import APIError
from servonaut.services.vault import crypto
from servonaut.services.vault.command_service import (
    VaultCommandService,
    _ApprovalCounter,
    _catch_up_recovery_keys,
)
from servonaut.services.vault.display import grant_summary
from servonaut.services.vault.errors import VaultUserError
from servonaut.services.vault.team_vault_client import VaultStateError

from test_rotation_items import ADMIN, OWNER, VAULT_ID, VAULT_KEY, _b64, _Service


class _World:
    """The rotation tests' vault, with a service that keeps recovery keys and takes their grants."""

    def __init__(self, kind: str = "team") -> None:
        self.base = _Service([], kind=kind)
        self.grant_requests: list[dict] = []
        self.answers: list[object] = []  # one per grant request; empty means "accepted"
        self.recovery_private = b""
        real = self.base.client._signed

        async def signed(method, path, body=None, *args, **kwargs):
            if path.endswith("/escrow"):
                row = {**body, "owner_identity_id": OWNER.identity_id, "revoked_at": None}
                self.base.vault.setdefault("escrow", []).append(row)
                return dict(row)
            if path.endswith("/grants"):
                self.grant_requests.append(body)
                answer = self.answers.pop(0) if self.answers else None
                if isinstance(answer, Exception):
                    raise answer
                return answer if answer is not None else {
                    "escrow_accepted": [{"escrow_id": g["escrow_id"]} for g in body["escrow_grants"]],
                    "escrow_skipped": [],
                }
            return await real(method, path, body, *args, **kwargs)

        self.base.client._signed = signed
        self.service = object.__new__(VaultCommandService)
        self.service.vaults = self.base.client
        self.service.store = SimpleNamespace(identity=OWNER)

    async def set_up(self, label: str = "Office safe", confirm=None) -> dict:
        def keep(recovery_key: str) -> bool:
            self.recovery_private = crypto.parse_recovery_key(recovery_key, prefix="SVTR1")
            return True

        return await self.service.setup_escrow(vault_id=VAULT_ID, label=label, recovery_confirmation=confirm or keep)

    def register(self, owner=OWNER, **fields) -> None:
        """A recovery key registered earlier, which never got the vault key."""
        enc = crypto.x25519_public(b"r" * 32)
        row = {"escrow_id": "11111111-1111-4111-8111-111111111111", "label": "Old key",
               "enc_public_key": _b64(enc), "owner_identity_id": owner.identity_id, "revoked_at": None}
        row["signature"] = _b64(crypto.sign(owner.signing_seed, crypto.escrow_message(
            VAULT_ID, row["escrow_id"], enc, row["label"], owner.identity_id)))
        self.base.vault["escrow"] = [{**row, **fields}]

    async def catch_up(self, approvals: _ApprovalCounter | None = None) -> dict:
        vault = await self.base.client.get_vault(VAULT_ID)
        return await _catch_up_recovery_keys(
            self.service, vault, approvals or _ApprovalCounter(None), reread=False)


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["team", "personal"])
async def test_a_new_recovery_key_can_open_the_vault_right_away(kind) -> None:
    world = _World(kind)

    result = await world.set_up()

    assert result["can_open_vault"] is True
    (request,) = world.grant_requests
    (grant,) = request["escrow_grants"]
    assert request["version"] == 1 and request["grants"] == [] and grant["escrow_id"] == result["escrow_id"]
    public = crypto.x25519_public(world.recovery_private)
    sealed = base64.b64decode(grant["sealed_private_key"])
    assert crypto.open_sealed(sealed, public, world.recovery_private) == VAULT_KEY


@pytest.mark.asyncio
@pytest.mark.parametrize("answer", [
    APIError(code="rate_limited", message="slow down", status=429),
    {"escrow_accepted": [], "escrow_skipped": [{"escrow_id": "?", "reason": "invalid_signature"}]},
    {},
], ids=["refused", "skipped", "silent"])
async def test_a_key_the_service_did_not_accept_is_not_said_to_open_the_vault(answer) -> None:
    world = _World()
    world.answers = [answer]

    result = await world.set_up()

    assert result["can_open_vault"] is False and result["recovery_key"].startswith("SVTR1")


@pytest.mark.asyncio
async def test_a_vault_key_changed_meanwhile_is_read_again_once() -> None:
    conflict = APIError(code="version_conflict", message="changed", status=409)
    world = _World()
    world.answers = [conflict]
    assert (await world.set_up())["can_open_vault"] is True
    assert len(world.grant_requests) == 2

    world = _World()
    world.answers = [conflict, conflict]
    assert (await world.set_up())["can_open_vault"] is False
    assert len(world.grant_requests) == 2


@pytest.mark.asyncio
async def test_no_key_is_made_for_a_vault_that_cannot_be_opened_here() -> None:
    world = _World()
    del world.base.vault["my_grant"]

    with pytest.raises(VaultStateError):
        await world.set_up(confirm=lambda _key: pytest.fail("a key was shown"))

    assert not world.base.vault.get("escrow")


@pytest.mark.asyncio
@pytest.mark.parametrize("label", ["", " safe", "safe ", "a\nb", "a\x1b[2J", "x" * 101, None])
async def test_a_label_is_checked_before_a_key_is_made(label) -> None:
    world = _World()

    with pytest.raises(VaultUserError, match="1 to 100 characters"):
        await world.set_up(label, confirm=lambda _key: pytest.fail("a key was shown"))


@pytest.mark.asyncio
@pytest.mark.parametrize("fields", [{}, {"granted_version": None}, {"granted_version": 0}])
async def test_a_grant_run_gives_an_earlier_key_the_vault_key(fields) -> None:
    world = _World()
    world.register(**fields)

    said = await world.catch_up()

    assert said == {"recovery_keys_granted": 1} and len(world.grant_requests) == 1
    assert "1 recovery key can now open the vault." in grant_summary([said])


@pytest.mark.asyncio
@pytest.mark.parametrize("case", ["has it", "admin", "earlier identity", "forged", "removed", "none"])
async def test_a_grant_run_sends_nothing_for_other_keys(case) -> None:
    world = _World()
    if case != "none":
        world.register(
            ADMIN if case == "earlier identity" else OWNER,
            **{"has it": {"granted_version": 1}, "forged": {"label": "Other"},
               "removed": {"revoked_at": "2026-01-01T00:00:00Z"}}.get(case, {}))
    if case == "admin":
        world.base.vault["my_role"] = "admin"

    assert await world.catch_up() == {}
    assert world.grant_requests == []


@pytest.mark.asyncio
async def test_a_key_that_already_has_the_vault_key_is_not_mentioned() -> None:
    world = _World()
    world.register()
    world.answers = [{"escrow_accepted": [], "escrow_skipped": [
        {"escrow_id": "11111111-1111-4111-8111-111111111111", "reason": "already_granted"}]}]

    assert await world.catch_up() == {}


@pytest.mark.asyncio
async def test_a_reported_identity_is_said_once_and_not_asked_again_in_the_run() -> None:
    world = _World()
    world.register()
    world.answers = [APIError(code="identity_compromised", message="reported", status=409)]
    approvals = _ApprovalCounter(None)

    first, second = await world.catch_up(approvals), await world.catch_up(approvals)

    assert second == {} and len(world.grant_requests) == 1
    assert "Recovery keys still cannot open the vault" in grant_summary([first, second])
