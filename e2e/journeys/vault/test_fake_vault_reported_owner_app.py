"""Access from somebody who reported their identity afterwards: the key is changed without them."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from e2e.harness.fake_cloud.routes_vault_discard import retired_identity
from e2e.journeys.vault.test_fake_vault_format2 import MEMBER, OWNER, World
from e2e.journeys.vault.test_fake_vault_newer_items_app import Api
from servonaut.services.vault.chain import OwnIdentity, VaultRefused
from servonaut.services.vault.formats import TWO
from servonaut.services.vault.items import VaultItemService
from servonaut.services.vault.key_change_items import chain_for
from servonaut.services.vault.local_state import VaultLocalState
from servonaut.services.vault.roster_pins import RosterPins
from servonaut.services.vault.rotation import RotationService
from servonaut.services.vault.team_vault_client import (
    TeamVaultClient,
    VaultIdentityApprovalNeeded,
    VaultKeyReportedError,
)

pytestmark = [pytest.mark.e2e_pr]


@pytest.mark.asyncio
async def test_the_key_is_changed_and_the_reported_person_gets_none(fake_cloud):
    world = World(fake_cloud)
    identity = world.identity(OWNER)
    signing_seed, encryption_secret = world.cloud._fixture_keys[OWNER]
    vault_id = world.team()
    world.cloud.set_member_role(vault_id, MEMBER, "admin")
    world.cloud.grant_from(vault_id, MEMBER, OWNER)

    local = SimpleNamespace(
        identity_id=identity["identity_id"], user_id=OWNER, signing_seed=signing_seed,
        encryption_secret_key=encryption_secret, fingerprint=identity["fingerprint"], device=None)
    # HOME is the sandbox of the journey.
    state = VaultLocalState(Path.home() / "reported-signer" / "state.json")
    pins = RosterPins(
        lambda: state.load().get("identity_pins", {}),
        update=lambda change: state.update(lambda data: change(data.setdefault("identity_pins", {}))))
    api = Api(SimpleNamespace(world=world))
    vaults = TeamVaultClient(api, SimpleNamespace(identity=local, signer=lambda: None), pins, state)
    await vaults.get_vault(vault_id)  # the signer is pinned before the report

    world.cloud.report_identity_compromised(MEMBER)
    await RotationService(vaults, VaultItemService(api, vaults)).rotate(vault_id)

    vault = await vaults.get_vault(vault_id)
    assert vault["current_version"] == 2
    assert vaults.open_my_grant(vault)
    grants = world.cloud._vaults[vault_id]["grants"]
    assert [user for user, grant in grants.items() if grant["version"] == 2] == [OWNER]
    assert not vaults.key_change_due(vault_id)


def admin_computer(world: World, name: str) -> tuple[TeamVaultClient, Api]:
    identity = world.identity(OWNER)
    signing_seed, encryption_secret = world.cloud._fixture_keys[OWNER]
    local = SimpleNamespace(
        identity_id=identity["identity_id"], user_id=OWNER, signing_seed=signing_seed,
        encryption_secret_key=encryption_secret, fingerprint=identity["fingerprint"], device=None)
    # HOME is the sandbox of the journey.
    state = VaultLocalState(Path.home() / name / "state.json")
    pins = RosterPins(
        lambda: state.load().get("identity_pins", {}),
        update=lambda change: state.update(lambda data: change(data.setdefault("identity_pins", {}))))
    api = Api(SimpleNamespace(world=world))
    return TeamVaultClient(api, SimpleNamespace(identity=local, signer=lambda: None), pins, state), api


async def team_of_the_other_person(world: World, vault_format: int) -> str:
    """A team vault the other person owns, with the signed-in one as its admin."""
    vault_id = world.cloud.seed_team(MEMBER, OWNER)["vault_id"]
    world.cloud.set_member_role(vault_id, OWNER, "admin")
    if vault_format == 2:
        world.publish(OWNER)
        world.publish(MEMBER)
        await upgrade(world, vault_id)
    return vault_id


def own(world: World, user_id: int) -> OwnIdentity:
    signing_seed, encryption_secret = world.cloud._fixture_keys[user_id]
    return OwnIdentity(world.identity(user_id)["identity_id"], user_id, signing_seed, encryption_secret)


async def upgrade(world: World, vault_id: str) -> None:
    """The admin moves the vault to the newer format."""
    before, _api = admin_computer(world, "upgrade")
    vault = await before.get_vault(vault_id)
    admin, other = own(world, OWNER), own(world, MEMBER)
    made = TWO.new_version(
        vault_id=vault_id, scope=vault["scope"], creator=admin, previous=chain_for(before, vault).head,
        previous_key=before.open_my_grant(vault))
    response = world.call("POST", f"/api/v1/vaults/{vault_id}/rotate", {
        "expected_version": 1, "version": made.record, "escrow_grants": [], "item_rewraps": [],
        "grants": [TWO.seal_grant(made.vault_key, made.facts, to.with_keys, admin) for to in (admin, other)]})
    assert response.status_code == 200, response.text


def reset_identity(world: World, vault_id: str, user_id: int) -> None:
    """The person gives up their reported identity and sets up a new one."""
    old = world.cloud._identities.pop(user_id)
    world.cloud._retired_identities.append(retired_identity(old, True))
    vault = world.cloud._vaults[vault_id]
    vault["grants"].pop(user_id, None)
    world.cloud.seed_identity(user_id)
    world.publish(user_id)
    new = world.identity(user_id)
    for entry in vault["roster"]:
        if entry["user_id"] == user_id:
            entry.update(status="awaiting_grant", grant_status="awaiting_grant", identity_id=new["identity_id"],
                         fingerprint=new["fingerprint"], identity=world.cloud._public_identity(new))


@pytest.mark.parametrize("vault_format", [1, 2])
@pytest.mark.asyncio
async def test_a_computer_that_never_saw_the_reported_owner_opens_after_their_reset(fake_cloud, vault_format):
    world = World(fake_cloud)
    vault_id = await team_of_the_other_person(world, vault_format)
    vaults, api = admin_computer(world, "first")
    await vaults.get_vault(vault_id)
    world.cloud.report_identity_compromised(MEMBER)
    await RotationService(vaults, VaultItemService(api, vaults)).rotate(vault_id)

    second, _api = admin_computer(world, "second")
    with pytest.raises(VaultKeyReportedError, match="has set up a new vault identity"):
        await second.get_vault(vault_id)

    reset_identity(world, vault_id, MEMBER)

    with pytest.raises(VaultIdentityApprovalNeeded) as caught:
        await second.get_vault(vault_id)
    [earlier] = caught.value.identities
    assert earlier.retired and earlier.user_id == MEMBER
    shown = world.call("GET", f"/api/v1/vaults/{vault_id}").json()
    second.approve_identity(shown, earlier)
    vault = await second.get_vault(vault_id)
    assert vault["current_version"] == (2 if vault_format == 1 else 3)
    assert second.open_my_grant(vault, for_newer=True)


@pytest.mark.asyncio
async def test_the_current_version_of_a_reset_reported_owner_is_read_and_never_written_under(fake_cloud):
    world = World(fake_cloud)
    vault_id = await team_of_the_other_person(world, 1)
    world.cloud.report_identity_compromised(MEMBER)
    reset_identity(world, vault_id, MEMBER)
    second, _api = admin_computer(world, "second")

    with pytest.raises(VaultIdentityApprovalNeeded) as caught:
        await second.get_vault(vault_id)
    [earlier] = caught.value.identities
    second.approve_identity(world.call("GET", f"/api/v1/vaults/{vault_id}").json(), earlier)
    vault = await second.get_vault(vault_id)

    assert second.open_my_grant(vault)
    with pytest.raises(VaultRefused):
        second.require_may_write(vault)
