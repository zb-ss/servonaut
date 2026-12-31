"""Somebody reported is remembered from the read that shows it, and is given no vault key."""
from __future__ import annotations

import logging
import re
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from servonaut.services.vault import chain, crypto, newer_grants, upgrade
from servonaut.services.vault.display import grant_summary, rotation_summary
from servonaut.services.vault.errors import VaultUserError
from servonaut.services.vault.grant_processor import GrantProcessor
from servonaut.services.vault.rotation import RotationService
from servonaut.services.vault.team_vault_client import VaultIdentityApprovalNeeded

from test_formats import ALICE, BOB, legacy
from test_newer_grants import VAULT, Api, Team, client, granted_to, keyed
from test_newer_rotation import Owner, as_admin, changed_by_bob
from test_newer_items import Here

NEW_ID = "77777777-7777-4777-8777-777777777777"  # leak-guard:allow, an invented id
#: BOB again: another identity id and encryption key, the same signing key.
BOB_AGAIN = chain.OwnIdentity(NEW_ID, BOB.user_id, BOB.signing_seed, b"n" * 32)
VARIANTS = ["control", "reported-now", "remembered", "same-signing-key"]


def bobs(answer: dict[str, Any]) -> dict[str, Any]:
    return next(row for row in answer["roster"] if row["user_id"] == BOB.user_id)


def say(answer: dict[str, Any], status: str) -> None:
    """What the service says about BOB's identity, in both places it says it."""
    answer["identities"][BOB.identity_id]["trust_status"] = status
    bobs(answer)["identity"]["trust_status"] = status


def make(variant: str, answer: dict[str, Any], read: Callable[[], Any]) -> None:
    """Bring the computer and the service into the state of *variant*, through reads."""
    read()  # BOB is pinned from before
    if variant == "control":
        return
    say(answer, "compromised")
    if variant == "reported-now":
        return
    read()
    say(answer, "confirmed")  # the service takes it back
    if variant == "same-signing-key":
        del answer["identities"][BOB.identity_id]
        answer["identities"][NEW_ID] = keyed(BOB_AGAIN)
        shown = keyed(BOB_AGAIN)
        shown["keys_v2"] = {name: shown["keys_v2"][name] for name in ("suite", "keys_fingerprint")}
        bobs(answer)["identity"] = shown


def team(path: Path, status: str = "granted") -> tuple[Team, Api, Any]:
    made = Team((BOB, status, True))
    api = Api()
    api.vault = made.answer
    return made, api, client(path, api)


# --- One rule for every way a person is given a key -----------------------------------


async def door_change(path: Path, variant: str) -> bool:
    owner = Owner(path, (BOB, "granted", True))
    await owner.here.vaults.get_vault(VAULT)
    answer = owner.service.answer
    make(variant, answer, lambda: owner.here.vaults.verify_vault(answer))
    result = await owner.rotate()
    given = BOB.user_id in [row["recipient_user_id"] for row in owner.body()["grants"]]
    if not given and variant != "same-signing-key":
        said = rotation_summary(result)  # in the words of the question, as the service's word
        assert f"No vault key for person {BOB.user_id}: the service " in said and "as reported lost or stolen" in said
    return given


async def door_change_first_format(path: Path, variant: str) -> bool:
    made, _api, here = team(path)
    make(variant, made.answer, lambda: here.verify_vault(made.answer))
    left_out: list = []

    async def approve(*_args: Any) -> None:
        pass

    recipients = await RotationService(here, None, strict_verification=False)._recipients(
        made.answer, legacy(ALICE), lambda *_shown: True, [], left_out, approve)
    given = any(row["user_id"] == BOB.user_id for row in recipients)
    assert given or [row["user_id"] for row in left_out] == [BOB.user_id]
    return given


async def _grant_run(path: Path, variant: str, status: str) -> bool:
    made, api, here = team(path, status)
    make(variant, made.answer, lambda: here.verify_vault(made.answer))
    asked: list = []
    run = await GrantProcessor(here).process_auto_grants(
        made.answer, approval=lambda *shown: asked.append(shown) or True)
    given = granted_to(api) == [BOB.user_id]
    if not given:
        assert asked == [] and not any(path_.endswith("/approve") for _method, path_, _body in api.sent)
        assert variant == "same-signing-key" or f"No vault key for person {BOB.user_id}" in grant_summary([run])
    return given


async def door_grant_run(path: Path, variant: str) -> bool:
    return await _grant_run(path, variant, "awaiting_grant")


async def door_approval(path: Path, variant: str) -> bool:
    return await _grant_run(path, variant, "awaiting_approval")


async def door_recipient(path: Path, variant: str) -> bool:
    made, _api, here = team(path)
    make(variant, made.answer, lambda: here.verify_vault(made.answer))
    return newer_grants.recipient(here, made.answer, bobs(made.answer)) is not None


async def door_upgrade(path: Path, variant: str) -> bool:
    made, _api, here = team(path)
    make(variant, made.answer, lambda: here.verify_vault(made.answer))
    run = SimpleNamespace(client=here, vault=made.answer, vault_id=VAULT, me=ALICE)
    people, _wires = upgrade._people(run, None)
    person = next(entry for entry in people if entry.user_id == BOB.user_id)
    return person.keys is not None


@pytest.mark.parametrize("variant", VARIANTS)
@pytest.mark.parametrize(
    "door", [door_change, door_change_first_format, door_grant_run, door_approval, door_recipient, door_upgrade],
    ids=["key-change", "key-change-first-format", "grant-run", "approval", "newer-recipient", "upgrade"])
@pytest.mark.asyncio
async def test_nobody_reported_is_given_a_key(tmp_path: Path, door: Any, variant: str) -> None:
    given = await door(tmp_path, variant)

    # A new identity under the same key is not listed for somebody who was never approved: nothing to give.
    assert given is (variant == "control")


@pytest.mark.parametrize("status", ["identity_compromised", "compromised-record"])
def test_nothing_is_sealed_to_an_own_identity_shown_as_reported(tmp_path: Path, status: str) -> None:
    made, _api, here = team(tmp_path)
    if status == "compromised-record":
        made.answer["identities"][ALICE.identity_id]["trust_status"] = "compromised"
    else:
        made.answer["roster"][0]["status"] = status

    with pytest.raises(VaultUserError, match="reported compromised"):
        here.require_own_not_reported(made.answer, legacy(ALICE))


def test_the_own_identity_is_not_refused_without_a_report(tmp_path: Path) -> None:
    made, _api, here = team(tmp_path)

    here.require_own_not_reported(made.answer, legacy(ALICE))
    here.require_own_not_reported({}, legacy(ALICE))


# --- What a read remembers -------------------------------------------------------------


async def saw_the_report(path: Path) -> Owner:
    """BOB, an admin, read one answer that showed ALICE, the owner, as reported."""
    admin = as_admin(path, Owner(path / "unused"))
    await admin.here.vaults.get_vault(VAULT)
    admin.service.answer["roster"][0]["status"] = "identity_compromised"
    await admin.here.vaults.get_vault(VAULT)
    admin.service.answer["roster"][0]["status"] = "granted"
    admin.service.sent.clear()
    return admin


@pytest.mark.asyncio
async def test_a_report_seen_once_stops_writes_and_keeps_them_out_of_the_new_key(tmp_path: Path) -> None:
    admin = await saw_the_report(tmp_path)

    with pytest.raises(VaultUserError, match="change the vault key first"):
        await admin.here.save()
    await admin.rotate()

    assert [row["recipient_user_id"] for row in admin.body()["grants"]] == [BOB.user_id]


@pytest.mark.asyncio
async def test_a_reported_owners_recovery_key_is_not_given_the_new_key_unasked(tmp_path: Path) -> None:
    admin = await saw_the_report(tmp_path)
    admin.recovery_key("thief")

    await admin.refused("in a terminal")

    assert admin.service.requests() == []


@pytest.mark.asyncio
async def test_a_report_in_the_identity_record_alone_pins_nobody(tmp_path: Path) -> None:
    owner, _theirs = await changed_by_bob(tmp_path)
    new = Here(tmp_path / "alice-new", owner.team, ALICE, owner.service)
    record = owner.service.answer["identities"][BOB.identity_id]
    record["trust_status"] = "compromised"  # the roster still says "granted"

    with pytest.raises((VaultUserError, crypto.UnknownSignerError)):
        new.vaults.open_my_grant(await new.vaults.get_vault(VAULT), for_newer=True)

    assert not new.vaults._pins.is_pinned(record)


def test_a_report_is_written_once(tmp_path: Path) -> None:
    made, _api, here = team(tmp_path)
    make("remembered", made.answer, lambda: here.verify_vault(made.answer))
    say(made.answer, "compromised")
    writes: list = []
    real = here._state._write
    here._state._write = lambda document: writes.append(document) or real(document)

    here.verify_vault(made.answer)
    here.verify_vault(made.answer)

    assert writes == []


def test_a_report_that_cannot_be_written_still_counts_and_is_said_once(
    tmp_path: Path, caplog: pytest.LogCaptureFixture,
) -> None:
    made, _api, here = team(tmp_path)
    here.verify_vault(made.answer)
    say(made.answer, "compromised")

    def full(*_args: Any, **_kwargs: Any) -> None:
        raise OSError(28, "No space left on device")

    real = here._state.remember_compromised
    here._state.remember_compromised = full
    with caplog.at_level(logging.WARNING):
        here.verify_vault(made.answer)
        here.verify_vault(made.answer)
    say(made.answer, "confirmed")

    assert [record.message for record in caplog.records if "could not be stored" in record.message] == [
        "A report about a vault identity could not be stored (OSError); it counts until this app closes."]
    assert BOB.public.fingerprint in here._state.compromised_identities()
    assert not here.roster.may_be_given_a_key(made.answer, bobs(made.answer)["identity"])
    here._state.remember_compromised = real


@pytest.mark.asyncio
async def test_an_earlier_identity_that_was_reported_is_offered_as_such(tmp_path: Path) -> None:
    owner, _theirs = await changed_by_bob(tmp_path)
    new = Here(tmp_path / "alice-new", owner.team, ALICE, owner.service)
    owner.service.answer["identities"][BOB.identity_id]["trust_status"] = "compromised"
    owner.service.answer["roster"] = [row for row in owner.service.answer["roster"] if row["user_id"] != BOB.user_id]
    with pytest.raises(VaultIdentityApprovalNeeded):
        await new.vaults.get_vault(VAULT)

    pending = new.vaults.pending_identities(await new.vaults.fetch_vault(VAULT))

    assert [(item.retired, item.was_reported) for item in pending] == [(True, True)]


# --- Where a key may be sealed at all ---------------------------------------------------

#: The calls that seal a vault key, by file.  A new one belongs behind
#: ``RosterKeys.may_be_given_a_key`` (a person) before its count goes up here.
_SEALS = {
    "command_service.py": 1, "grant_processor.py": 1, "newer_grants.py": 2, "recovery_key_v2.py": 1,
    "items.py": 1,  # an item key, sealed to the vault key
    "recovery_keys.py": 1, "rotation.py": 2, "rotation2.py": 2, "team_vault_client.py": 1, "upgrade.py": 1,
}


def test_every_place_that_seals_a_key_is_known() -> None:
    from servonaut.services import vault

    found = {}
    for source in Path(vault.__file__).parent.glob("*.py"):
        if source.name in ("crypto.py", "crypto_v2.py", "formats.py", "hybrid_kem.py"):
            continue  # what sealing is made of
        calls = len(re.findall(r"(?:crypto\.seal|\.seal_grant)\(", source.read_text(encoding="utf-8")))
        if calls:
            found[source.name] = calls

    assert found == _SEALS
