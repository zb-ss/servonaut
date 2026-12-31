"""A retired identity that keeps the time of a report counts as reported wherever one is looked for."""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from servonaut.services.format2_switch import Format2Switch
from servonaut.services.vault import listed_identity, newer_grants, rotation2
from servonaut.services.vault.identity_review import IdentityReview
from servonaut.services.vault.local_state import VaultLocalState
from servonaut.services.vault.reported_holder import reported_identity_ids
from servonaut.services.vault.roster_keys import RosterKeys
from servonaut.services.vault.team_vault_client import PendingIdentity

_THEIRS = "22222222-2222-4222-8222-222222222222"
_MINE = "11111111-1111-4111-8111-111111111111"


@pytest.fixture(params=[True, False], ids=["reported", "only retired"])
def reported(request: pytest.FixtureRequest) -> bool:
    return request.param


def wire(reported: bool) -> dict[str, Any]:
    """The form a service may list: retired, with the time of the report where there was one."""
    listed = {"identity_id": _THEIRS, "user_id": 5, "trust_status": "retired", "fingerprint": "ab" * 32}
    return {**listed, "compromised_at": "2026-01-02T03:04:05Z"} if reported else listed


def vault(reported: bool) -> dict[str, Any]:
    return {
        "vault_id": "v-1", "scope": "team:example", "identities": {_THEIRS: wire(reported)},
        "roster": [{"user_id": 5, "role": "owner"}, {"user_id": 1, "role": "admin"}],
    }


def roster_keys(tmp_path: Path, switched_on: bool) -> RosterKeys:
    return RosterKeys(
        Format2Switch(switched_on, usable=lambda: True), SimpleNamespace(identity=None), None,
        VaultLocalState(tmp_path / "state.json"),
    )


def test_the_broad_list_names_it(reported: bool) -> None:
    assert reported_identity_ids(vault(reported)) == ({_THEIRS} if reported else set())


@pytest.mark.parametrize("switched_on", [True, False], ids=["switch on", "switch off"])
def test_the_roster_keys_count_it(tmp_path: Path, reported: bool, switched_on: bool) -> None:
    keys, listed = roster_keys(tmp_path, switched_on), vault(reported)

    assert keys.reported(listed, listed["identities"]) == ({_THEIRS} if reported else set())
    gone = "compromised" if reported else "retired"
    assert keys.gone(listed) == {_THEIRS: gone}
    # With the newer format off, only a report bars a key here; on, a retired identity gets none either.
    assert keys.may_be_given_a_key(listed, wire(reported)) is (not reported and not switched_on)


def test_it_is_said_to_be_reported_and_not_only_retired(tmp_path: Path, reported: bool) -> None:
    client = SimpleNamespace(roster=roster_keys(tmp_path, True))

    said = listed_identity.about(client, vault(reported), _THEIRS, 5, what="that identity")

    assert said is not None and said.code == ("reported" if reported else "retired"), said


def test_its_approval_question_says_it_was_reported(tmp_path: Path, reported: bool) -> None:
    client = SimpleNamespace(roster=roster_keys(tmp_path, True))
    pending = PendingIdentity(user_id=5, identity_id=_THEIRS, fingerprint="ab" * 32, retired=True,
                              blocks_vault=False)

    assert IdentityReview(client).request_for(vault(reported), pending).reported is reported


def test_its_recovery_keys_are_not_taken_on_trust_after_a_key_was_taken_back(
    monkeypatch: pytest.MonkeyPatch, reported: bool,
) -> None:
    monkeypatch.setattr(newer_grants, "trusted", lambda _client, listed: listed["identity_id"])
    client = SimpleNamespace(
        reported_grant_note=lambda _vault_id: {"identity_id": "another"},
        _pins=SimpleNamespace(is_pinned=lambda _wire: True),
    )
    me = SimpleNamespace(user_id=1, identity_id=_MINE, with_keys="mine")
    run = SimpleNamespace(vault=vault(reported), vault_id="v-1", client=client, me=me)

    assert rotation2._owners(run) == ([] if reported else [_THEIRS])
