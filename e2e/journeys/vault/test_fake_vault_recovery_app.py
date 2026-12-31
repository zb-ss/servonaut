"""The app's own checks against the vault fake's recovery key answers."""

from __future__ import annotations

import base64
import copy
import dataclasses
import uuid
from typing import Any

import pytest

from e2e.journeys.vault.test_fake_vault_format2 import OWNER, World, code, details
from servonaut.services.vault import recovery_key_v2 as rk
from servonaut.services.vault.chain import FIRST_SIGHT, OwnIdentity, VaultRefused, VerifiedChain, verify_chain
from servonaut.services.vault.formats import TWO
from servonaut.services.vault.identity_keys import OwnRecord
from servonaut.services.vault.rewrap_rule import Signers

pytestmark = [pytest.mark.e2e_pr]

SCOPE = f"user:{OWNER}"


class Owner:
    """A personal vault made, read and rotated with the app's code."""

    def __init__(self, fake_cloud: Any) -> None:
        self.world = World(fake_cloud)
        published = self.world.publish()
        sig_seed, enc_secret = self.world.cloud._fixture_keys[OWNER]
        self.me = OwnIdentity(self.world.identity()["identity_id"], OWNER, sig_seed, enc_secret)
        assert self.me.with_keys.keys_fingerprint.hex() == published["keys_fingerprint"]
        self.signers = Signers(
            me=self.me.with_keys, compromised_fingerprints=frozenset(), compromised_signing_keys=frozenset())
        self.vault_id = str(uuid.uuid4())
        first = TWO.new_version(vault_id=self.vault_id, scope=SCOPE, creator=self.me)
        self.vault_key = first.vault_key
        #: The version and key this computer holds, as the app keeps them.
        self.held = (first.facts.version, first.vault_key)
        response = self.world.call("POST", "/api/v1/vault/personal", {
            "vault_id": self.vault_id, "name": "Vault", "version": first.record,
            "grants": [TWO.seal_grant(first.vault_key, first.facts, self.me.with_keys, self.me)]})
        assert response.status_code == 201, response.text
        self.base = f"/api/v1/vaults/{self.vault_id}"

    def read(self) -> tuple[VerifiedChain, list[dict[str, Any]]]:
        vault = self.world.call("GET", self.base).json()
        chain = verify_chain(
            vault, vault_id=self.vault_id, creators=(self.me.with_keys,),
            known=FIRST_SIGHT, sent_header=True, held=self.held, me=self.me)
        return chain, vault["escrow"]

    def proven(self, chain: VerifiedChain, records: list[dict[str, Any]]) -> frozenset[str]:
        keys = [TWO.verify_recovery_key(record, vault_id=self.vault_id, owner=self.me.with_keys)
                for record in records]
        return rk.proven_recovery_keys(chain, keys=keys, records=records, signers=self.signers)

    def add_key(self, *, grant: bool = True) -> str:
        chain, _records = self.read()
        made = rk.make_recovery_key(
            chain, vault_key=self.vault_key, label="office safe", me=self.me, is_owner=True,
            own_record=OwnRecord.PUBLISHED, exposed=False, signers=self.signers, note=None, removal=None)
        response = self.world.call("POST", f"{self.base}/escrow", made.registration)
        assert response.status_code == 201, response.text
        if grant:
            answer = self.world.call("POST", f"{self.base}/grants", {
                "version": chain.head.version, "format": 2, "escrow_grants": [made.grant]}).json()
            assert [row["escrow_id"] for row in answer["escrow_accepted"]] == [made.facts.escrow_id], answer
        return made.facts.escrow_id

    def plan(self, **changes: Any) -> rk.RecoveryRotation:
        chain, records = self.read()
        given: dict[str, Any] = {
            "records": records, "owners": [self.me.with_keys], "signers": self.signers, "may_remove": True,
            "removed_ids": set(), "known": {}, "note": None}
        given.update(changes)
        return rk.recovery_keys_at_rotation(chain, **given)

    def rotation_body(self, plan: rk.RecoveryRotation) -> tuple[dict[str, Any], bytes]:
        chain, _records = self.read()
        new = TWO.new_version(vault_id=self.vault_id, scope=SCOPE, creator=self.me, previous=chain.head,
                              previous_key=self.vault_key)
        return {
            "expected_version": chain.head.version, "version": new.record, "item_rewraps": [],
            "grants": [TWO.seal_grant(new.vault_key, new.facts, self.me.with_keys, self.me)],
            "escrow_grants": [TWO.seal_recovery_grant(new.vault_key, new.facts, key, self.me) for key in plan.seal],
        }, new.vault_key


def asked(plan: rk.RecoveryRotation) -> list[tuple[str, str | None]]:
    """What a plan that seals nothing yet asks about: each key and what is wrong with it."""
    assert plan.step is rk.RotationStep.ASK and plan.seal == ()
    return [(question.escrow_id, question.problem) for question in plan.questions]


def flipped(value: str) -> str:
    raw = bytearray(base64.b64decode(value))
    raw[-1] ^= 1
    return base64.b64encode(raw).decode()


def test_the_app_accepts_the_proof_the_fake_shows(fake_cloud):
    owner = Owner(fake_cloud)
    escrow_id = owner.add_key()
    chain, records = owner.read()
    assert owner.proven(chain, records) == {escrow_id}
    plan = owner.plan()
    assert plan.step is rk.RotationStep.ROTATE and not plan.questions


@pytest.mark.parametrize("field, value", [
    ("version", 2), ("granter_identity_id", str(uuid.uuid4())), ("proof", None),
], ids=["version", "granter", "proof"])
def test_a_proof_that_says_nothing_about_this_grant_proves_nothing(fake_cloud, field, value):
    owner = Owner(fake_cloud)
    escrow_id = owner.add_key()
    chain, records = owner.read()
    changed = copy.deepcopy(records)
    if field == "proof":
        changed[0]["grant_proof"] = value
    else:
        changed[0]["grant_proof"][field] = value
    assert owner.proven(chain, changed) == frozenset()
    assert asked(owner.plan(records=changed)) == [(escrow_id, None)]


@pytest.mark.parametrize("field", ["signature", "sealed_key_sha256"])
def test_a_changed_proof_is_refused(fake_cloud, field):
    owner = Owner(fake_cloud)
    escrow_id = owner.add_key()
    chain, records = owner.read()
    records[0]["grant_proof"][field] = flipped(records[0]["grant_proof"][field])
    with pytest.raises(VaultRefused) as error:
        owner.proven(chain, records)
    assert error.value.code == "grant_proof_invalid"
    assert asked(owner.plan(records=records)) == [(escrow_id, "grant_proof_invalid")]


@pytest.mark.parametrize("field", ["escrow_id", "label", "kem_public_key", "proof_public_key", "signature",
                                   "owner_identity_id"])
def test_a_changed_recovery_key_record_is_refused(fake_cloud, field):
    owner = Owner(fake_cloud)
    escrow_id = owner.add_key()
    chain, records = owner.read()
    value = records[0][field]
    records[0][field] = (str(uuid.uuid4()) if field.endswith("_id") else
                         "another" if field == "label" else flipped(value))
    with pytest.raises((VaultRefused, rk.RecoveryRefused)):
        owner.proven(chain, records)
    plan = owner.plan(records=records)
    if field == "owner_identity_id":
        # The owner signed the record over the right id, and that is the one used.
        assert [key.owner_identity_id for key in plan.seal] == [owner.me.identity_id]
        return
    # Listed under another id it is another key, and the first one is gone.
    shown = records[0]["escrow_id"] if field == "escrow_id" else escrow_id
    assert asked(plan) == [(shown, "recovery_record_invalid")]


def test_an_older_server_proves_nothing_and_the_person_is_asked(fake_cloud):
    owner = Owner(fake_cloud)
    escrow_id = owner.add_key()
    owner.world.cloud.omit_recovery_grant_fields()
    chain, records = owner.read()
    assert owner.proven(chain, records) == frozenset()
    plan = owner.plan()
    assert plan.step is rk.RotationStep.ASK and [q.escrow_id for q in plan.questions] == [escrow_id]


def test_the_planned_rotation_is_accepted_and_leaving_a_key_out_is_refused(fake_cloud):
    owner = Owner(fake_cloud)
    escrow_id = owner.add_key()
    plan = owner.plan()
    assert plan.step is rk.RotationStep.ROTATE and [key.escrow_id for key in plan.seal] == [escrow_id]
    body, new_key = owner.rotation_body(plan)

    response = owner.world.call("POST", f"{owner.base}/rotate", {**body, "escrow_grants": []})
    assert code(response) == (422, "grant_coverage"), response.text
    assert details(response)["missing_escrow_ids"] == [escrow_id]

    response = owner.world.call("POST", f"{owner.base}/rotate", body)
    assert response.status_code == 200, response.text
    owner.vault_key, owner.held = new_key, (2, new_key)
    chain, records = owner.read()
    assert chain.head.version == 2 and owner.proven(chain, records) == {escrow_id}


def test_a_key_without_its_grant_is_asked_about_and_removed_before_a_rotation(fake_cloud):
    owner = Owner(fake_cloud)
    kept, open_key = owner.add_key(), owner.add_key(grant=False)
    plan = owner.plan()
    assert asked(plan) == [(open_key, None)]
    refused = owner.plan(answers={plan.questions[0]: False})
    assert refused.step is rk.RotationStep.REMOVE_FIRST and refused.declined == (open_key,)
    assert owner.world.call("DELETE", f"{owner.base}/escrow/{open_key}").status_code == 200
    plan = owner.plan(removed_ids={open_key})
    assert [key.escrow_id for key in plan.seal] == [kept]
    body, _new_key = owner.rotation_body(plan)
    assert owner.world.call("POST", f"{owner.base}/rotate", body).status_code == 200


def test_a_proven_key_of_an_owner_reported_compromised_is_still_asked_about(fake_cloud):
    owner = Owner(fake_cloud)
    escrow_id = owner.add_key()
    owner.signers = dataclasses.replace(
        owner.signers, compromised_fingerprints=frozenset({owner.me.fingerprint}))
    plan = owner.plan()
    assert asked(plan) == [(escrow_id, "owner_compromised")]
    agreed = owner.plan(answers={plan.questions[0]: True})
    assert agreed.step is rk.RotationStep.ROTATE and [key.escrow_id for key in agreed.seal] == [escrow_id]
    body, _new_key = owner.rotation_body(agreed)
    assert owner.world.call("POST", f"{owner.base}/rotate", body).status_code == 200
