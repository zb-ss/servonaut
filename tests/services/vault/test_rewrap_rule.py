"""Which item keys a rotation may wrap again."""
from __future__ import annotations

import base64
import copy
import hashlib
import random
from dataclasses import replace
from test_formats import forge
from functools import partial
from typing import Any

import pytest

from servonaut.services.vault import crypto, formats, rewrap_rule
from servonaut.services.vault.chain import OfferedIdentity, OwnIdentity, VaultRefused, VerifiedVersion, checked
from servonaut.services.vault.rewrap_rule import (
    Former,
    Member,
    Outcome,
    Rule,
    Seen,
    Signers,
    judge_items,
    may_write_under,
    require_current_creator,
    seen_record,
)

VAULT_ID = "3f0c8d2a-9b1e-4c6f-8d7a-5e4b3c2a1f00"
TEAM = "team:7c9e6679-7425-40de-944b-e07fc1f90ae7"
ITEM = "9d8c7b6a-5f4e-4d3c-ab2a-190817263544"
OTHER_ITEM = "11111111-1111-4111-8111-111111111111"
ADMIN = OwnIdentity("1c7c2f4f-3d5e-4f60-9bac-1d2e3f4a5b6c", 43, b"\x21" * 32, b"\x22" * 32)
AUTHOR = OwnIdentity("0b6b1f3e-2c4d-4e5f-8a9b-0c1d2e3f4a5b", 42, b"\x11" * 32, b"\x12" * 32)
STRANGER = OwnIdentity(OTHER_ITEM, 44, b"\x31" * 32, b"\x32" * 32)
#: ``Signers`` for tests that are not about the remembered marks, which it requires.
Signers = partial(Signers, compromised_fingerprints=frozenset(), compromised_signing_keys=frozenset())

CIPHERTEXT = b"ciphertext" * 30
DIGEST = hashlib.sha256(CIPHERTEXT).digest()


def b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


@pytest.fixture(params=[1, 2], ids=["format1", "format2"])
def version(request: pytest.FixtureRequest) -> VerifiedVersion:
    public = b"p" * 32 if request.param == 1 else None
    commitment = b"c" * 32 if request.param == 2 else None
    return checked(VerifiedVersion, VAULT_ID, TEAM, 3, request.param, public, commitment, b"\0" * 32, b"h" * 32,
                           ADMIN.identity_id)


def listed(version: VerifiedVersion, *, author: OwnIdentity = AUTHOR, wrapper: OwnIdentity | None = None,
           item_id: str = ITEM, revision: int = 4, key_version: int | None = None,
           fingerprint: str | None = None) -> dict[str, Any]:
    """A correctly signed entry of the item list."""
    wrapper = wrapper or author
    key_version = version.version if key_version is None else key_version
    nonce = b"n" * 24
    content = crypto.item_content_message(
        VAULT_ID, item_id, "secret", revision, nonce, CIPHERTEXT, fingerprint, author.identity_id)
    wrapped = b"\x02" * (80 if version.format == 1 else 73)
    wrap = formats.format_for(version).wrap_message(
        forge(version, version=key_version), item_id=item_id, revision=revision, wrapped_item_key=wrapped,
        ciphertext_sha256=DIGEST, wrapper_identity_id=wrapper.identity_id)
    return {
        "item_id": item_id, "type": "secret", "revision": revision, "key_version": key_version,
        "author_identity_id": author.identity_id, "wrapper_identity_id": wrapper.identity_id,
        "nonce": b64(nonce), "ciphertext_sha256": b64(DIGEST), "public_fingerprint": fingerprint,
        "content_signature": author.sign(content), "wrapped_item_key": b64(wrapped),
        "wrap_signature": wrapper.sign(wrap), "deleted": False,
    }


def team(*members: Member, **kwargs: Any) -> Signers:
    return Signers(members=members, **kwargs)


ADMIN_MEMBER = Member(ADMIN.public, "admin")
AUTHOR_MEMBER = Member(AUTHOR.public, "member")


def offered(identity: OwnIdentity) -> OfferedIdentity:
    return checked(OfferedIdentity, identity.identity_id, identity.user_id, identity.sig_public_key,
                   identity.enc_public_key)


DEPARTED = team(ADMIN_MEMBER, former=(Former(AUTHOR.public),))
NEVER_PINNED = team(ADMIN_MEMBER, offered=(offered(AUTHOR),))


def judge(item: Any, version: VerifiedVersion, signers: Signers, **kwargs: Any) -> rewrap_rule.Verdict:
    kwargs.setdefault("seen", {})
    kwargs.setdefault("person_present", True)
    (verdict,) = judge_items([item], version, signers, **kwargs)
    return verdict


def stopped(verdict: rewrap_rule.Verdict, outcome: Outcome, reason: str) -> None:
    assert (verdict.outcome, verdict.reason, verdict.rule) == (outcome, reason, None)


def test_the_content_message_is_that_of_the_item_service(version: VerifiedVersion) -> None:
    for fingerprint in (None, "SHA256:abc"):
        entry = listed(version, fingerprint=fingerprint)
        expected = crypto.item_content_message(
            VAULT_ID, ITEM, "secret", 4, b"n" * 24, CIPHERTEXT, fingerprint, AUTHOR.identity_id)
        assert rewrap_rule.content_message(VAULT_ID, rewrap_rule._parse(entry)) == expected


@pytest.mark.parametrize("role", ["member", "admin", "owner"])
def test_an_item_of_a_current_member_passes_the_reading_rule(version: VerifiedVersion, role: str) -> None:
    verdict = judge(listed(version), version, team(ADMIN_MEMBER, Member(AUTHOR.public, role)))
    assert (verdict.outcome, verdict.rule) == (Outcome.REWRAP, Rule.READING)


@pytest.mark.parametrize("role", ["admin", "owner"])
def test_a_managers_wrap_passes_the_reading_rule(version: VerifiedVersion, role: str) -> None:
    signers = team(Member(ADMIN.public, role), former=(Former(AUTHOR.public),))
    verdict = judge(listed(version, wrapper=ADMIN), version, signers, person_present=False)
    assert (verdict.outcome, verdict.rule) == (Outcome.REWRAP, Rule.READING)


@pytest.mark.parametrize("member", [
    Member(AUTHOR.public, "viewer"), Member(AUTHOR.public, "banana"),
    Member(AUTHOR.public, "member", compromised=True), Member(AUTHOR.public, "member", retired=True),
    Member(AUTHOR.public, "member", erased=True),
], ids=["viewer", "unknown-role", "compromised", "retired", "erased"])
def test_who_is_no_current_member_is_asked_about(version: VerifiedVersion, member: Member) -> None:
    verdict = judge(listed(version), version, team(ADMIN_MEMBER, member))
    assert verdict.outcome is Outcome.ASK
    assert verdict.question.author_compromised is member.compromised


def test_a_members_wrap_is_not_the_reading_rule(version: VerifiedVersion) -> None:
    signers = team(Member(ADMIN.public, "member"), former=(Former(AUTHOR.public),))
    assert judge(listed(version, wrapper=ADMIN), version, signers).outcome is Outcome.ASK


def test_a_broken_signature_of_a_current_member_is_refused(version: VerifiedVersion) -> None:
    signers = team(ADMIN_MEMBER, AUTHOR_MEMBER)
    entry = listed(version)
    entry["content_signature"] = entry["wrap_signature"]
    stopped(judge(entry, version, signers), Outcome.REFUSED, "signature")


@pytest.mark.parametrize("field", ["content_signature", "wrap_signature"])
def test_a_departed_authors_item_needs_both_signatures(version: VerifiedVersion, field: str) -> None:
    entry = listed(version)
    entry[field] = b64(b"s" * 64)
    seen = {ITEM: Seen(4, DIGEST, AUTHOR.identity_id)}
    for signers in (DEPARTED, NEVER_PINNED):
        stopped(judge(entry, version, signers, seen=seen), Outcome.REFUSED, "signature")


def test_an_old_key_version_is_refused(version: VerifiedVersion) -> None:
    for signers in (team(ADMIN_MEMBER, AUTHOR_MEMBER), DEPARTED):
        stopped(judge(listed(version, key_version=2), version, signers), Outcome.REFUSED, "key_version")


def test_an_item_seen_before_is_wrapped_without_a_question(version: VerifiedVersion) -> None:
    seen = {ITEM: Seen(4, DIGEST, AUTHOR.identity_id)}
    verdict = judge(listed(version), version, DEPARTED, seen=seen, person_present=False)
    assert (verdict.outcome, verdict.rule) == (Outcome.REWRAP, Rule.SEEN)


def test_seen_before_needs_a_pinned_wrapper(version: VerifiedVersion) -> None:
    seen = {ITEM: Seen(4, DIGEST, AUTHOR.identity_id)}
    assert judge(listed(version), version, NEVER_PINNED, seen=seen).outcome is Outcome.ASK


def test_a_record_of_an_older_revision_counts_as_not_seen(version: VerifiedVersion) -> None:
    seen = {ITEM: Seen(3, DIGEST, AUTHOR.identity_id), OTHER_ITEM: Seen(4, DIGEST, AUTHOR.identity_id)}
    assert judge(listed(version), version, DEPARTED, seen=seen).outcome is Outcome.ASK


@pytest.mark.parametrize("seen, reason", [
    (Seen(4, b"o" * 32, AUTHOR.identity_id), "other_content"),
    (Seen(4, DIGEST, ADMIN.identity_id), "other_author"),
    (Seen(5, DIGEST, AUTHOR.identity_id), "older_revision"),
])
def test_what_contradicts_the_record_is_an_alarm(version: VerifiedVersion, seen: Seen, reason: str) -> None:
    outcome = Outcome.RELOAD if reason == "older_revision" else Outcome.ALARM
    for signers in (team(ADMIN_MEMBER, AUTHOR_MEMBER), DEPARTED):
        stopped(judge(listed(version), version, signers, seen={ITEM: seen}), outcome, reason)


@pytest.mark.parametrize("signers, pinned", [(DEPARTED, True), (NEVER_PINNED, False)])
def test_the_question_shows_the_author(version: VerifiedVersion, signers: Signers, pinned: bool) -> None:
    verdict = judge(listed(version), version, signers)
    assert verdict.outcome is Outcome.ASK
    question = verdict.question
    assert (question.item_id, question.item_type, question.revision) == (ITEM, "secret", 4)
    assert (question.author_identity_id, question.author_user_id) == (AUTHOR.identity_id, 42)
    assert question.author_fingerprint == AUTHOR.fingerprint and question.author_seen_before is pinned


def test_only_a_pinned_author_is_called_seen_before(version: VerifiedVersion) -> None:
    # A record names an id; it does not say whose keys the offered identity holds.
    seen = {OTHER_ITEM: Seen(1, DIGEST, AUTHOR.identity_id)}
    assert not judge(listed(version), version, NEVER_PINNED, seen=seen).question.author_seen_before


def test_a_yes_counts_for_exactly_what_was_shown(version: VerifiedVersion) -> None:
    question = judge(listed(version), version, DEPARTED).question
    answered = judge(listed(version), version, DEPARTED, confirmed=[question])
    assert (answered.outcome, answered.rule) == (Outcome.REWRAP, Rule.CONFIRMED)
    for changed in (listed(version, revision=5), listed(version, item_id=OTHER_ITEM)):
        assert judge(changed, version, DEPARTED, confirmed=[question]).outcome is Outcome.ASK
    for other in (replace(question, ciphertext_sha256=b"o" * 32), replace(question, vault_id=OTHER_ITEM),
                  replace(question, author_fingerprint=b"o" * 32)):
        assert judge(listed(version), version, DEPARTED, confirmed=[other]).outcome is Outcome.ASK


def test_without_a_person_no_answer_counts(version: VerifiedVersion) -> None:
    question = judge(listed(version), version, DEPARTED).question
    for person in (False, None, "yes"):
        verdict = judge(listed(version), version, DEPARTED, confirmed=[question], person_present=person)
        assert verdict.outcome is Outcome.ASK


def test_a_former_member_who_waits_for_approval_is_not_covered(version: VerifiedVersion) -> None:
    signers = replace(DEPARTED, awaiting_approval=frozenset({AUTHOR.user_id}))
    seen = {ITEM: Seen(4, DIGEST, AUTHOR.identity_id)}
    stopped(judge(listed(version), version, signers, seen=seen), Outcome.REFUSED, "approval_needed")


def test_an_unknown_author_or_wrapper_is_refused(version: VerifiedVersion) -> None:
    stopped(judge(listed(version), version, team(ADMIN_MEMBER)), Outcome.REFUSED, "unknown_signer")
    unknown_wrapper = listed(version, wrapper=STRANGER)
    for signers in (DEPARTED, replace(NEVER_PINNED, offered=(offered(AUTHOR), offered(STRANGER)))):
        stopped(judge(unknown_wrapper, version, signers), Outcome.REFUSED, "unknown_signer")


def test_an_offered_key_never_replaces_a_pinned_one(version: VerifiedVersion) -> None:
    forged = OwnIdentity(AUTHOR.identity_id, AUTHOR.user_id, b"\x77" * 32, b"\x78" * 32)
    signers = replace(DEPARTED, offered=(offered(forged),))
    # The wrap is a manager's and good, so only the author's key decides.
    entry = listed(version, author=forged, wrapper=ADMIN)
    stopped(judge(entry, version, replace(signers, members=(Member(ADMIN.public, "member"),))),
            Outcome.REFUSED, "signature")


def test_a_managers_wrap_counts_only_when_it_verifies(version: VerifiedVersion) -> None:
    entry = listed(version, wrapper=ADMIN)
    entry["wrap_signature"] = b64(b"s" * 64)
    stopped(judge(entry, version, DEPARTED), Outcome.REFUSED, "signature")


def test_a_personal_vault_has_one_member(version: VerifiedVersion) -> None:
    mine = forge(version, scope="user:43")
    signers = Signers(members=(AUTHOR_MEMBER,), me=ADMIN.public)
    # A "member" of a personal vault is nobody: only the local identity counts.
    assert judge(listed(mine), mine, signers).outcome is Outcome.ASK
    assert judge(listed(mine, author=ADMIN), mine, signers).rule is Rule.READING
    with pytest.raises(VaultRefused):
        judge(listed(mine), mine, Signers(members=(AUTHOR_MEMBER,)))
    with pytest.raises(VaultRefused):
        judge(listed(mine), mine, Signers(me=AUTHOR.public))


def test_one_bad_item_never_hides_the_others(version: VerifiedVersion) -> None:
    signers = team(ADMIN_MEMBER, AUTHOR_MEMBER)
    good = listed(version, item_id=OTHER_ITEM)
    verdicts = judge_items([{"item_id": "x"}, None, good, good], version, signers, seen={},
                           person_present=True)
    assert [(verdict.item_id, verdict.outcome, verdict.reason) for verdict in verdicts] == [
        ("x", Outcome.REFUSED, "malformed"), (None, Outcome.REFUSED, "malformed"),
        (OTHER_ITEM, Outcome.REWRAP, None), (OTHER_ITEM, Outcome.REFUSED, "malformed"),
    ]


def test_random_damage_never_raises_and_never_passes_unsigned_values(version: VerifiedVersion) -> None:
    rng = random.Random(1915)
    signers = team(ADMIN_MEMBER, AUTHOR_MEMBER)
    wrong = [None, True, 0, -1, 1.5, "", "x", [], {}, 1 << 70, "\udc80", b64(b"z" * 64), b64(b"z")]
    good = listed(version, wrapper=ADMIN, fingerprint="SHA256:abc")
    for _ in range(1500):
        entry = copy.deepcopy(good)
        for name in rng.sample(sorted(entry), rng.choice((1, 2, 3))):
            if rng.random() < 0.2:
                del entry[name]
            else:
                entry[name] = rng.choice(wrong)
        if entry.get("deleted") is True:
            continue
        verdict = judge(entry, version, signers)
        if verdict.outcome is Outcome.REWRAP:
            # Only one of the two signatures may be damaged, or an unsigned field.
            untouched = [name for name in good if name != "deleted" and entry.get(name) != good[name]]
            assert len({"content_signature", "wrap_signature"} & set(untouched)) < 2, untouched


def test_nothing_is_judged_against_an_unchecked_version() -> None:
    for version, signers in ((None, DEPARTED), ({"version": 3}, DEPARTED)):
        with pytest.raises(VaultRefused):
            judge_items([], version, signers, seen={}, person_present=True)


@pytest.mark.parametrize("member", [
    Member(ADMIN.public, "viewer"), Member(ADMIN.public, "admin", compromised=True),
    Member(ADMIN.public, "admin", retired=True), Member(ADMIN.public, "admin", erased=True),
])
def test_nothing_is_written_under_the_key_of_someone_who_left(version: VerifiedVersion, member: Member) -> None:
    for signers in (team(member), team(AUTHOR_MEMBER)):
        assert not may_write_under(version, signers)
        with pytest.raises(VaultRefused) as caught:
            require_current_creator(version, signers)
        assert caught.value.code == "creator_left"
        # Recovery with the vault recovery key is the one way through.
        require_current_creator(version, signers, recovery_grant_to_self=True)
        assert not may_write_under(version, signers, recovery_grant_to_self="no")


def test_an_admin_who_became_a_member_still_counts(version: VerifiedVersion) -> None:
    assert may_write_under(version, team(Member(ADMIN.public, "member")))
    require_current_creator(version, team(ADMIN_MEMBER))


def test_seen_before_holds_for_an_author_nobody_pinned(version: VerifiedVersion) -> None:
    seen = {ITEM: Seen(4, DIGEST, AUTHOR.identity_id)}
    verdict = judge(listed(version, wrapper=ADMIN), version, team(Member(ADMIN.public, "member"),
                    offered=(offered(AUTHOR),)), seen=seen, person_present=False)
    assert (verdict.outcome, verdict.rule) == (Outcome.REWRAP, Rule.SEEN)


@pytest.mark.parametrize("signers", [
    team(ADMIN_MEMBER, former=(Former(AUTHOR.public, compromised=True),)),
    team(ADMIN_MEMBER, Member(AUTHOR.public, "member", compromised=True)),
], ids=["former", "member"])
def test_a_compromised_author_is_shown_as_such_and_never_recorded(
    version: VerifiedVersion, signers: Signers
) -> None:
    assert judge(listed(version), version, signers).question.author_compromised
    for wrapper in (None, ADMIN):
        assert seen_record(listed(version, wrapper=wrapper), version, signers, passed_reading_rule=True) is None
    # What was accepted before the mark still counts, also with nobody there.
    seen = {ITEM: Seen(4, DIGEST, AUTHOR.identity_id)}
    verdict = judge(listed(version), version, signers, seen=seen, person_present=False)
    assert (verdict.outcome, verdict.rule) == (Outcome.REWRAP, Rule.SEEN)


def test_nothing_is_recorded_under_a_compromised_wrapper(version: VerifiedVersion) -> None:
    signers = team(Member(ADMIN.public, "admin", compromised=True), AUTHOR_MEMBER)
    assert seen_record(listed(version, wrapper=ADMIN), version, signers, passed_reading_rule=True) is None


def test_a_record_holds_only_what_was_verified(version: VerifiedVersion) -> None:
    entry = listed(version)
    expected = Seen(4, DIGEST, AUTHOR.identity_id)
    for signers in (team(ADMIN_MEMBER, AUTHOR_MEMBER), DEPARTED):
        record = seen_record(entry, version, signers, passed_reading_rule=True)
        assert replace(record, public_sha256=None) == expected
    # An offered key names nobody: anyone can make one.
    for signers in (NEVER_PINNED, team(ADMIN_MEMBER)):
        unknown = seen_record(entry, version, signers, passed_reading_rule=True)
        assert replace(unknown, public_sha256=None) == Seen(4, DIGEST, None)
    claimed = {**listed(version, wrapper=ADMIN), "author_identity_id": STRANGER.identity_id}
    signers = team(ADMIN_MEMBER, former=(Former(STRANGER.public),))
    record = seen_record(claimed, version, signers, passed_reading_rule=True)
    assert replace(record, public_sha256=None) == Seen(4, DIGEST, None)
    for passed in (False, None, 1):
        assert seen_record(entry, version, DEPARTED, passed_reading_rule=passed) is None
    for broken in ({}, None, {**entry, "deleted": True}):
        assert seen_record(broken, version, DEPARTED, passed_reading_rule=True) is None


def test_a_record_without_an_author_raises_no_alarm_and_vouches_for_nobody(version: VerifiedVersion) -> None:
    seen = {ITEM: Seen(4, DIGEST, None)}
    assert judge(listed(version), version, team(ADMIN_MEMBER, AUTHOR_MEMBER), seen=seen).rule is Rule.READING
    verdict = judge(listed(version), version, NEVER_PINNED, seen=seen)
    assert verdict.outcome is Outcome.ASK and not verdict.question.author_seen_before


def test_a_borrowed_name_is_not_presented_as_confirmed(version: VerifiedVersion) -> None:
    impostor = OwnIdentity(STRANGER.identity_id, ADMIN.user_id, STRANGER.signing_seed,
                           STRANGER.encryption_secret_key)
    signers = team(ADMIN_MEMBER, offered=(offered(impostor),))
    assert judge(listed(version, author=impostor), version, signers).question.identity_here_differs
    assert not judge(listed(version), version, NEVER_PINNED).question.identity_here_differs
    assert not judge(listed(version), version, DEPARTED).question.identity_here_differs


@pytest.mark.parametrize("changes", [
    {"members": (ADMIN_MEMBER, Member(ADMIN.public, "viewer"))},
    {"members": (ADMIN_MEMBER,), "former": (Former(ADMIN.public),)},
    {"offered": (offered(AUTHOR), offered(AUTHOR))},
    {"former": (AUTHOR.public,)}, {"offered": (AUTHOR.public,)}, {"me": offered(AUTHOR)},
])
def test_signers_name_every_identity_once_and_of_the_right_kind(changes: dict) -> None:
    with pytest.raises(VaultRefused):
        Signers(**changes)


@pytest.mark.parametrize("seen", [
    {ITEM: Seen(4, DIGEST.hex(), AUTHOR.identity_id)}, {ITEM: {"revision": 4}},
    {ITEM: Seen("4", DIGEST, None)}, [],
])
def test_a_damaged_record_is_said_to_be_ours(version: VerifiedVersion, seen) -> None:
    with pytest.raises(VaultRefused) as caught:
        judge_items([listed(version)], version, DEPARTED, seen=seen, person_present=True)
    assert caught.value.code == "local_state"


def test_a_deleted_item_has_nothing_to_wrap(version: VerifiedVersion) -> None:
    entries = [{**listed(version, item_id=OTHER_ITEM), "deleted": True}, listed(version)]
    verdicts = judge_items(entries, version, DEPARTED, seen={}, person_present=True)
    assert [verdict.item_id for verdict in verdicts] == [ITEM]


def test_a_yes_for_other_content_does_not_count(version: VerifiedVersion) -> None:
    question = judge(listed(version), version, DEPARTED).question
    assert question.ciphertext_sha256 == DIGEST
    other = replace(question, ciphertext_sha256=b"o" * 32)
    assert judge(listed(version), version, DEPARTED, confirmed=[other]).outcome is Outcome.ASK


@pytest.mark.parametrize("flag, shown", [(True, True), (False, False), (None, None)])
def test_the_question_says_what_is_known_about_a_former_identity(
    version: VerifiedVersion, flag, shown
) -> None:
    signers = team(ADMIN_MEMBER, former=(Former(AUTHOR.public, compromised=flag),))
    assert judge(listed(version), version, signers).question.author_compromised is shown


def test_of_an_identity_that_was_never_pinned_nothing_is_known(version: VerifiedVersion) -> None:
    assert judge(listed(version), version, NEVER_PINNED).question.author_compromised is None


def test_unless_said_nothing_is_known_about_a_former_identity() -> None:
    assert Former(AUTHOR.public).compromised is None


def made_up(entry: dict[str, Any]) -> tuple[dict[str, Any], OwnIdentity]:
    """The same item under an author the service made up, with the true wrap."""
    maker = OwnIdentity("22222222-2222-4222-8222-222222222222", 44, b"\x41" * 32, b"\x42" * 32)  # leak-guard:allow, an invented id
    message = crypto.item_content_message(
        VAULT_ID, entry["item_id"], entry["type"], entry["revision"], b"n" * 24, CIPHERTEXT, None,
        maker.identity_id)
    return {**entry, "author_identity_id": maker.identity_id, "content_signature": maker.sign(message)}, maker


def test_a_made_up_author_leaves_no_false_record_and_no_later_alarm(version: VerifiedVersion) -> None:
    true = listed(version, wrapper=ADMIN)
    false, maker = made_up(true)
    lied_to = team(ADMIN_MEMBER, former=(Former(AUTHOR.public),), offered=(offered(maker),))
    record = seen_record(false, version, lied_to, passed_reading_rule=True)
    assert replace(record, public_sha256=None) == Seen(4, DIGEST, None)
    verdict = judge(true, version, DEPARTED, seen={ITEM: record})
    assert (verdict.outcome, verdict.reason) == (Outcome.REWRAP, None)


def test_a_made_up_author_is_not_presented_as_seen_before(version: VerifiedVersion) -> None:
    first, maker = made_up(listed(version, wrapper=ADMIN))
    signers = team(ADMIN_MEMBER, offered=(offered(maker),))
    record = seen_record(first, version, signers, passed_reading_rule=True)
    # A new item signed and wrapped with the made-up key.
    new = listed(version, author=maker, item_id=OTHER_ITEM)
    verdict = judge(new, version, signers, seen={ITEM: record})
    assert verdict.outcome is Outcome.ASK and not verdict.question.author_seen_before


def test_an_item_recorded_without_its_author_is_still_wrapped_unattended(version: VerifiedVersion) -> None:
    entry = listed(version, wrapper=ADMIN)
    record = seen_record(entry, version, team(ADMIN_MEMBER, offered=(offered(AUTHOR),)),
                         passed_reading_rule=True)
    assert record.author_identity_id is None
    # The admin who wrapped it has left: the record and the pinned wrap carry it.
    left = team(former=(Former(ADMIN.public, compromised=False),), offered=(offered(AUTHOR),))
    verdict = judge(entry, version, left, seen={ITEM: record}, person_present=False)
    assert (verdict.outcome, verdict.rule) == (Outcome.REWRAP, Rule.SEEN)


@pytest.mark.parametrize("record", [
    Seen(3, DIGEST, None), Seen(4, b"x" * 32, None), Seen(3, DIGEST, AUTHOR.identity_id),
])
def test_a_record_vouches_for_exactly_its_revision_and_content(version: VerifiedVersion, record: Seen) -> None:
    left = team(former=(Former(ADMIN.public, compromised=False),), offered=(offered(AUTHOR),))
    verdict = judge(listed(version, wrapper=ADMIN), version, left, seen={ITEM: record}, person_present=False)
    assert verdict.outcome is not Outcome.REWRAP


def test_a_pinned_identity_wins_over_an_offered_one_of_the_same_id(version: VerifiedVersion) -> None:
    other = OwnIdentity(AUTHOR.identity_id, AUTHOR.user_id, STRANGER.signing_seed,
                        STRANGER.encryption_secret_key)
    signers = team(ADMIN_MEMBER, former=(Former(AUTHOR.public),), offered=(offered(other),))
    assert judge(listed(version), version, signers).question.author_fingerprint == AUTHOR.public.fingerprint
    record = seen_record(listed(version), version, signers, passed_reading_rule=True)
    assert record.author_identity_id == AUTHOR.identity_id


def test_one_person_has_one_current_identity() -> None:
    second = OwnIdentity(STRANGER.identity_id, ADMIN.user_id, STRANGER.signing_seed,
                         STRANGER.encryption_secret_key)
    with pytest.raises(VaultRefused) as error:
        team(ADMIN_MEMBER, Member(second.public, "member"))
    assert error.value.code == "unverified"
    assert team(ADMIN_MEMBER, Member(second.public, "member", retired=True))


def test_a_verdict_is_made_by_the_rule_only() -> None:
    with pytest.raises(VaultRefused):
        rewrap_rule.Verdict(ITEM, Outcome.REWRAP)


def test_nothing_says_that_the_local_identity_is_compromised() -> None:
    me = ADMIN.public
    signers = Signers(me=me)
    assert signers.known_compromised(me.identity_id) is False
    assert signers.known_compromised("somebody else") is None


def test_a_record_covers_the_public_parts_the_author_signed(version: VerifiedVersion) -> None:
    signers = team(ADMIN_MEMBER, former=(Former(AUTHOR.public),))
    entry = listed(version, fingerprint="SHA256:first")
    record = seen_record(entry, version, signers, passed_reading_rule=True)
    assert judge(entry, version, signers, seen={ITEM: record}).rule is Rule.SEEN
    # Signed by the same author for the same revision and content.
    other = listed(version, fingerprint="SHA256:other")
    changed = judge(other, version, signers, seen={ITEM: record})
    assert (changed.outcome, changed.reason) == (Outcome.ALARM, "other_public")
    # A record written without them vouches as before.
    before = replace(record, public_sha256=None)
    assert judge(other, version, signers, seen={ITEM: before}).rule is Rule.SEEN


def test_no_item_is_judged_under_a_chain_this_app_cannot_read(version: VerifiedVersion) -> None:
    fields = {name: getattr(version, name) for name in version.__dataclass_fields__ if name != "token"}
    reduced = checked(VerifiedVersion, **{**fields, "update_needed": True})
    with pytest.raises(VaultRefused) as error:
        judge_items([listed(version)], reduced, team(ADMIN_MEMBER), seen={}, person_present=True)
    assert error.value.code == "update_needed"


def test_a_compromised_signing_key_stays_compromised_under_another_id(version: VerifiedVersion) -> None:
    again = OwnIdentity(STRANGER.identity_id, AUTHOR.user_id, AUTHOR.signing_seed,
                        AUTHOR.encryption_secret_key)
    former = (Former(AUTHOR.public, compromised=True),)
    signers = team(ADMIN_MEMBER, Member(again.public, "member"), former=former, offered=(offered(AUTHOR),))
    assert signers.known_compromised(again.identity_id) is True
    assert again.identity_id not in signers.current(version)
    verdict = judge(listed(version, author=again), version, signers)
    assert verdict.outcome is Outcome.ASK and verdict.question.author_compromised is True
    assert seen_record(listed(version, author=again), version, signers, passed_reading_rule=True) is None
    shown = team(ADMIN_MEMBER, former=former, offered=(offered(again),))
    assert shown.known_compromised(again.identity_id) is True


@pytest.mark.parametrize("marks", [
    {"compromised_signing_keys": frozenset({AUTHOR.public.sig_public_key})},
    {"compromised_fingerprints": frozenset({AUTHOR.public.fingerprint})},
], ids=["signing key", "fingerprint"])
def test_a_remembered_mark_reaches_an_identity_that_is_only_offered(marks: dict) -> None:
    signers = team(ADMIN_MEMBER, offered=(offered(AUTHOR),), **marks)
    assert signers.known_compromised(AUTHOR.public.identity_id) is True


@pytest.mark.parametrize("marks", [{}, {"compromised_fingerprints": frozenset()},
                                   {"compromised_signing_keys": frozenset()},
                                   {"compromised_fingerprints": None, "compromised_signing_keys": frozenset()}])
def test_the_remembered_marks_cannot_be_forgotten(marks: dict) -> None:
    with pytest.raises((TypeError, VaultRefused)):
        rewrap_rule.Signers(**marks)


def test_changed_public_parts_stop_an_item_of_a_current_manager_too(version: VerifiedVersion) -> None:
    signers = team(ADMIN_MEMBER, former=(Former(AUTHOR.public),))
    entry = listed(version, fingerprint="SHA256:first")
    record = seen_record(entry, version, signers, passed_reading_rule=True)
    other = listed(version, fingerprint="SHA256:other")
    verdict = judge(other, version, team(ADMIN_MEMBER, AUTHOR_MEMBER), seen={ITEM: record})
    assert (verdict.outcome, verdict.reason) == (Outcome.ALARM, "other_public")
