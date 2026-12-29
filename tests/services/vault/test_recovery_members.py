"""Who gets the new vault key right after a recovery, besides the person who recovered."""
from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from servonaut.services import format2_switch
from servonaut.services.vault import crypto, recovery_use

from test_formats import ALICE, BOB
from test_newer_grants import VAULT
from test_recovery_giver import listed, lost
from test_recovery_use import Loser, Recovery, says_yes

pytestmark = pytest.mark.skipif(not format2_switch.FORMAT2_READY, reason="needs the newer format")


class Approving(Recovery):
    """Takes the signed approval of a member too."""

    async def request_signed(self, method: str, path: str, *, json: Any = None, device: Any = None) -> Any:
        if path.endswith(f"/recipients/{BOB.user_id}/approve"):
            self.sent.append((method, path, json))
            return {}
        return await super().request_signed(method, path, json=json, device=device)


async def with_a_member(path: Path, *, known: bool) -> Loser:
    """Locked out of a vault with one more member, whom this computer *known* before that or not."""
    owner = await lost(path, BOB if known else None, "member" if known else None)
    if not known:
        listed(owner, BOB, "member")
    owner.service.__class__ = Approving
    return owner


def given_the_new_key(owner: Loser) -> list[int]:
    (body,) = [body for method, path, body in owner.service.sent if path.endswith("/rotate")]
    return sorted(grant["recipient_user_id"] for grant in body["grants"])


@pytest.mark.asyncio
@pytest.mark.parametrize("known", [True, False])
@pytest.mark.parametrize("terminal", [True, False])
async def test_a_member_nobody_approves_gets_no_key_and_is_named(tmp_path: Path, known: bool, terminal: bool) -> None:
    owner = await with_a_member(tmp_path, known=known)
    asked: list[Any] = []

    done = await owner.recover(ask=says_yes(asked) if terminal else None)

    assert done["vault_key_changed"] is True, done
    assert given_the_new_key(owner) == [ALICE.user_id]
    (left_out,) = done["rotation"]["skipped"]
    assert (left_out["user_id"], left_out["reason"]) == (BOB.user_id, "waits_for_approval")
    assert [question.kind for question in asked] == (["left_out"] if terminal else [])


@pytest.mark.asyncio
@pytest.mark.parametrize("known", [True, False])
@pytest.mark.parametrize("answer", [True, False])
async def test_a_member_is_asked_about_with_the_safety_number(tmp_path: Path, known: bool, answer: bool) -> None:
    owner = await with_a_member(tmp_path, known=known)
    shown: list[tuple[int, str]] = []

    async def approval(member: Any, safety_number: str, _changed: bool) -> bool:
        shown.append((member["user_id"], safety_number))
        return answer

    async def key_change(ask: Any, typed: dict[str, bytes]) -> Any:
        return await owner.rotation.rotate(VAULT, ask=ask, typed=typed, approval=approval)

    done = await recovery_use.recover(
        owner.rotation, VAULT, owner.paper, ask=says_yes([]), key_change=key_change)

    assert done["vault_key_changed"] is True, done
    assert shown == [(BOB.user_id, crypto.safety_number(BOB.fingerprint))]
    assert given_the_new_key(owner) == sorted([ALICE.user_id, *([BOB.user_id] if answer else [])])
