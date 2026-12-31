"""Whatever the list says by then: a recovery key is removed only under the public keys the person decided about."""
from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from servonaut.services.api_client import APIError
from servonaut.services.vault.errors import VaultUserError
from servonaut.services.vault.recovery_key_admin import remove_key
from servonaut.services.vault.recovery_key_v2 import listed_digests

from tests.services.vault.fake_state import no_reset
from test_newer_rotation import VAULT
from test_recovery_setup import Maker

#: Of the reads after the answer: the one that is the first to list another key under the id.
SWAPS = range(1, 9)


class Swapped(Maker):
    """The service lists another key under the id of ``key`` from the *swap_at*-th read after the answer on."""

    def __init__(self, path: Path, swap_at: int, *, gone_first: bool, answer_lost: bool) -> None:
        super().__init__(path)
        self.key = self.recovery_key("old sheet", proven=False)
        first = self.keys()[0]
        self.list_another_under(self.key)
        other = {**self.keys()[0], "grant_proof": None}
        self.service.answer["escrow"] = [first]
        self.answered = False
        self.decided: set[bytes] = set()
        self.removed: list[set[bytes]] = []
        send, reads = self.service.request_signed, []

        async def request(method: str, path: str, **kwargs: Any) -> Any:
            if self.answered and method == "GET" and path.rstrip("/").endswith(VAULT):
                reads.append(path)
                rest = [row for row in self.keys() if row["escrow_id"] != self.key]
                if gone_first and len(reads) == swap_at - 1:
                    self.service.answer["escrow"] = rest
                if len(reads) == swap_at:
                    self.service.answer["escrow"] = [*rest, other]
            if method == "DELETE" and path.endswith(self.key):
                self.removed.append(self.listed_now())
                if answer_lost and len(self.removed) == 1:
                    raise APIError(status=500, code="server_error", message="oops")
            return await send(method, path, **kwargs)

        self.service.request_signed = request

    def listed_now(self) -> set[bytes]:
        return {digest for escrow_id, digest in listed_digests(self.keys()).items() if escrow_id == self.key}

    def turn_down(self, question: Any) -> bool:
        if question.recovery is not None:  # else it is about a key that was not listed for a while
            self.decided.add(question.recovery.keys_digest)
        self.answered = True
        return False

    def say_remove(self, *_shown: Any) -> bool:
        self.decided |= self.listed_now()
        self.answered = True
        return True


async def change_the_vault_key(maker: Swapped) -> None:
    await maker.rotation.rotate(VAULT, ask=maker.turn_down)


async def remove_it_by_name(maker: Swapped) -> None:
    await remove_key(maker.client, VAULT, maker.key, confirm=maker.say_remove, reset_waits=no_reset)


async def make_another(maker: Swapped) -> None:
    await maker.make("new sheet", ask=maker.turn_down)


@pytest.mark.asyncio
@pytest.mark.parametrize("answer_lost", [False, True], ids=["answered", "no answer to the removal"])
@pytest.mark.parametrize("gone_first", [False, True], ids=["swapped", "gone, then another"])
@pytest.mark.parametrize("first_step", [change_the_vault_key, remove_it_by_name, make_another])
async def test_a_removal_is_only_for_the_keys_that_were_decided_about(
    tmp_path: Path, first_step: Any, gone_first: bool, answer_lost: bool,
) -> None:
    removals = 0
    for swap_at in SWAPS:
        (folder := tmp_path / str(swap_at)).mkdir()
        maker = Swapped(folder, swap_at, gone_first=gone_first, answer_lost=answer_lost)
        for step in (first_step, first_step, change_the_vault_key, change_the_vault_key):
            try:
                await step(maker)
            except VaultUserError:
                pass  # a run may stop; what counts is what was removed
        for listed in maker.removed:
            assert listed <= maker.decided, f"another key from read {swap_at} on was removed unasked"
        removals += len(maker.removed)
    assert removals >= len(SWAPS)
