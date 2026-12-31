"""Keep a recovery key this computer cannot check: by typing its printed key.

The typed key makes the public keys of the listed record, so it proves the
record without a request and without anybody's word.  Nothing of it is kept:
the run remembers the digest of the public keys only.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
from typing import Any

from .chain import VaultRefused, VerifiedChain
from .crypto import VaultCryptoError
from .formats import FORMAT_TWO, TWO, recovery_keys_digest
from .key_change_questions import KeyChangeAnswer, KeyChangeQuestion, answer_of
from .recovery_key_v2 import RecoveryRefused, typed_key

_NOT_THAT_KEY = "That is not the printed key of this recovery key."
_TRIES = 3


async def digest_if_typed(
    ask: KeyChangeAnswer, chain: VerifiedChain, record: Mapping[str, Any], shown: KeyChangeQuestion,
) -> bytes | bool | None:
    """The digest of *record*'s public keys once its printed key was typed.

    ``False``: remove it.  ``None``: nothing was decided.
    """
    for _attempt in range(_TRIES):
        answer = await answer_of(ask, shown)
        if not isinstance(answer, str):
            return False if answer is False else None
        try:
            key = TWO.proved_recovery_key(
                record, version=chain.head, secret=typed_key(answer, vault_format=FORMAT_TWO), owner=None)
        except RecoveryRefused as exc:  # another kind of key, or not a complete one
            said = str(exc)
        except (VaultRefused, VaultCryptoError):
            said = _NOT_THAT_KEY
        else:
            return recovery_keys_digest(key.public_key, key.proof_public_key)
        shown = replace(shown, lines=(*shown.lines, said))
    return None
