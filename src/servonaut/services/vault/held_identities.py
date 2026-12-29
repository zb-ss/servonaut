"""Identities a vault read has seen and not stored yet.

A read takes in who is listed before it knows whether the vault is accepted.
What it would remember about them is held here: the read sees it, and it is
stored in one write when the vault was accepted, together with its head and
what the read settles.  A read that stops leaves all of that as it was.
"""
from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Any

from . import crypto
from .chain import VaultRefused

Change = Callable[[dict[str, Any]], None]


@dataclass
class _Held:
    state: Any
    changes: list[Change]
    # False: only looked at again, and what is written meanwhile goes to the store.
    keeping: bool
    # Stored in the same write and never shown: the head and what it settles.
    accepted: list[Change] = field(default_factory=list)
    # A task started meanwhile has a copy of the context and may outlive the ``with``.
    over: bool = False


_HELD: ContextVar[_Held | None] = ContextVar("held_identities", default=None)


class HeldIdentities:
    """For a state with ``load`` and ``update``.

    Its ``load`` passes the stored document through :meth:`_with_held`, and its
    ``update`` runs inside :meth:`_stored_only`.
    """

    @contextmanager
    def holding_identities(self) -> Iterator[list[Change]]:
        """Hold what :meth:`update_identities` is given until it is stored."""
        changes: list[Change] = []
        with self._while_held(_Held(self, changes, keeping=True)):
            yield changes

    @contextmanager
    def seeing_identities(self, changes: list[Change]) -> Iterator[None]:
        """Show what a stopped read held, without storing any of it."""
        with self._while_held(_Held(self, changes, keeping=False)):
            yield

    @contextmanager
    def _while_held(self, held: _Held) -> Iterator[None]:
        token = _HELD.set(held)
        try:
            yield
        finally:
            held.over = True
            _HELD.reset(token)

    @contextmanager
    def _stored_only(self) -> Iterator[None]:
        """Read what is stored and nothing that is held."""
        token = _HELD.set(None)
        try:
            yield
        finally:
            _HELD.reset(token)

    def update_identities(self, change: Change) -> None:
        """``update`` for what is remembered about other people's identities."""
        held = self._held()
        if held is None or not held.keeping:
            self.update(change)
            return
        change(self.load())  # refuses now what it would refuse when stored
        held.changes.append(change)

    def update_once_accepted(self, change: Change) -> None:
        """``update`` for what only an accepted vault may leave behind: its head and what that settles."""
        held = self._held()
        if held is None or not held.keeping:
            self.update(change)
            return
        change(self.load())  # refuses now what it would refuse when stored
        held.accepted.append(change)

    def store_held_identities(self) -> None:
        """Store all that is held, in one write, checked against what is stored by then.

        A change that no longer applies raises, and then nothing is stored.
        What comes after this goes to the store at once.
        """
        held = self._held()
        if held is None or not held.keeping:
            return
        changes = [*held.changes, *held.accepted]

        def store(state: dict[str, Any]) -> None:
            for change in changes:
                change(state)

        if changes:
            self.update(store)
        held.changes.clear()
        held.accepted.clear()
        held.keeping = False

    def _held(self) -> _Held | None:
        held = _HELD.get()
        return held if held is not None and not held.over and held.state is self else None

    def _with_held(self, document: dict[str, Any]) -> dict[str, Any]:
        """*document* as it would be with what is held."""
        held = self._held()
        for change in held.changes if held is not None else ():
            try:
                change(document)
            except (VaultRefused, crypto.VaultCryptoError):
                continue  # another writer stored something else: the stored value counts
        return document
