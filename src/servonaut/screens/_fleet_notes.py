"""What the server list says about a list that is incomplete."""

from __future__ import annotations

from typing import Any, List, Optional, Sequence

from servonaut.i18n import tr, trn
from servonaut.providers.descriptors import registered, title_for
from servonaut.services.accounts.fleet import ListingGap
from servonaut.utils.lasting_notes import INCOMPLETE, LastingNote, NoteTarget


def settings_target(provider: str) -> Optional[NoteTarget]:
    """The Settings page of *provider*, when it has one."""
    from servonaut.screens.settings.registry import PANELS

    spec = next((spec for spec in PANELS if spec.id == provider), None)
    if spec is None:
        return None
    return NoteTarget(
        tr("Open {page} settings", page=spec.title),
        lambda app: app.open_settings_screen(provider),
    )


def _one_line(text: str) -> str:
    return " ".join(text.split())


def _where(gap: ListingGap) -> str:
    """The account and project of *gap*, as far as they are known."""
    return ", ".join(part for part in (_one_line(gap.account), _one_line(gap.scope)) if part)


def _single(title: str, gap: ListingGap) -> tuple[str, str]:
    where, reason = _where(gap), _one_line(gap.reason)
    if not where:
        return (
            tr("{provider} · incomplete: {reason}", provider=title, reason=reason),
            tr("The {provider} server list is incomplete. {reason}", provider=title, reason=reason),
        )
    return (
        tr("{provider} · incomplete ({where}): {reason}", provider=title, where=where, reason=reason),
        tr(
            "The {provider} server list is incomplete ({where}). {reason}",
            provider=title, where=where, reason=reason,
        ),
    )


def _several(title: str, gaps: Sequence[ListingGap], accounts: int) -> tuple[str, str]:
    """One row that counts, and every problem on its own line for Details."""
    affected = {gap.account for gap in gaps if gap.account}
    if len(affected) > 1:
        short = trn(
            "{provider} · incomplete: {count} of {total} accounts could not be fully read",
            "{provider} · incomplete: {count} of {total} accounts could not be fully read",
            count=len(affected), provider=title, total=max(accounts, len(affected)),
        )
    else:
        short = trn(
            "{provider} · incomplete: {count} problem", "{provider} · incomplete: {count} problems",
            count=len(gaps), provider=title,
        )
    lines = [tr("The {provider} server list is incomplete.", provider=title)]
    lines += [
        f"• {_where(gap)}: {_one_line(gap.reason)}" if _where(gap) else f"• {_one_line(gap.reason)}"
        for gap in gaps
    ]
    return short, "\n".join(lines)


def incomplete_note(provider: str, gaps: Sequence[ListingGap], accounts: int = 1) -> LastingNote:
    """*provider*'s list is missing servers, for *gaps*, which name accounts and projects."""
    title = title_for(provider)
    short, full = _single(title, gaps[0]) if len(gaps) == 1 else _several(title, gaps, accounts)
    return LastingNote(
        source=provider,
        kind=INCOMPLETE,
        short=short,
        full=full,
        target=settings_target(provider),
        demo_short=tr("{provider} · incomplete (details hidden in demo mode)", provider=title),
        demo_full=tr(
            "The {provider} server list is incomplete. Details are hidden in demo mode.",
            provider=title,
        ),
    )


def current_gaps(inventory: Any) -> List[ListingGap]:
    """What *inventory*'s list is missing now, without asking the provider.

    What its last refresh left out, or, before any refresh, what its fresh
    saved list left out.
    """
    if inventory is None:
        return []
    if getattr(inventory, "left_out", False) is True:
        gaps = inventory.gaps
    else:
        read = getattr(inventory, "saved_gaps", None)
        gaps = read() if callable(read) else []
    return gaps if isinstance(gaps, list) else []


def inventory_note(provider: str, inventory: Any) -> Optional[LastingNote]:
    """The note for *provider*'s list, or None while nothing is missing."""
    gaps = current_gaps(inventory)
    if not gaps:
        return None
    return incomplete_note(provider, gaps, len(getattr(inventory, "bindings", ()) or ()) or 1)


def current_notes(app: Any) -> list[LastingNote]:
    """A note for every registered provider whose list is incomplete."""
    notes = (
        inventory_note(descriptor.id, app.provider_inventory(descriptor.id))
        for descriptor in registered()
    )
    return [note for note in notes if note is not None]
