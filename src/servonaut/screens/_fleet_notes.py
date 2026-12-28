"""What the server list says about a list that is incomplete or not refreshed."""

from __future__ import annotations

from typing import Any, List, Mapping, Optional, Sequence

from servonaut.i18n import tr, trn
from servonaut.providers.descriptors import registered, title_for
from servonaut.services.accounts.fleet import (
    KEPT,
    LEFT_OUT,
    PARTIAL,
    UNAVAILABLE,
    UNREAD,
    ListingGap,
)
from servonaut.utils.lasting_notes import INCOMPLETE, LastingNote, NoteTarget


def settings_target(provider: str) -> Optional[NoteTarget]:
    """The Settings page of *provider*, when it has one."""
    from servonaut.screens.settings.registry import PANELS

    # The Robot accounts are set up on the Hetzner page.
    panel = "hetzner" if provider == "hetzner-robot" else provider
    spec = next((spec for spec in PANELS if spec.id == panel), None)
    if spec is None:
        return None
    return NoteTarget(
        tr("Open {page} settings", page=spec.title),
        lambda app: app.open_settings_screen(panel),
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


def _demo_short(title: str, state: str) -> str:
    """The line in demo mode: what happened to the list, without why or whose account."""
    if state == PARTIAL:
        return tr("{provider} · incomplete (details hidden in demo mode)", provider=title)
    if state == UNREAD:
        return tr("{provider} · could not be listed (details hidden in demo mode)", provider=title)
    return tr("{provider} · not refreshed (details hidden in demo mode)", provider=title)


def _demo_full(title: str, state: str) -> str:
    if state == PARTIAL:
        return tr(
            "The {provider} server list is incomplete. Details are hidden in demo mode.",
            provider=title,
        )
    return tr(
        "The {provider} server list could not be refreshed. Details are hidden in demo mode.",
        provider=title,
    )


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
        demo_short=_demo_short(title, PARTIAL),
        demo_full=_demo_full(title, PARTIAL),
    )


# The providers that list servers from an account, before the registered ones.
_BUILT_IN = ("aws", "ovh", "hetzner", "hetzner-robot")


def _state(gaps: Sequence[ListingGap], read: bool) -> str:
    """What the problems add up to: the word the line leads with.

    *read* says that another account answered, so the provider was listed.
    """
    kinds = {gap.kind for gap in gaps}
    if KEPT in kinds:
        return KEPT
    return UNREAD if kinds <= {UNREAD, UNAVAILABLE} and not read else PARTIAL


def _short_one(title: str, gap: ListingGap, state: str) -> str:
    where, reason = _where(gap), _one_line(gap.reason)
    values = {"provider": title, "where": where, "reason": reason}
    if gap.kind == UNAVAILABLE:
        if where:
            return tr("{provider} · not available ({where}): {reason}", **values)
        return tr("{provider} · not available: {reason}", provider=title, reason=reason)
    if state == KEPT:
        if where:
            return tr("{provider} · not refreshed ({where}): {reason}", **values)
        return tr("{provider} · not refreshed: {reason}", provider=title, reason=reason)
    if state == UNREAD:
        if where:
            return tr("{provider} · could not be listed ({where}): {reason}", **values)
        return tr("{provider} · could not be listed: {reason}", provider=title, reason=reason)
    if where:
        return tr("{provider} · incomplete ({where}): {reason}", **values)
    return tr("{provider} · incomplete: {reason}", provider=title, reason=reason)


def _short_several(title: str, gaps: Sequence[ListingGap], accounts: int, state: str) -> str:
    affected = {gap.account for gap in gaps if gap.account}
    if len(affected) > 1:
        total = max(accounts, len(affected))
        values = {"count": len(affected), "provider": title, "total": total}
        if state == KEPT:
            return trn(
                "{provider} · not refreshed: {count} of {total} accounts could not be fully read",
                "{provider} · not refreshed: {count} of {total} accounts could not be fully read",
                **values,
            )
        if state == UNREAD:
            return trn(
                "{provider} · could not be listed: {count} of {total} accounts failed",
                "{provider} · could not be listed: {count} of {total} accounts failed",
                **values,
            )
        return trn(
            "{provider} · incomplete: {count} of {total} accounts could not be fully read",
            "{provider} · incomplete: {count} of {total} accounts could not be fully read",
            **values,
        )
    if state == KEPT:
        return trn(
            "{provider} · not refreshed: {count} problem",
            "{provider} · not refreshed: {count} problems",
            count=len(gaps), provider=title,
        )
    if state == UNREAD:
        return trn(
            "{provider} · could not be listed: {count} problem",
            "{provider} · could not be listed: {count} problems",
            count=len(gaps), provider=title,
        )
    return trn(
        "{provider} · incomplete: {count} problem", "{provider} · incomplete: {count} problems",
        count=len(gaps), provider=title,
    )


def _consequence(kind: str) -> str:
    """What a problem did to the servers, as a sentence of its own."""
    if kind == KEPT:
        return tr("Its servers are shown as they were last seen.")
    if kind in (UNREAD, UNAVAILABLE):
        return tr("None of its servers are listed.")
    if kind == LEFT_OUT:
        return tr("What could not be read is left out of the list.")
    return tr("The list may be incomplete.")


def _with_consequence(gap: ListingGap) -> str:
    """One line of Details: whose problem, why, and what it did to the servers."""
    reason = _one_line(gap.reason).rstrip(".")
    if gap.kind == UNAVAILABLE:
        reason = tr("not available: {reason}", reason=reason)
    where = _where(gap)
    problem = f"{where}: {reason}" if where else reason
    if gap.kind == KEPT:
        return tr("{problem}; its servers are shown as they were last seen", problem=problem)
    if gap.kind in (UNREAD, UNAVAILABLE):
        return tr("{problem}; none of its servers are listed", problem=problem)
    if gap.kind == LEFT_OUT:
        return tr("{problem}; left out of the list", problem=problem)
    return tr("{problem}; the list may be incomplete", problem=problem)


def _full(title: str, gaps: Sequence[ListingGap], state: str) -> str:
    if state == PARTIAL:
        heading = tr("The {provider} server list is incomplete.", provider=title)
    else:
        heading = tr("The {provider} server list could not be refreshed.", provider=title)
    if len(gaps) > 1:
        return "\n".join([heading, *(f"• {_with_consequence(gap)}" for gap in gaps)])
    gap = gaps[0]
    reason, where = _one_line(gap.reason), _where(gap)
    if gap.kind == UNAVAILABLE:
        reason = tr("not available: {reason}", reason=reason)
    problem = f"{where}: {reason}" if where else reason
    return "\n".join([heading, problem, _consequence(gap.kind)])


def failed_note(
    provider: str, gaps: Sequence[ListingGap], accounts: int = 1, *, read: bool = False,
) -> LastingNote:
    """*provider* could not be refreshed, or not listed at all, for *gaps*."""
    title = title_for(provider)
    state = _state(gaps, read)
    short = (
        _short_one(title, gaps[0], state) if len(gaps) == 1
        else _short_several(title, gaps, accounts, state)
    )
    return LastingNote(
        source=provider,
        kind=INCOMPLETE,
        short=short,
        full=_full(title, gaps, state),
        target=settings_target(provider),
        demo_short=_demo_short(title, state),
        demo_full=_demo_full(title, state),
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


def _failed_gaps(inventory: Any, shown: int) -> List[ListingGap]:
    """What the last refresh could not read, or nothing after one that read all."""
    error = getattr(inventory, "last_fetch_error", None)
    if getattr(inventory, "left_out", False) is True or not isinstance(error, str) or not error:
        return []
    gaps = getattr(inventory, "problems", None)
    if not isinstance(gaps, list) or not gaps:
        return [ListingGap("", "", error, KEPT if shown else UNREAD)]
    # Servers listed before stay on screen when every account raised.
    unread = all(gap.kind == UNREAD for gap in gaps)
    if unread and shown and getattr(inventory, "read_anything", False) is not True:
        return [gap._replace(kind=KEPT) for gap in gaps]
    return gaps


def _accounts_of(inventory: Any) -> int:
    return len(getattr(inventory, "bindings", ()) or ()) or 1


def inventory_note(provider: str, inventory: Any, shown: int = 0) -> Optional[LastingNote]:
    """The note for *provider*'s list, or None while nothing is wrong with it.

    *shown* is how many of its servers the screen lists.
    """
    failed = _failed_gaps(inventory, shown)
    if failed:
        read = getattr(inventory, "read_anything", False) is True
        return failed_note(provider, failed, _accounts_of(inventory), read=read)
    gaps = current_gaps(inventory)
    if not gaps:
        return None
    return incomplete_note(provider, gaps, _accounts_of(inventory))


def _unavailable_note(app: Any, provider: str) -> Optional[LastingNote]:
    """The note for a provider whose accounts all cannot connect."""
    registry = getattr(app, "accounts", None)
    if registry is None:
        return None
    refs = list(registry.configured_accounts(provider))
    gaps = [
        ListingGap(ref.label if len(refs) > 1 else "", "", reason, UNAVAILABLE)
        for ref in refs
        if isinstance(reason := registry.unavailable_reason(ref), str) and reason
    ]
    return failed_note(provider, gaps, len(refs)) if gaps else None


def provider_note(app: Any, provider: str, shown: int = 0) -> Optional[LastingNote]:
    """The note for *provider* now, or None."""
    inventory = app.provider_inventory(provider)
    if inventory is None:
        return _unavailable_note(app, provider)
    return inventory_note(provider, inventory, shown)


def current_notes(app: Any, shown: Mapping[str, int]) -> list[LastingNote]:
    """A note for every provider whose list is incomplete or was not refreshed."""
    providers = (*_BUILT_IN, *(descriptor.id for descriptor in registered()))
    notes = (provider_note(app, provider, shown.get(provider, 0)) for provider in providers)
    return [note for note in notes if note is not None]
