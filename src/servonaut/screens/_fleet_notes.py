"""The lasting notes the server list shows: what each one says and where it leads."""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional, Sequence

from servonaut.connectors import registration
from servonaut.connectors.hand_added import Pair, dismissed_key, find_pairs
from servonaut.i18n import tr, trn
from servonaut.providers.descriptors import descriptor_for, registered, title_for
from servonaut.screens._demo_resolve import real_fleet_rows
from servonaut.services.accounts.fleet import (
    KEPT,
    LEFT_OUT,
    PARTIAL,
    UNAVAILABLE,
    UNREAD,
    ListingGap,
)
from servonaut.utils.lasting_notes import (
    INCOMPLETE,
    LISTED_TWICE,
    STOPPED,
    LastingNote,
    NoteTarget,
)
from servonaut.widgets.sidebar import Sidebar, is_nav_route_visible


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
    """A note for every provider whose list is incomplete or was not refreshed.

    A stopped connector has none: its own note says why nothing new is listed.
    """
    stopped = {note.source for note in stopped_notes(app)}
    providers = (*_BUILT_IN, *(descriptor.id for descriptor in registered()))
    notes = (
        provider_note(app, provider, shown.get(provider, 0))
        for provider in providers if provider not in stopped
    )
    return [note for note in notes if note is not None]


# What keeps a connector from being started: the version was withdrawn, or its
# files changed or are gone. In the order they are said when several apply.
_STOPPED_CODES = (
    "connector_blocked", "connector_not_listed", "record_outdated", "manifest_unreadable",
)


def _connectors_target(app: Any) -> Optional[NoteTarget]:
    """The Connectors page, while the navigation offers it."""
    if not is_nav_route_visible(app, "nav_connectors"):
        return None
    return NoteTarget(
        tr("Open Connectors"),
        lambda app: app.post_message(Sidebar.NavigationRequested("nav_connectors")),
        in_line=True,
    )


def _stopped_texts(code: str, title: str) -> tuple[str, str]:
    """The row and the whole sentence for a connector stopped for *code*."""
    kept = tr("Its servers stay in your list as they were last seen.")
    if code == "connector_blocked":
        short = tr("{provider} stopped: this version was blocked.", provider=title)
        rest = kept
    elif code == "connector_not_listed":
        short = tr(
            "{provider} stopped: this version isn't on the list of connectors any more.",
            provider=title,
        )
        rest = kept
    elif code == "record_outdated":
        short = tr("{provider} stopped: its files have changed.", provider=title)
        rest = tr("Servonaut doesn't start it until you've added it again.")
    else:
        short = tr("{provider} stopped: its files are missing.", provider=title)
        rest = tr("Servonaut can't start it until they're back.")
    return short, f"{short} {rest}"


def stopped_notes(app: Any) -> List[LastingNote]:
    """A note for every connector the last sync found stopped.

    Reads what the sync found; nothing is checked again here. A connector the
    person switched off says nothing.
    """
    manager = getattr(app, "config_manager", None)
    if manager is None:
        return []
    off = {item.family for item in manager.get().connectors.providers if not item.enabled}
    found: Dict[str, Any] = {}
    for problem in registration.problems():
        if problem.code not in _STOPPED_CODES or problem.family in off:
            continue
        known = found.get(problem.family)
        if known is None or _STOPPED_CODES.index(problem.code) < _STOPPED_CODES.index(known.code):
            found[problem.family] = problem
    target = _connectors_target(app) if found else None
    notes = []
    for family, problem in found.items():
        title = title_for(family) if descriptor_for(family) is not None else problem.title
        short, full = _stopped_texts(problem.code, _one_line(title))
        notes.append(LastingNote(
            source=family, kind=STOPPED, short=short, full=full, target=target,
        ))
    return notes


def sync_stopped(app: Any) -> None:
    """Make the notes of stopped connectors match what the last sync found.

    Only the notes put here are taken away again: another source may have one
    of the same kind.
    """
    notes = {note.source: note for note in stopped_notes(app)}
    for source in getattr(app, "stopped_note_sources", set()) - set(notes):
        app.lasting_notes.discard(source, STOPPED)
    for note in notes.values():
        app.lasting_notes.put(note)
        # Named once: why it lists nothing new is what this line says.
        app.lasting_notes.discard(note.source, INCOMPLETE)
    app.stopped_note_sources = set(notes)


def open_listed_twice(app: Any) -> None:
    from servonaut.screens.listed_twice import ListedTwiceScreen

    app.push_screen(ListedTwiceScreen())


def listed_pairs(app: Any) -> List[Pair]:
    """The hand-added servers a connector lists too, as the real records say."""
    manager = getattr(app, "config_manager", None)
    if manager is None:
        return []
    real = real_fleet_rows(app) if getattr(app, "demo_mode", False) else None
    rows = real or app.instances
    return find_pairs(rows, rows, manager.get().connectors)


def pair_key(pair: Pair) -> str:
    return dismissed_key(pair.name, pair.family, pair.server_id)


def sync_listed_twice(app: Any) -> None:
    """Bring the app's notes in step after the rows or a choice changed."""
    notes = getattr(app, "lasting_notes", None)
    if notes is not None:
        notes.replace_kind(LISTED_TWICE, listed_twice_notes(app))
    app.listed_twice_generation = getattr(app, "listed_twice_generation", 0) + 1


def listed_twice_notes(app: Any) -> List[LastingNote]:
    """One note per connector that lists servers also added by hand.

    Pairs the person has closed the review of without deciding stay quiet until
    there is a new one.
    """
    waved = getattr(app, "listed_twice_waved", None) or set()
    names: Dict[str, set] = {}
    fresh = set()
    for pair in listed_pairs(app):
        names.setdefault(pair.family, set()).add(pair.name)
        if pair_key(pair) not in waved:
            fresh.add(pair.family)
    notes = []
    for family, found in names.items():
        if family not in fresh:
            continue
        sentence = trn(
            "{count} server you added by hand is also listed by {provider}.",
            "{count} servers you added by hand are also listed by {provider}.",
            count=len(found), provider=title_for(family),
        )
        notes.append(LastingNote(
            source=family, kind=LISTED_TWICE, short=sentence, full=sentence,
            target=NoteTarget(tr("Review"), open_listed_twice, in_line=True),
        ))
    return notes
