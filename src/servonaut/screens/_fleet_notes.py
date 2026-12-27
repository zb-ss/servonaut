"""The lasting notes the server list shows: what each one says and where it leads."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence

from servonaut.connectors import registration
from servonaut.connectors.hand_added import Pair, dismissed_key, find_pairs
from servonaut.i18n import tr, trn
from servonaut.providers.descriptors import descriptor_for, registered, title_for
from servonaut.screens._demo_resolve import real_fleet_rows
from servonaut.services.accounts.fleet import ListingGap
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
