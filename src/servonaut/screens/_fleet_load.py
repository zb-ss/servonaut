"""What the fleet list reports while the providers answer.

A load cycle starts when the first provider begins fetching and ends when the
last one answers. Each provider moves from loading to done (with its server
count), to incomplete when its fresh answer left servers out, or to
stale/failed when its answer could not be trusted. The tracker
is plain data; :func:`render_load` turns it into the text the screen shows:

* first run (nothing listed yet): a block with one line per provider;
* refresh (a list is already on screen): one line, so the list stays the
  focus, naming the age of the cached rows it replaces.

Once a cycle ends, why a provider could not be read is said by the lasting
note above the list (see ``_fleet_notes``); only what the user cancelled
stays here, on one row.

Providers that are still answering show a spinner; the screen advances
``FleetLoad.frame`` on a timer and asks for a new rendering.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional

from textual.content import Content

from servonaut.i18n import tr, trn
from servonaut.screens._fleet_filter import group_title
from servonaut.services.load_progress import LoadProgress
from servonaut.utils.markup import literal

# Longest failure reason shown; the full text is in the notification.
_REASON_WIDTH = 80


# One turn of the spinner; a half-filled disc keeps the glyph of a quiet
# provider ("◐ Refreshing") recognisable while it turns.
SPINNER_FRAMES = ("◐", "◓", "◑", "◒")


class Phase(enum.Enum):
    LOADING = "loading"
    DONE = "done"
    INCOMPLETE = "incomplete"
    STALE = "stale"
    FAILED = "failed"
    CANCELLED = "cancelled"


@dataclass
class ProviderLoad:
    """One provider's progress in the current cycle."""

    key: str
    phase: Phase = Phase.LOADING
    count: int = 0
    accounts: int = 1
    reason: str = ""
    progress: Optional[LoadProgress] = None


@dataclass
class FleetLoad:
    """Progress of every provider in the current (or last) load cycle."""

    providers: Dict[str, ProviderLoad] = field(default_factory=dict)
    first_run: bool = False
    cached_age: str = ""
    # Whether a provider answered with fresh rows in this cycle.
    delivered: bool = False
    # Which turn of the spinner to draw (see SPINNER_FRAMES).
    frame: int = 0

    @property
    def active(self) -> bool:
        """Whether any provider is still answering."""
        return any(p.phase in _PENDING for p in self.providers.values())

    @property
    def pending(self) -> List[ProviderLoad]:
        """The providers that have not answered yet."""
        return [p for p in self.providers.values() if p.phase in _PENDING]

    @property
    def spinner(self) -> str:
        return SPINNER_FRAMES[self.frame % len(SPINNER_FRAMES)]

    @property
    def problems(self) -> List[ProviderLoad]:
        return [
            p for p in self.providers.values() if p.phase in (Phase.STALE, Phase.FAILED)
        ]

    @property
    def cancelled(self) -> List[ProviderLoad]:
        """The providers the user stopped: their line stays after the cycle."""
        return [p for p in self.providers.values() if p.phase is Phase.CANCELLED]

    def start(self, key: str, *, accounts: int = 1, has_rows: bool, cached_age: str = "") -> None:
        """A provider began fetching. The first one after a quiet period opens a cycle."""
        if not self.active:
            self.providers = {}
            self.delivered = False
            self.first_run = not has_rows
            self.cached_age = cached_age
        self.providers[key] = ProviderLoad(key=key, accounts=max(1, accounts))

    def note_progress(self, key: str, progress: Optional[LoadProgress]) -> bool:
        """Remember where a provider's listing is; True when that changed what shows."""
        load = self.providers.get(key)
        if load is None or load.phase is not Phase.LOADING or load.progress == progress:
            return False
        load.progress = progress
        return True

    def cancel(self, key: str, *, count: int) -> None:
        """The user stopped a provider that had not answered; *count* cached rows stay."""
        load = self.providers.get(key)
        if load is None or load.phase not in _PENDING:
            return
        load.count = count
        load.phase = Phase.CANCELLED

    def drop(self, key: str) -> None:
        """Stop reporting a provider that has nothing to say (no team plan, say)."""
        self.providers.pop(key, None)

    def finish(
        self, key: str, *, count: int, error: str = "", left_out: bool = False,
        read: Optional[bool] = None,
    ) -> None:
        """A provider answered with *count* servers.

        *error* says its answer is cached, or with *left_out* that it is fresh
        but misses servers; the screen says why on the lasting line. *read* says
        whether anything fresh was read, where the two do not already tell.
        """
        load = self.providers.get(key)
        if load is None:
            return
        load.count = count
        load.reason = error
        if left_out:
            load.phase = Phase.INCOMPLETE
        elif not error:
            load.phase = Phase.DONE
        else:
            load.phase = Phase.STALE if count else Phase.FAILED
        if read is None:
            read = left_out or not error
        if read:
            self.delivered = True


_PENDING = (Phase.LOADING,)


def format_ago(seconds: float) -> str:
    """How long ago, in the coarsest unit that reads naturally: ``12 s ago``, ``6 min ago``."""
    seconds = max(0, int(seconds))
    if seconds < 10:
        return tr("just now")
    if seconds < 60:
        return tr("{seconds} s ago", seconds=seconds)
    if seconds < 3600:
        return tr("{minutes} min ago", minutes=seconds // 60)
    return tr("{hours} h ago", hours=seconds // 3600)


def _name(load: ProviderLoad) -> str:
    return group_title(load.key)


def _clip(reason: str, redact: Callable[[str], str]) -> str:
    text = " ".join(redact(reason).split())
    return text if len(text) <= _REASON_WIDTH else text[: _REASON_WIDTH - 1] + "…"


# Said while a provider is answering; the screen turns the key off while the
# user types, where Esc keeps its usual meaning.
STOP_HINT = tr("{key} stop", key="esc")


def _where(load: ProviderLoad) -> str:
    """``account 1 of 2 · us-east-1`` for a provider being read, as far as it is known."""
    progress = load.progress
    parts: List[str] = []
    if progress is not None and progress.accounts > 1:
        parts.append(tr(
            "account {account} of {total}",
            account=progress.account, total=progress.accounts,
        ))
    elif load.accounts > 1:
        parts.append(trn("{count} account", "{count} accounts", count=load.accounts))
    if progress is not None and progress.region:
        parts.append(progress.region)
    return "".join(f" · {part}" for part in parts)


def _line(load: ProviderLoad, redact: Callable[[str], str], spinner: str = "◐") -> Content:
    """One provider's line of the first-run block."""
    name = _name(load)
    if load.phase is Phase.DONE:
        done = trn(
            "{name} · {count} server", "{name} · {count} servers", count=load.count, name=name,
        )
        return Content.assemble(literal("✓", "$text-success"), " ", literal(done))
    if load.phase is Phase.INCOMPLETE:
        incomplete = tr("{name} · incomplete", name=name)
        return Content.assemble(literal("⚠", "$text-warning"), " ", literal(incomplete))
    if load.phase is Phase.LOADING:
        return Content.assemble(literal(spinner, "$text-accent"), f" {name}{_where(load)}")
    if load.phase is Phase.CANCELLED:
        return _cancelled_line(load, name)
    reason = _clip(load.reason, redact)
    if load.phase is Phase.STALE:
        glyph, problem = "⚠", tr("{name} · stale: {reason}", name=name, reason=reason)
    else:
        glyph, problem = "✗", tr("{name} · failed: {reason}", name=name, reason=reason)
    return Content.assemble(literal(glyph, "$text-error"), " ", literal(problem))


def _cancelled_line(load: ProviderLoad, name: str) -> Content:
    if load.count:
        stale = trn(
            "{name} · stale: cancelled, showing {count} server from the cache",
            "{name} · stale: cancelled, showing {count} servers from the cache",
            count=load.count, name=name,
        )
        return Content.assemble(literal("⚠", "$text-warning"), " ", literal(stale))
    cancelled = tr("{name} · cancelled", name=name)
    return Content.assemble(literal("○", "$text-muted"), " ", literal(cancelled))


def _cancelled_row(loads: List[ProviderLoad]) -> Content:
    """What the user cancelled, on one row."""
    stale = [load for load in loads if load.count]
    empty = [load for load in loads if not load.count]
    parts = []
    if stale:
        count = sum(load.count for load in stale)
        names = ", ".join(_name(load) for load in stale)
        parts.append(_cancelled_line(ProviderLoad(key="", count=count), names))
    if empty:
        names = ", ".join(_name(load) for load in empty)
        parts.append(_cancelled_line(ProviderLoad(key=""), names))
    return Content("  ").join(parts)


def _marked(load: ProviderLoad) -> str:
    """A provider's name followed by where it stands, for the one-line summary."""
    name = _name(load)
    if load.phase is Phase.DONE:
        return f"{name} ✓"
    if load.phase is Phase.LOADING:
        return f"{name} …"
    if load.phase is Phase.FAILED:
        return tr("{name} failed", name=name)
    if load.phase is Phase.INCOMPLETE:
        return tr("{name} incomplete", name=name)
    return tr("{name} stale", name=name)


def _pill(tracker: FleetLoad, redact: Callable[[str], str]) -> Content:
    """The one-line refresh summary: ``◐ Refreshing · AWS ✓ · OVH …``."""
    parts = " · ".join(_marked(p) for p in tracker.providers.values())
    if tracker.active:
        summary = tr("{spinner} Refreshing · {providers}", spinner=tracker.spinner, providers=parts)
    else:
        summary = tr("Refreshed · {providers}", providers=parts)
    pill = literal(summary, "$text-accent" if tracker.active else "")
    pieces: List[Content | str] = [pill]
    if tracker.active and tracker.cached_age:
        # TRANSLATORS: {age} is a complete phrase such as "just now" or "5 min ago".
        cached = tr("cached {age}", age=tracker.cached_age)
        pieces += ["  ", literal(cached, "dim")]
    if tracker.active:
        pieces += ["  ", literal(STOP_HINT, "dim")]
    if tracker.cancelled:
        pieces += ["\n", _cancelled_row(tracker.cancelled)]
    return Content.assemble(*pieces)


def _block(tracker: FleetLoad, redact: Callable[[str], str]) -> Content:
    count = len(tracker.providers)
    heading = trn(
        "Loading servers from {count} provider…", "Loading servers from {count} providers…",
        count=count,
    )
    pieces: List[Content | str] = [
        literal(heading, "bold"), "  ",
        literal(STOP_HINT, "dim"),
    ]
    for load in tracker.providers.values():
        pieces += ["\n", _line(load, redact, tracker.spinner)]
    return Content.assemble(*pieces)


def render_load(
    tracker: FleetLoad, redact: Optional[Callable[[str], str]] = None,
) -> Optional[Content]:
    """The load report to show, or None when there is nothing to say.

    *redact* maps provider-supplied text (failure reasons) to what the screen
    may show; it is applied before the text is placed, and the text is never
    read as markup.
    """
    redact = redact or (lambda text: text)
    if not tracker.providers:
        return None
    if tracker.active:
        return _block(tracker, redact) if tracker.first_run else _pill(tracker, redact)
    if tracker.cancelled:
        return _cancelled_row(tracker.cancelled)
    return None
