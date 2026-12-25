"""Quick filters of the fleet list: server state and provider.

The two filters are independent single-select choices that combine with AND
(and with the search text). ``ALL`` in either group means "no filter".
Everything here is plain data and functions, so it can be tested without a
screen.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Callable, Collection, Dict, Iterable, List, Optional, Tuple

from servonaut.i18n import tr, trc
from servonaut.providers.descriptors import descriptor_for, registered, title_for
from servonaut.screens._demo_resolve import row_source
from servonaut.services.shared_servers import SHARED_STATE, is_shared_row

ALL = "all"

# State filter values, in the order the chips and the ``f`` key go through.
STATE_RUNNING = "running"
STATE_STOPPED = "stopped"
STATE_OTHER = "other"
STATES = (STATE_RUNNING, STATE_STOPPED, STATE_OTHER)
STATE_LABELS: Dict[str, str] = {
    STATE_RUNNING: tr("Running"),
    STATE_STOPPED: tr("Stopped"),
    STATE_OTHER: tr("Other"),
}

# Built-in provider filter values, in the order the chips and the ``p`` key go
# through; registered providers follow them (see :func:`provider_choices`).
PROVIDERS = ("aws", "ovh", "hetzner", "hetzner-robot", "custom", "shared")
PROVIDER_LABELS: Dict[str, str] = {provider: title_for(provider) for provider in PROVIDERS}


def provider_choices(
    has_accounts: Optional[Callable[[str], bool]] = None,
) -> Tuple[str, ...]:
    """:data:`PROVIDERS` followed by the registered providers.

    *has_accounts* leaves out a registered provider that cannot have rows.
    """
    added = (descriptor.id for descriptor in registered())
    return (*PROVIDERS, *(f for f in added if has_accounts is None or has_accounts(f)))


def group_title(provider: str) -> str:
    """The name of a provider group; the app's own groups are translated."""
    if provider == "custom":
        return trc("custom server", "Custom")
    if provider == "shared":
        return tr("Team")
    if descriptor_for(provider) is None:
        return tr("Unknown")
    return title_for(provider)


def row_state(row: dict) -> str:
    """The state group of a row: running, stopped, or other (pending, unknown, ...)."""
    state = str(row.get("state") or "").strip().lower()
    return state if state in (STATE_RUNNING, STATE_STOPPED) else STATE_OTHER


def state_label(row: dict) -> str:
    """What the State column shows: the provider's own word, or that a team shares the server."""
    state = str(row.get("state") or "")
    if state == SHARED_STATE and is_shared_row(row):
        return trc("fleet row mark", "shared")
    return state


def row_provider(row: dict) -> str:
    """The provider group of a row (a custom server counts as custom, whatever its label)."""
    return row_source(row)


def _team_label(row: dict) -> str:
    """The label of a team server: its own one, unless that only says which team it is from."""
    team = str(row.get("team_name") or "").strip()
    label = str(row.get("provider") or "").strip()
    if label not in ("", "Team", f"Team {team}"):
        return label
    return tr("Team {team}", team=team) if team else tr("Team")


def provider_label(row: dict) -> str:
    """What the Provider column shows: a provider by name, otherwise the row's own label.

    A custom or team server keeps the label its owner gave it ("Custom" or
    "Team" when it has none), as does a server of an unrecognised provider
    ("Unknown" when it has none).
    """
    if is_shared_row(row):
        return _team_label(row)
    group = row_provider(row)
    if group in ("aws", "ovh", "hetzner", "hetzner-robot"):
        return PROVIDER_LABELS[group]
    descriptor = descriptor_for(group)
    if descriptor is not None and not descriptor.legacy:
        return descriptor.title
    return str(row.get("provider") or "").strip() or group_title(group)


@dataclass(frozen=True)
class FleetFilter:
    """Which servers the fleet list shows: one state and one provider, or all."""

    state: str = ALL
    provider: str = ALL

    @property
    def is_active(self) -> bool:
        return self.state != ALL or self.provider != ALL

    def matches(self, row: dict, shared_ids: Collection[int] = ()) -> bool:
        """Whether *row* passes both filters."""
        return self.passes_state(row) and self.passes_provider(row, shared_ids=shared_ids)

    def passes_state(self, row: dict) -> bool:
        return self.state == ALL or row_state(row) == self.state

    def passes_provider(self, row: dict, shared_ids: Collection[int] = ()) -> bool:
        if self.provider == ALL:
            return True
        if self.provider == "shared" and id(row) in shared_ids:
            return True
        return row_provider(row) == self.provider

    def with_state(self, state: str) -> "FleetFilter":
        return replace(self, state=state if state in STATES else ALL)

    def with_provider(self, provider: str) -> "FleetFilter":
        return replace(self, provider=provider if provider in provider_choices() else ALL)

    def describe(self) -> List[str]:
        """The active filters as words, state first ("Running", "AWS")."""
        parts: List[str] = []
        if self.state != ALL:
            parts.append(STATE_LABELS.get(self.state, self.state))
        if self.provider != ALL:
            parts.append(group_title(self.provider))
        return parts


@dataclass(frozen=True)
class FleetFacets:
    """How many servers each chip would show, for the rows the search lets through.

    Each group is counted with the other group's filter applied, so a chip's
    number is what selecting it gives. ``total`` ignores both filters.
    """

    total: int
    states: Dict[str, int]
    providers: Dict[str, int]


def facets(rows: Iterable[dict], active: FleetFilter, *, shared_ids: Collection[int] = ()) -> FleetFacets:
    """Count *rows* (already narrowed by the search) per state and per provider."""
    rows = list(rows)
    states = {state: 0 for state in STATES}
    providers = {provider: 0 for provider in provider_choices()}
    for row in rows:
        if active.passes_provider(row, shared_ids=shared_ids):
            states[row_state(row)] += 1
        if active.passes_state(row):
            prov = row_provider(row)
            # An unrecognised provider has no chip, so it has no key yet.
            providers[prov] = providers.get(prov, 0) + 1
            if prov != "shared" and id(row) in shared_ids:
                providers["shared"] += 1
    return FleetFacets(total=len(rows), states=states, providers=providers)


def next_choice(
    current: str, choices: Iterable[str], present: Callable[[str], bool],
) -> str:
    """The choice after *current* in ``ALL`` -> *choices* -> ``ALL``, skipping absent ones.

    A choice counts as absent when nothing in the fleet would match it, so
    the key never lands on a chip that is not shown. The current choice is
    always kept reachable so a filter can still be left.
    """
    order = [ALL, *choices]
    start = order.index(current) if current in order else 0
    for step in range(1, len(order) + 1):
        candidate = order[(start + step) % len(order)]
        if candidate == ALL or present(candidate):
            return candidate
    return ALL


def summary(
    shown: int, total: int, active: FleetFilter, query: Optional[str] = None, *, hint: bool = True,
) -> str:
    """"Showing 9 of 12 · filters: Running · AWS · f cycle state filter · p cycle provider".

    Fixed words and counts, never server text. *query* only says that a search
    is narrowing the list; its text is already visible in the search box.
    Without *hint* the key reminder is left off, for a line with no room for it.
    """
    filters = active.describe()
    if query:
        filters = [*filters, trc("active filter", "search")]
    if filters:
        named = trc("between items of a list", ", ").join(filters)
        listed = tr("filters: {filters}", filters=named)
    else:
        listed = tr("filters: none")
    parts = [tr("Showing {shown} of {total}", shown=shown, total=total), listed]
    if hint:
        parts += [
            tr("{key} cycle state filter", key="f"),
            tr("{key} cycle provider", key="p"),
        ]
    return " · ".join(parts)
