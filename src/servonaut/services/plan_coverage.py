"""Which plan a person owns and which teams cover them on top of it.

The entitlements payload keeps ``plan`` as the single-precedence plan and
adds ``own_plan`` (what the person pays for or was granted), the teams that
cover them, and a flag saying their own subscription adds nothing. Every
field is optional: an older payload, or a malformed one, reads as "no
coverage" so nothing changes for it.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Optional, Tuple

from servonaut.services.plan_labels import SITE_URL, plan_label

BILLING_URL = f"{SITE_URL}/account/billing"

REDUNDANT_OFFER_TEXT = (
    "Your team covers everything in Solo. "
    "You can cancel Solo at the end of this billing period."
)
OPEN_BILLING_LABEL = "Open billing"

_PLANS = frozenset({"free", "solo", "teams"})
_PLAN_SOURCES = frozenset({"override", "subscription", "free"})


@dataclass(frozen=True)
class CoverageTeam:
    """One team that covers the person."""

    slug: str
    name: str
    plan: str = "teams"


@dataclass(frozen=True)
class PlanCoverage:
    """Own plan plus team coverage, parsed from an entitlements payload."""

    own_plan: Optional[str] = None
    own_plan_source: Optional[str] = None
    covered_by_team: Optional[CoverageTeam] = None
    coverage_teams: Tuple[CoverageTeam, ...] = field(default_factory=tuple)
    own_subscription_redundant: bool = False

    @classmethod
    def from_entitlements(cls, ents: object) -> "PlanCoverage":
        if not isinstance(ents, dict):
            return cls()
        teams = _parse_teams(ents.get("coverage_teams"))
        covered_by = _parse_team(ents.get("covered_by_team"))
        return cls(
            own_plan=_parse_choice(ents.get("own_plan"), _PLANS),
            own_plan_source=_parse_choice(ents.get("own_plan_source"), _PLAN_SOURCES),
            covered_by_team=covered_by,
            coverage_teams=teams,
            # Only a real True counts: "false" or 1 from a bad payload must not
            # show a cancel offer.
            own_subscription_redundant=ents.get("own_subscription_redundant") is True,
        )

    def team_names(self) -> Tuple[str, ...]:
        """Names of the covering teams, oldest first."""
        teams = self.coverage_teams or (
            (self.covered_by_team,) if self.covered_by_team else ()
        )
        return tuple(team.name for team in teams)

    def plan_line(
        self,
        fallback_plan: object = "free",
        *,
        redact: Optional[Callable[[str], str]] = None,
    ) -> str:
        """``Solo, plus Teams through Ops`` as plain text (no markup).

        *fallback_plan* is used when the payload has no ``own_plan``.
        *redact* maps a team name to its demo-mode stand-in.
        """
        own = plan_label(self.own_plan or fallback_plan)
        names = self.team_names()
        if not names:
            return own
        shown = [
            _single_line(redact(name) if redact else name) for name in names
        ]
        return f"{own}, plus Teams through {_join(shown)}"


def _parse_choice(value: object, allowed: frozenset) -> Optional[str]:
    if isinstance(value, str) and value.lower() in allowed:
        return value.lower()
    return None


def _parse_team(raw: object) -> Optional[CoverageTeam]:
    if not isinstance(raw, dict):
        return None
    slug = raw.get("slug")
    name = raw.get("name")
    if not isinstance(name, str) or not name.strip():
        name = slug if isinstance(slug, str) else None
    if not name:
        return None
    plan = raw.get("plan")
    return CoverageTeam(
        slug=slug if isinstance(slug, str) else "",
        name=name,
        plan=plan if isinstance(plan, str) else "teams",
    )


def _parse_teams(raw: object) -> Tuple[CoverageTeam, ...]:
    if not isinstance(raw, list):
        return ()
    return tuple(t for t in (_parse_team(item) for item in raw) if t is not None)


def _single_line(text: str) -> str:
    """Team names are user-chosen: keep one line, drop control characters."""
    return " ".join(
        "".join(ch if ch.isprintable() else " " for ch in text).split()
    )


def _join(names: list) -> str:
    if len(names) <= 1:
        return "".join(names)
    return ", ".join(names[:-1]) + f" and {names[-1]}"

