"""Remediation parameters a person picks from the values the offer lists.

An offer declares its ``params``. One with an ``enum`` that the findings
client can send is shown as a choice; the picked value goes to both the
signed preview and the run.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, Optional, Tuple

from servonaut.i18n import tr

#: Parameters the user picks a value for and the findings client can send.
CHOOSABLE_PARAMS = frozenset({"rate"})

#: Unit shown beside a choice when the offer does not word one itself, per
#: (action, parameter). The rate limit's preview states its command in
#: "req/5min".
_UNITS: Dict[Tuple[str, str], str] = {
    ("rate_limit", "rate"): tr("requests per 5 min"),
}


@dataclass(frozen=True)
class ParamChoiceSpec:
    """One parameter to show as a choice. All strings are the service's."""

    name: str
    label: str
    values: Tuple[str, ...]
    default: str
    unit: str


def _text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _scalar(value: Any) -> str:
    """*value* as sent to the service, or ``""`` when it is not a usable one."""
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value)
    return _text(value)


def choice_spec(action: str, param: Dict[str, Any]) -> Optional[ParamChoiceSpec]:
    """The choice for *param* of an *action* offer, or ``None`` if there is none."""
    name = param.get("name")
    enum = param.get("enum")
    if name not in CHOOSABLE_PARAMS or not isinstance(enum, list):
        return None
    values = tuple(dict.fromkeys(filter(None, map(_scalar, enum))))
    if not values:
        return None
    default = _scalar(param.get("default"))
    if default not in values:
        default = values[len(values) // 2]
    return ParamChoiceSpec(
        name=name,
        label=_text(param.get("label")) or name.capitalize(),
        values=values,
        default=default,
        unit=(
            _text(param.get("unit"))
            or _text(param.get("description"))
            or _UNITS.get((action, name), "")
        ),
    )
