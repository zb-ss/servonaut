"""The facts the server page shows about a server, each under one fixed name.

A fact that means the same as one of the server list has the same name (see
:mod:`servonaut.widgets.fleet_fields`). The rows read here are the displayed
ones, and every value is drawn literally: it comes from a provider or from
the user's server list, so a name like ``web-[b]1`` shows as typed.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Optional, Union

from textual.content import Content

from servonaut.i18n import tr, trc
from servonaut.providers import descriptor_for
from servonaut.providers.descriptors import project_of
from servonaut.providers.rows import ssh_hints
from servonaut.screens._demo_resolve import connection_instance
from servonaut.screens._fleet_filter import provider_label
from servonaut.utils.instance_resolver import is_aws_row, is_contract_row
from servonaut.utils.markup import literal, message_content

Row = Mapping[str, Any]


@dataclass(frozen=True)
class Fact:
    """One fact as shown: its fixed name, what it is called and its value.

    ``brief`` keeps it on the short card although it is not one of the first two.
    """

    id: str
    label: str
    value: Union[str, Content]
    brief: bool = False


@dataclass(frozen=True)
class _Source:
    """What the entries of a table read from."""

    row: Row
    hostname: str = ""
    reverse_dns: str = ""


@dataclass(frozen=True)
class _Entry:
    """A fact of one kind of server. ``read`` returns ``""`` to leave it out.

    ``label`` may be a function of the row, where providers call a thing differently.
    """

    id: str
    label: Union[str, Callable[[Row], str]]
    read: Callable[[_Source], Any]
    brief: bool = False


@dataclass(frozen=True)
class Route:
    """How SSH reaches the server."""

    path: Content
    target: str
    via_bastion: bool = False


def _value(key: str, default: Callable[[], str]) -> Callable[[_Source], str]:
    """Read what the row carries under *key*, or the stand-in text."""
    return lambda source: str(source.row.get(key) or default())


def _dash() -> str:
    return "-"


def _not_available() -> str:
    return tr("N/A")


def _unknown() -> str:
    return tr("unknown")


def _ovh_kind(row: Row) -> str:
    kind = row.get("provider_type")
    return str(kind).upper() if kind else tr("UNKNOWN")


def _custom_provider(row: Row) -> str:
    return str(row.get("provider") or trc("server kind", "custom"))


_TYPE = _Entry("type", tr("Type"), _value("type", _dash))
_PRIVATE_IP = _Entry("private_ip", tr("Private IP"), _value("private_ip", _not_available))
_HOST = _Entry("public_ip", tr("Host"), _value("public_ip", _not_available))
_PUBLIC_IP = _Entry("public_ip", tr("Public IP"), _value("public_ip", _not_available))
_PORT = _Entry("port", tr("Port"), _value("port", lambda: "22"))
_ID = _Entry("id", tr("ID"), _value("id", _unknown))

# Per kind of server: the identity facts, then the connection facts.
_KINDS: dict[str, tuple[tuple[_Entry, ...], tuple[_Entry, ...]]] = {
    "shared": (
        (_Entry("team", tr("Team"), _value("team_name", _dash)),),
        (_HOST, _PORT, _Entry("team_login", tr("Team login"), _value("login_user", _dash))),
    ),
    "ovh": (
        (
            _ID,
            _Entry("type", tr("Type"), lambda s: f"{_ovh_kind(s.row)} — {s.row.get('type') or '-'}"),
            _Entry("region", tr("Region"), _value("region", _dash)),
            _Entry("os", tr("OS"), _value("os", _dash)),
            _Entry("ram", tr("RAM"), lambda s: tr("{size} GB", size=str(s.row.get("ram_gb") or "-"))),
        ),
        (_PUBLIC_IP, _Entry("reverse_dns", tr("Reverse DNS"), lambda s: s.reverse_dns), _PRIVATE_IP),
    ),
    "custom": (
        (
            _ID,
            _Entry("provider", tr("Provider"), lambda s: _custom_provider(s.row)),
            _Entry("group", tr("Group"), _value("group", _dash)),
        ),
        (_HOST, _PORT, _Entry("username", tr("Username"), _value("username", lambda: "root"))),
    ),
    "other": (
        (
            _Entry("id", tr("Instance ID"), _value("id", _unknown)),
            _Entry("project", tr("Project"), lambda s: project_of(s.row)),
            _TYPE,
            _Entry("region", tr("Region"), _value("region", _unknown)),
        ),
        (_PUBLIC_IP, _PRIVATE_IP, _Entry("hostname", tr("Hostname"), lambda s: s.hostname)),
    ),
}


def server_kind(row: Row) -> str:
    """Which table of facts describes *row*."""
    if row.get("is_shared") is True:
        return "shared"
    if row.get("is_ovh"):
        return "ovh"
    return "custom" if row.get("is_custom") else "other"


def _read(entries: Sequence[_Entry], source: _Source) -> list[Fact]:
    facts = []
    for entry in entries:
        value = entry.read(source)
        if value in (None, ""):
            continue
        label = entry.label(source.row) if callable(entry.label) else entry.label
        facts.append(Fact(entry.id, label, str(value), entry.brief))
    return facts


def identity_facts(row: Row) -> list[Fact]:
    """What the server is."""
    return _read(_KINDS[server_kind(row)][0], _Source(row))


def credential_fact(label: str) -> Fact:
    """Where the SSH credential comes from."""
    return Fact("credential_source", tr("SSH credential:"), label)


def connection_facts(
    row: Row, *, route: Route, credential: str, hostname: str = "", reverse_dns: str = "",
) -> list[Fact]:
    """Where the server is and how SSH reaches it: addresses, route, target, credential."""
    addresses = _read(_KINDS[server_kind(row)][1], _Source(row, hostname, reverse_dns))
    return [
        *addresses,
        Fact("route", "", route.path),
        Fact("target", tr("Target"), route.target),
        credential_fact(credential),
    ]


def account_fact(row: Row) -> Optional[Fact]:
    """The account, for a provider that has more than one."""
    if not row.get("account_qualified"):
        return None
    return Fact("account", tr("Account"), str(row.get("account") or "-"))


def contract_hostname(row: Row) -> str:
    """The host name a registered provider's row carries; other rows keep their own list."""
    return (ssh_hints(row).hostname or "") if is_contract_row(row) else ""


def connection_route(app: Any, row: Row, hostname: str) -> Route:
    """How SSH reaches *row*; only the connection profile is resolved on the real record."""
    path = Content.styled(tr("Direct connection"), "dim")
    via_bastion = False
    target = str(row.get("public_ip") or _not_available())
    if not any(row.get(key) for key in ("is_shared", "is_custom", "is_ovh")):
        profile = app.connection_service.resolve_profile(connection_instance(app, row))
        if profile and profile.bastion_host:
            bastion = str(profile.bastion_host)
            if app.demo_mode and app.redaction_service:
                bastion = app.redaction_service.redact_host(bastion)
            path = message_content(tr("[dim]via[/dim] {bastion}", bastion="${bastion}"), bastion=bastion)
            via_bastion = True
            target = str(row.get("private_ip") or _not_available())
    if hostname:
        # A server without an address is reached by its host name.
        profile = app.connection_service.resolve_profile(connection_instance(app, row))
        target = app.connection_service.get_target_host(row, profile)
    return Route(path, target, via_bastion)


def heading_words(row: Row) -> tuple[str, list[str]]:
    """The provider and the few facts the page's heading names."""
    kind = server_kind(row)
    if kind == "shared":
        provider = provider_label(row)
        team = str(row.get("team_name") or "")
        # The provider label ("Team <name>") usually names the team already.
        return provider, [team] if team and team not in provider else []
    if kind == "ovh":
        return "OVH", [f"{_ovh_kind(row)} {row.get('type') or '-'}", str(row.get("region") or "-")]
    if kind == "custom":
        return _custom_provider(row), [str(row.get("group") or "-")]
    provider = str(row.get("provider") or ("AWS" if is_aws_row(row) else tr("Unknown")))
    if is_contract_row(row):
        provider = descriptor_for(row).title
    return provider, [str(row.get("type") or "-"), str(row.get("region") or _unknown())]


def state_stand_in(row: Row) -> Optional[str]:
    """What the heading says instead of a state, for a server that has none to show."""
    kind = server_kind(row)
    if kind == "shared":
        return tr("N/A (shared by the team)")
    return tr("N/A (custom server)") if kind == "custom" else None


def fact_line(fact: Fact) -> Content:
    """``Label: value``, the value never read as markup."""
    shown = literal(fact.value) if isinstance(fact.value, str) else fact.value
    return Content.assemble(Content.styled(f"{fact.label}:", "dim"), " ", shown)


def credential_line(fact: Fact) -> Content:
    """The credential's line; its label carries its own colon."""
    return Content.assemble(Content.styled(fact.label, "dim"), " ", literal(str(fact.value)))


def _card_text(title: str, lines: Sequence[Content], short: bool) -> Content:
    gap = "\n" if short else "\n\n"
    return Content.assemble(Content.styled(title, "bold"), gap, Content("\n").join(lines))


def identity_card(facts: Sequence[Fact], *, short: bool) -> Content:
    """The identity card's text; the short form keeps two facts and the brief ones."""
    if short:
        facts = [*facts[:2], *(fact for fact in facts[2:] if fact.brief)]
    return _card_text(tr("Identity"), [fact_line(fact) for fact in facts], short)


def network_card(facts: Sequence[Fact], *, short: bool) -> Content:
    """The connection card's text; the short form is the target and the credential."""
    by_name = {fact.id: fact for fact in facts}
    route, target = by_name["route"], by_name["target"]
    credential = credential_line(by_name["credential_source"])
    if short:
        first = Content.assemble(fact_line(target), Content.styled(" · ", "dim"), route.value)
        lines = [first, credential]
    else:
        addresses = [
            fact_line(fact) for fact in facts
            if fact.id not in ("route", "target", "credential_source")
        ]
        lines = [*addresses, Content(""), route.value, fact_line(target), credential]
    return _card_text(tr("Network · SSH"), lines, short)
