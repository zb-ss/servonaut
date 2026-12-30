"""The facts the server list shows about a server, each under one fixed name.

The table's columns and the details of the selected server take their names
and labels from :data:`FLEET_FIELDS`. A name never changes and is never shown
or translated; only the label is. The values are texts to show and to copy,
not the stored ones: filters and rules read the row itself.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Optional

from servonaut.i18n import tr, trc
from servonaut.providers.descriptors import project_of, title_for
from servonaut.providers.rows import ssh_hints
from servonaut.utils.instance_resolver import display_name, is_contract_row

Row = Mapping[str, Any]


@dataclass(frozen=True)
class FieldSpec:
    """One fact: its fixed name, what it is called and where it comes from.

    ``read`` returns ``None`` or ``""`` for a server without the fact. The
    one-line form under the table uses the short label where there is one.
    """

    id: str
    label: str
    read: Callable[[Row], Any]
    short_label: str = ""


def _stored(key: str) -> Callable[[Row], Any]:
    """Read the value a row carries under *key*, as it is."""
    return lambda row: row.get(key)


def _is_shared(row: Row) -> bool:
    return row.get("is_shared") is True


def _team(row: Row) -> Any:
    return (row.get("team_name") or row.get("team_slug")) if _is_shared(row) else None


def _state(row: Row) -> Any:
    # The screens package imports the server table, so the import waits.
    from servonaut.screens._fleet_filter import state_label

    return state_label(row)


def _provider(row: Row) -> Any:
    from servonaut.screens._fleet_filter import provider_label

    if _is_shared(row):
        return provider_label(row)
    return title_for(row) if is_contract_row(row) else row.get("provider")


def _hostname(row: Row) -> Any:
    # Only a registered provider's row: other rows keep their own list.
    return ssh_hints(row).hostname


def _of_several_accounts(key: str) -> Callable[[Row], Any]:
    """Read *key* only when the server's provider has more than one account."""
    return lambda row: (
        row.get(key) if row.get("account_qualified") and row.get("account") else None
    )


# The facts people copy most come first; the details list keeps this order.
FLEET_FIELDS: tuple[FieldSpec, ...] = (
    FieldSpec("name", tr("Name"), display_name),
    FieldSpec("public_ip", tr("Public IP"), _stored("public_ip"), trc("short field label", "IP")),
    FieldSpec("private_ip", tr("Private IP"), _stored("private_ip"), trc("short field label", "Priv")),
    FieldSpec("hostname", tr("Hostname"), _hostname, trc("short field label", "Host")),
    FieldSpec("project", tr("Project"), project_of, trc("short field label", "Proj")),
    FieldSpec("region", tr("Region"), _stored("region")),
    FieldSpec("type", tr("Type"), _stored("type")),
    FieldSpec("id", tr("ID"), _stored("id")),
    FieldSpec("key_name", trc("table column: SSH key", "Key"), _stored("key_name")),
    FieldSpec("state", tr("State"), _state),
    FieldSpec("provider", tr("Provider"), _provider, trc("short field label", "Prov")),
    FieldSpec("team", tr("Team"), _team),
    FieldSpec("team_login", tr("Team login"), _stored("login_user"), trc("short field label", "Login")),
    FieldSpec("username", tr("Username"), _stored("username"), trc("short field label", "User")),
    FieldSpec("port", tr("Port"), _stored("port")),
    FieldSpec("group", tr("Group"), _stored("group")),
    FieldSpec("account", tr("Account"), _of_several_accounts("account"), trc("short field label", "Acct")),
    FieldSpec(
        "account_id", tr("Account ID"), _of_several_accounts("account_id"), trc("short field label", "Acct ID"),
    ),
)

_BY_ID = {spec.id: spec for spec in FLEET_FIELDS}


def field_label(field_id: str) -> str:
    """The label of the fact named *field_id*."""
    return _BY_ID[field_id].label


def instance_values(row: Optional[Row]) -> dict[str, str]:
    """The texts to show for *row* by the fact's name; a fact it does not have is left out."""
    if not row:
        return {}
    values = ((spec.id, spec.read(row)) for spec in FLEET_FIELDS)
    return {name: str(value) for name, value in values if value not in (None, "")}
