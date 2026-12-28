"""The account form of a connector, built from what its manifest asks for.

:func:`check` turns the typed values into an account or names the first field
that is wrong. A stored secret is never put back into a field: an empty secret
field keeps what is saved.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field, replace
from typing import AbstractSet, Any, Dict, List, Mapping, Optional, Sequence, Set
from urllib.parse import urlsplit

from textual.containers import Container, Vertical
from textual.widget import Widget
from textual.widgets import Button, Input, Select, Static, Switch

from servonaut.config.schema import ConnectorAccount
from servonaut.connectors.limits import HostLimits
from servonaut.connectors.manifest import Manifest, Setting
from servonaut.i18n import tr
from servonaut.screens.settings.forms import setting_row
from servonaut.utils.markup import literal

_VARIABLE_RE = re.compile(r"\$[A-Za-z_][A-Za-z0-9_]*")
_FILE_PREFIX = "file:"
_REQUIRED_MARK = "*"


@dataclass(frozen=True)
class Problem:
    """Why the form can't be used; *key* is None for the label."""

    key: Optional[str]
    message: str


@dataclass(frozen=True)
class Checked:
    """What the form holds, as an account, or the first thing wrong with it."""

    account: Optional[ConnectorAccount]
    problem: Optional[Problem] = None
    warnings: tuple = ()


# ---------------------------------------------------------------------------
# Checks, one per kind
# ---------------------------------------------------------------------------


class _Wrong(Exception):
    """A value that can't be saved; the sentence says why."""


def is_unencrypted(address: str) -> bool:
    return address.strip().lower().startswith("http://")


def unencrypted_warning(label: str) -> str:
    return tr("Not encrypted: {field} starts with http://.", field=label)


def _readable_file(path: str) -> bool:
    return os.path.isfile(path) and os.access(path, os.R_OK)


def _one_line(value: str, setting: Setting, limits: HostLimits) -> str:
    if len(value) > limits.setting_value_max_chars:
        raise _Wrong(tr("{field} is too long.", field=setting.label))
    if any(char in value for char in "\0\r\n"):
        raise _Wrong(tr("{field} has to be one line of text.", field=setting.label))
    return value


def _url(value: str, setting: Setting, limits: HostLimits) -> str:
    wrong = _Wrong(tr(
        "{field} has to be an address like https://api.example.com.", field=setting.label,
    ))
    _one_line(value, setting, limits)
    try:
        parts = urlsplit(value)
        parts.port  # noqa: B018 - raises for a port that is no number
    except ValueError:
        raise wrong from None
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        raise wrong
    if any(char.isspace() for char in value) or parts.query or parts.fragment:
        raise wrong
    if "@" in parts.netloc:
        raise _Wrong(tr(
            "{field} can't hold a user name or password. Use the fields for those.",
            field=setting.label,
        ))
    return value


def _list(value: str, setting: Setting, limits: HostLimits) -> List[str]:
    items = [item.strip() for item in value.split(",") if item.strip()]
    if len(items) > limits.setting_list_max_items:
        raise _Wrong(tr("{field} has too many items.", field=setting.label))
    return [_one_line(item, setting, limits) for item in items]


def _file(value: str, setting: Setting, limits: HostLimits) -> str:
    _one_line(value, setting, limits)
    path = os.path.expanduser(value)
    if not os.path.isabs(path):
        raise _Wrong(tr("{field} has to be a full path, such as ~/certs/ca.pem.",
                        field=setting.label))
    if not _readable_file(path):
        raise _Wrong(tr("{field}: there is no file at that path that can be read.",
                        field=setting.label))
    return value


def _secret(value: str, setting: Setting, warnings: List[str]) -> str:
    if "\0" in value:
        raise _Wrong(tr("{field} holds a character that can't be used.", field=setting.label))
    if value.startswith(_FILE_PREFIX):
        path = os.path.expanduser(value[len(_FILE_PREFIX):])
        if not os.path.isabs(path) or not _readable_file(path):
            raise _Wrong(tr("{field}: there is no file at that path that can be read.",
                            field=setting.label))
    elif _VARIABLE_RE.fullmatch(value) and value[1:] not in os.environ:
        warnings.append(tr(
            "{field}: the variable {name} isn't set here.", field=setting.label, name=value,
        ))
    return value


def _checked_value(
    setting: Setting, raw: Any, stored: Any, limits: HostLimits, warnings: List[str],
) -> Any:
    """The value to save; None or empty when the account is to have none."""
    if setting.kind == "bool":
        return bool(raw)
    value = str(raw).strip()
    if setting.kind == "secret":
        # Typed text is kept as it is: a secret may end in a space.
        value = str(raw) if value else ""
        if not value:
            value = stored or ""
            if not value and setting.required:
                raise _Wrong(tr("{field} is needed.", field=setting.label))
            return value
        return _secret(value, setting, warnings)
    if not value:
        if setting.required:
            raise _Wrong(tr("{field} is needed.", field=setting.label))
        return [] if setting.kind == "list" else ""
    if setting.kind == "url":
        value = _url(value, setting, limits)
        if is_unencrypted(value):
            warnings.append(unencrypted_warning(setting.label))
        return value
    if setting.kind == "list":
        items = _list(value, setting, limits)
        if not items and setting.required:
            raise _Wrong(tr("{field} is needed.", field=setting.label))
        return items
    if setting.kind == "file":
        return _file(value, setting, limits)
    if setting.kind == "choice" and value not in setting.choices:
        raise _Wrong(tr("Choose one of the values of {field}.", field=setting.label))
    return _one_line(value, setting, limits)


def _store_of(account: ConnectorAccount, setting: Setting) -> Dict[str, Any]:
    if setting.kind == "secret":
        return account.secrets
    if setting.kind == "file":
        return account.paths
    return account.settings


def check(
    manifest: Manifest, base: ConnectorAccount, label: str, raw: Mapping[str, Any],
    limits: HostLimits, label_problem: Any, removed: AbstractSet[str] = frozenset(),
) -> Checked:
    """*base* with the typed values, or the first field that is wrong.

    Args:
        label_problem: Gives the sentence against a label, or None.
        removed: Keys of saved secrets that are not to be kept.
    """
    problem = label_problem(label)
    if problem:
        return Checked(None, Problem(None, problem))
    # Values of settings the manifest no longer has are kept.
    account = replace(
        base, label=label, settings=dict(base.settings),
        secrets=dict(base.secrets), paths=dict(base.paths),
    )
    warnings: List[str] = []
    for setting in manifest.settings:
        store = _store_of(account, setting)
        stored = None if setting.key in removed else store.get(setting.key)
        try:
            value = _checked_value(
                setting, raw.get(setting.key, ""), stored, limits, warnings,
            )
        except _Wrong as wrong:
            return Checked(None, Problem(setting.key, str(wrong)))
        if value == "" or value == []:
            store.pop(setting.key, None)
        else:
            store[setting.key] = value
    return Checked(account, warnings=tuple(warnings))


# ---------------------------------------------------------------------------
# Widgets
# ---------------------------------------------------------------------------


@dataclass
class AccountFields:
    """The widgets of one connector's form, and reading and filling them."""

    prefix: str
    manifest: Manifest
    # Keys of saved secrets that saving is to drop.
    removing: Set[str] = field(default_factory=set)
    _saved: Set[str] = field(default_factory=set)

    @property
    def label_id(self) -> str:
        return f"{self.prefix}_account_label"

    def field_id(self, key: Optional[str]) -> str:
        return self.label_id if key is None else f"{self.prefix}_field_{key}"

    def warning_id(self, key: str) -> str:
        # Not built on the field's id: a key may end in the same word.
        return f"{self.prefix}_warning_{key}"

    def key_of_drop_button(self, button_id: str) -> Optional[str]:
        start = f"{self.prefix}_drop_"
        return button_id[len(start):] if button_id.startswith(start) else None

    def widgets(self) -> List[Widget]:
        rows: List[Widget] = [
            setting_row(f"{tr('Label')} {_REQUIRED_MARK}", Input(id=self.label_id)),
        ]
        for setting in self.manifest.settings:
            rows.extend(self._rows_of(setting))
        return rows

    def _rows_of(self, setting: Setting) -> Sequence[Widget]:
        label = f"{setting.label} {_REQUIRED_MARK}" if (
            setting.required and setting.kind != "bool"
        ) else setting.label
        rows: List[Widget] = [setting_row(label, self._control(setting))]
        notes = [setting.help] if setting.help else []
        if setting.kind == "secret":
            notes.append(tr("A value, $ENV_VAR or file:/path/to/file"))
        elif setting.kind == "list":
            notes.append(tr("Separate several with commas."))
        if notes:
            # Coloured here: the app's own text colour wins over a widget's rule.
            rows.append(Static(literal("\n".join(notes), "dim"), classes="connector-help"))
        if setting.kind == "url":
            rows.append(Static(
                literal(unencrypted_warning(setting.label), "$text-warning"),
                id=self.warning_id(setting.key), classes="connector-warning",
            ))
        if setting.kind == "secret" and not setting.required:
            rows.append(self._drop_rows(setting.key))
        return rows

    def _drop_rows(self, key: str) -> Widget:
        """What clears a saved secret that the account can do without."""
        return Vertical(
            Static(
                literal(tr("The saved value is removed when you save."), "$text-warning"),
                id=f"{self.prefix}_removal_{key}", classes="connector-warning",
            ),
            Button("", id=f"{self.prefix}_drop_{key}", classes="connector-form-action"),
            id=f"{self.prefix}_saved_{key}", classes="connector-saved",
        )

    def _control(self, setting: Setting) -> Widget:
        field_id = self.field_id(setting.key)
        if setting.kind == "bool":
            return Switch(value=False, id=field_id)
        if setting.kind == "choice":
            return Select(
                [(literal(choice), choice) for choice in setting.choices],
                prompt=tr("Choose one"), allow_blank=True, id=field_id,
            )
        return Input(password=setting.kind == "secret", id=field_id)

    def fill(self, form: Container, account: Optional[ConnectorAccount], label: str) -> None:
        """Show *account* (None: a new one). No saved secret reaches a field."""
        form.query_one(f"#{self.label_id}", Input).value = label
        self.removing.clear()
        self._saved.clear()
        for setting in self.manifest.settings:
            widget = form.query_one(f"#{self.field_id(setting.key)}")
            stored = None if account is None else _store_of(account, setting).get(setting.key)
            if setting.kind == "bool":
                widget.value = stored is True
            elif setting.kind == "choice":
                widget.value = stored if stored in setting.choices else Select.NULL
            elif setting.kind == "secret":
                widget.value = ""
                if stored:
                    self._saved.add(setting.key)
                self._show_saved(form, setting)
            elif setting.kind == "list":
                widget.value = ", ".join(map(str, stored)) if isinstance(stored, list) else ""
            else:
                widget.value = stored if isinstance(stored, str) else ""
        self.show_warnings(form)

    def _show_saved(self, form: Container, setting: Setting) -> None:
        key = setting.key
        saved, removing = key in self._saved, key in self.removing
        form.query_one(f"#{self.field_id(key)}", Input).placeholder = (
            f"•••••••• {tr('saved')}" if saved and not removing else ""
        )
        if setting.required:
            return
        form.query_one(f"#{self.prefix}_saved_{key}").display = saved
        form.query_one(f"#{self.prefix}_removal_{key}").display = removing
        form.query_one(f"#{self.prefix}_drop_{key}", Button).label = (
            tr("Keep it") if removing else tr("Remove the saved value")
        )

    def set_removing(self, form: Container, key: str, removing: bool) -> None:
        """Drop the saved secret *key* when saving, or keep it after all."""
        setting = next(item for item in self.manifest.settings if item.key == key)
        if removing:
            self.removing.add(key)
            # A typed value would be saved instead.
            form.query_one(f"#{self.field_id(key)}", Input).value = ""
        else:
            self.removing.discard(key)
        self._show_saved(form, setting)

    def clear(self, form: Container) -> None:
        """Empty every field, so nothing typed or saved lingers off screen."""
        self.fill(form, None, "")

    def show_warnings(self, form: Container) -> None:
        for setting in self.manifest.settings:
            if setting.kind != "url":
                continue
            field_id = self.field_id(setting.key)
            value = form.query_one(f"#{field_id}", Input).value
            form.query_one(f"#{self.warning_id(setting.key)}").display = is_unencrypted(value)

    def read(self, form: Container) -> Dict[str, Any]:
        values: Dict[str, Any] = {}
        for setting in self.manifest.settings:
            value = form.query_one(f"#{self.field_id(setting.key)}").value
            if setting.kind == "choice" and not isinstance(value, str):
                value = ""
            values[setting.key] = value
        return values
