"""The settings page of one added connector.

Where it came from, what is wrong with it if anything, its switch and its
accounts. The page's Save button saves only the switch; an account is saved
from its own form (see ``connector_accounts.py``).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from textual.app import ComposeResult
from textual.containers import Vertical
from textual.widgets import Static, Switch

from servonaut.connectors.registration import UNREVIEWED, Installed
from servonaut.i18n import tr
from servonaut.screens.settings.accounts import demo_redaction
from servonaut.screens.settings.base import SettingsPanel
from servonaut.screens.settings.connector_accounts import ConnectorAccountsSection
from servonaut.screens.settings.connector_hidden import HiddenServersSection
from servonaut.screens.settings.forms import setting_row
from servonaut.utils.markup import literal

# Problems with which the connector still lists and can be used.
_STILL_USABLE = frozenset(("interpreter_missing", "tool_name_taken", "tool_name_too_long"))
# Problems with which the title may copy a name it has no right to.
_BAD_TITLE = frozenset(("title_taken", "title_refused"))


def panel_id(family: str) -> str:
    return f"connector_{family}"


def shown_name(entry: Installed) -> str:
    """The name the page is listed under."""
    if any(problem.code in _BAD_TITLE for problem in entry.problems):
        return entry.record.family
    return entry.manifest.title if entry.manifest is not None else entry.record.title


def _home_relative(path: str) -> str:
    try:
        return str(Path("~") / Path(path).relative_to(Path.home()))
    except ValueError:
        return path


def _add_again(path: str) -> str:
    # A shell expands "~" only outside quotes, so a path with spaces stays whole.
    folder = f'"{path}"' if " " in path else _home_relative(path)
    return f"servonaut connector run {folder} --keep"  # not-ui: a shell command


def problem_text(code: str, family: str, path: str) -> Tuple[str, str]:
    """Why a connector can't be used, and what to do about it."""
    command = _add_again(path)
    if code == "family_taken":
        return (
            tr("Another provider is already called {name}.", name=family),
            tr("Remove this connector with {command}.",
               command=f"servonaut connector remove {family}"),  # not-ui: a shell command
        )
    if code == "manifest_unreadable":
        return (
            tr("Its connector.toml can't be read. The folder may be gone or moved."),
            tr("Put the folder back, or add the connector again with {command}.",
               command=command),
        )
    if code in ("manifest_invalid", "manifest_too_large"):
        return (
            tr("Its connector.toml isn't valid."),
            tr("Get a fixed version from its author, then add it again with {command}.",
               command=command),
        )
    if code == "contract_unsupported":
        return tr("It needs a newer version of Servonaut."), tr("Update Servonaut.")
    if code == "record_outdated":
        return (
            tr("It has changed on disk since you added it."),
            tr("Check what changed, then add it again with {command}.", command=command),
        )
    if code in _BAD_TITLE:
        return (
            tr("Its title can't be used: it copies a provider's name or claims a review."),
            tr("Its author has to give it another title."),
        )
    if code == "interpreter_missing":
        return (
            tr("The Python that runs it is missing."),
            tr("Add it again with {command}.", command=command),
        )
    if code in ("tool_name_taken", "tool_name_too_long"):
        return (
            tr("One of its tools isn't offered to agents because of its name."),
            tr("Its author has to rename the tool."),
        )
    return (
        tr("It can't be used."),
        tr("Add it again with {command}.", command=command),
    )


class ConnectorPanel(SettingsPanel):
    """One connector: where it is from, its switch and its accounts."""

    DEFAULT_CSS = """
    ConnectorPanel .connector-about,
    ConnectorPanel .connector-trust,
    ConnectorPanel .connector-state {
        height: auto;
        padding: 0 1;
    }
    ConnectorPanel .connector-state {
        margin: 1 0 0 0;
    }
    """

    def __init__(self, entry: Installed) -> None:
        self._entry = entry
        family = entry.record.family
        # Instance values: there is one page per connector.
        self.PANEL_ID = panel_id(family)
        self._shown_name = shown_name(entry)
        self.TITLE = f"{self._shown_name} {UNREVIEWED}"
        super().__init__()

    @property
    def _usable(self) -> bool:
        """Whether the app has it as a provider."""
        return self._entry.manifest is not None

    def _can_start(self) -> bool:
        return self._usable and not any(
            problem.code == "interpreter_missing" for problem in self._entry.problems
        )

    def form_rows(self) -> ComposeResult:
        with Vertical(classes="settings-form-section"):
            yield Static("", classes="connector-about")
            # Coloured here: the app's own text colour wins over a widget's rule.
            yield Static(
                literal(
                    tr("Runs as you: it can read and change everything your user account can."),
                    "dim",
                ),
                classes="connector-trust",
            )
            if self._entry.problems:
                yield Static("", classes="connector-state")
            if self._usable:
                yield setting_row(tr("Enabled"), Switch(value=False, id=self._switch_id))
        yield ConnectorAccountsSection(
            self._entry.record.family, self._shown_name, self._entry.manifest,
            can_start=self._can_start(), heading_classes="settings-group-title",
        )
        yield HiddenServersSection(self._entry.record.family)

    @property
    def _switch_id(self) -> str:
        return f"{self.PANEL_ID}_enabled"

    @property
    def _accounts(self) -> ConnectorAccountsSection:
        return self.query_one(ConnectorAccountsSection)

    def _show_texts(self) -> None:
        record = self._entry.record
        hidden = demo_redaction(self.app) is not None
        path = "" if hidden else _home_relative(record.path)
        source = (
            tr("Developer copy from {folder} · version {version} · "
               "not reviewed by Servonaut", folder=path, version=record.version)
            if path else
            tr("Developer copy · version {version} · not reviewed by Servonaut",
               version=record.version)
        )
        self.query_one(".connector-about", Static).update(literal(source))
        lines: List[str] = []
        for problem in self._entry.problems:
            why, todo = problem_text(
                problem.code, record.family, "<folder>" if hidden else record.path,
            )
            lines.extend((why, todo))
        for widget in self.query(".connector-state").results(Static):
            widget.update(literal("\n".join(dict.fromkeys(lines)), "$text-warning"))

    def on_mount(self) -> None:
        super().on_mount()
        if not self._usable:
            # Nothing here can be saved, so there is no Save button.
            self.query_one(f"#panel_save_dock_{self.PANEL_ID}").display = False

    def on_show(self) -> None:
        if self._loaded:
            self._accounts.refresh_accounts()

    def load(self) -> None:
        self._show_texts()
        if self._usable:
            section = next(
                (item for item in self.app.config_manager.get().connectors.providers
                 if item.family == self._entry.record.family), None,
            )
            self.query_one(f"#{self._switch_id}", Switch).value = (
                section is None or section.enabled
            )
        self._accounts.refresh_accounts()
        self._snapshot_now()

    @property
    def form_save_id(self) -> str:
        return self._accounts.form_save_id

    def close_open_form(self) -> bool:
        return self._accounts.close_open_form()

    def refresh_after_demo_toggle(self) -> None:
        self._show_texts()
        self._accounts.refresh_after_demo_toggle()

    def refresh_external_state(self) -> None:
        self._accounts.refresh_accounts()

    def current_values(self) -> Dict[str, Any]:
        if not self._usable:
            return {}
        return {"enabled": self.query_one(f"#{self._switch_id}", Switch).value}

    def on_switch_changed(self, event: Switch.Changed) -> None:
        self._dirty_watch()

    def collect(self) -> Dict[str, Any]:
        return self.current_values()

    def persist(self) -> None:
        enabled = self.collect()["enabled"]
        self._accounts.set_enabled(enabled)
        self._finish_save(
            tr("{provider} is switched on.", provider=self._shown_name)
            if enabled
            else tr("{provider} is switched off. Its servers leave the server list.",
                    provider=self._shown_name)
        )
