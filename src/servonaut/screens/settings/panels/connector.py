"""The settings page of one added connector.

Where it came from, what is wrong with it if anything, its switch and its
accounts. The page's Save button saves only the switch; an account is saved
from its own form (see ``connector_accounts.py``).

What the signed list says of a connector that came from it is read the way the
Connectors page reads it, on a thread, so that both pages say the same.
"""

from __future__ import annotations

import asyncio
import logging
from functools import partial
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from textual import on
from textual.app import ComposeResult
from textual.containers import Vertical
from textual.widgets import Button, Static, Switch

from servonaut.connectors.market import catalog
from servonaut.connectors.registration import UNREVIEWED, Installed
from servonaut.connectors.store import ORIGIN_FOLDER
from servonaut.i18n import tr
from servonaut.screens.connectors import _text as market_text, links
from servonaut.screens.settings.accounts import demo_redaction
from servonaut.screens.settings.base import SettingsPanel
from servonaut.screens.settings.connector_accounts import (
    ACCOUNT_GONE,
    PARTLY,
    RESTORED,
    ConnectorAccountsSection,
    TypedForm,
)
from servonaut.screens.settings.connector_hidden import HiddenServersSection
from servonaut.screens.settings.forms import setting_row
from servonaut.utils.markup import literal
from servonaut.widgets.busy_indicator import BusyIndicator

logger = logging.getLogger(__name__)

# Problems with which the connector still lists and can be used.
_STILL_USABLE = frozenset(("interpreter_missing", "tool_name_taken", "tool_name_too_long"))
# Problems with which the title may copy a name it has no right to.
_BAD_TITLE = frozenset(("title_taken", "title_refused"))
# Problems with which the app does not start the connector at all.
_NOT_STARTED = frozenset((
    "interpreter_missing", "connector_blocked", "connector_not_listed", "connector_unchecked",
))
# What the signed list says of an install; its words are the Connectors page's.
_LIST_CODES = frozenset((
    "connector_blocked", "connector_not_listed", "connector_unchecked", "connector_warned",
))
# Problems that a fresh install cures.
_DAMAGED = frozenset((
    "record_outdated", "interpreter_missing", "manifest_unreadable", "manifest_invalid",
    "manifest_too_large",
))


def panel_id(family: str) -> str:
    return f"connector_{family}"


def from_folder(entry: Installed) -> bool:
    return entry.record.origin == ORIGIN_FOLDER


def shown_name(entry: Installed) -> str:
    """The name the page is listed under, without the mark."""
    if any(problem.code in _BAD_TITLE for problem in entry.problems):
        return entry.record.family
    # What the signed list vouches for wins over what the files say.
    if not from_folder(entry) and entry.registered_title:
        return entry.registered_title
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


def _install_again(family: str) -> Tuple[str, str]:
    """For a connector from the list whose files are not as they were installed."""
    command = f"servonaut connector remove {family} --keep-settings"  # not-ui: a shell command
    return (
        tr("Its files have changed or are missing since it was installed."),
        tr(
            "Remove it and install it again. To keep the accounts' settings, use: {command}",
            command=command,
        ),
    )


def problem_text(code: str, family: str, path: str) -> Tuple[str, str]:
    """Why a connector can't be used, and what to do about it.

    Args:
        path: The folder it was added from, "" for one from the list.
    """
    if not path and code in _DAMAGED:
        return _install_again(family)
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
    if not path:
        return tr("It can't be used."), _install_again(family)[1]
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
    ConnectorPanel .connector-about-link {
        width: auto;
        margin: 1 0 0 1;
    }
    """

    def __init__(self, entry: Installed) -> None:
        self._entry = entry
        family = entry.record.family
        # Instance values: there is one page per connector.
        self.PANEL_ID = panel_id(family)
        self._shown_name = shown_name(entry)
        # Nobody reviewed what comes from a folder.
        self.TITLE = (
            f"{self._shown_name} {UNREVIEWED}" if from_folder(entry) else self._shown_name
        )
        # What the Connectors page knows of it, and whether updating is off.
        self._listed: Optional[catalog.Entry] = None
        self._out_of_date = False
        self._reading = False
        # Set by Settings before the page is shown.
        self.add_when_loaded = False
        self.restore_when_loaded: Optional[TypedForm] = None
        # An unsaved change of the switch, to be put back.
        self.switch_when_loaded: Optional[bool] = None
        super().__init__()

    @property
    def entry(self) -> Installed:
        """The connector as it was when this page was made."""
        return self._entry

    @property
    def _usable(self) -> bool:
        """Whether the app has it as a provider."""
        return self._entry.manifest is not None

    def _can_start(self) -> bool:
        return self._usable and not any(
            problem.code in _NOT_STARTED for problem in self._entry.problems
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
            if not from_folder(self._entry):
                yield BusyIndicator(id=f"{self.PANEL_ID}_reading")
            yield Static("", classes="connector-state")
            yield Button(
                tr("About this connector"), id=f"{self.PANEL_ID}_about",
                classes="connector-about-link",
            )
            if self._usable:
                yield setting_row(tr("Enabled"), Switch(value=False, id=self._switch_id))
        yield ConnectorAccountsSection(
            self._entry.record.family, self._shown_name, self._entry.manifest,
            can_start=self._can_start(), heading_classes="settings-group-title",
        )
        yield HiddenServersSection(self._entry.record.family)

    def keeps_its_top(self) -> bool:
        # What stopped the connector stands above its switch.
        return True

    @property
    def _switch_id(self) -> str:
        return f"{self.PANEL_ID}_enabled"

    @property
    def _accounts(self) -> ConnectorAccountsSection:
        return self.query_one(ConnectorAccountsSection)

    # -- what it says ------------------------------------------------------------

    def _source(self) -> str:
        record = self._entry.record
        if not from_folder(self._entry):
            return self._listed_source()
        path = "" if demo_redaction(self.app) is not None else _home_relative(record.path)
        if path:
            return tr(
                "Developer copy from {folder} · version {version} · not reviewed by Servonaut",
                folder=path, version=record.version,
            )
        return tr(
            "Developer copy · version {version} · not reviewed by Servonaut",
            version=record.version,
        )

    def _listed_source(self) -> str:
        """Its trust level, version and publisher, in the Connectors page's words."""
        listed = self._listed
        level = market_text.label(listed.label) if listed and listed.label else ""
        parts = [
            level or tr("From the marketplace"),
            tr("version {version}", version=market_text.clean(self._entry.record.version)),
        ]
        if listed is not None and listed.connector is not None:
            name = market_text.clean(listed.connector.publisher.name)
            parts.append(tr("published by {publisher}", publisher=name))
        return " · ".join(parts)

    def _state_lines(self) -> List[str]:
        entry, record = self._entry, self._entry.record
        hidden = demo_redaction(self.app) is not None
        listed = None if self._listed is None else links.shown_entry(self.app, self._listed)
        path = ""
        if from_folder(entry):
            path = "<folder>" if hidden else record.path
        lines: List[str] = []
        said_by_list = False
        if listed is not None:
            headline, explanation, todo = market_text.stopped(listed)
            said_by_list = bool(headline or explanation)
            lines.extend(filter(None, (headline, *explanation, *todo)))
        for problem in entry.problems:
            if problem.code in _LIST_CODES and (said_by_list or self._reading):
                continue
            lines.extend(problem_text(problem.code, record.family, path))
        if listed is not None and listed.newer and links.about_available(self.app):
            lines.append(market_text.marks(listed, self._out_of_date)[-1][0])
            lines.append(tr("See About this connector."))
        return list(dict.fromkeys(lines))

    def _show_texts(self) -> None:
        self.query_one(".connector-about", Static).update(literal(self._source()))
        state = self.query_one(".connector-state", Static)
        lines = self._state_lines()
        state.update(literal("\n".join(lines), "$text-warning"))
        state.display = bool(lines)
        self.query_one(f"#{self.PANEL_ID}_about").display = links.about_available(self.app)

    # -- reading the list ----------------------------------------------------------

    def _read_list(self) -> None:
        """Read what the list says, for a connector that came from it."""
        if from_folder(self._entry):
            return
        self._reading = True
        self.query_one(f"#{self.PANEL_ID}_reading", BusyIndicator).start(tr("Reading the list of connectors…"))
        self.run_worker(
            self._read_listed(), group="connector_about", exclusive=True, exit_on_error=False,
        )

    async def _read_entry(self) -> Tuple[Optional[catalog.Entry], bool]:
        try:
            return await asyncio.to_thread(
                links.read_entry, self.app.config_manager, self._entry.record.family,
            )
        except Exception as exc:  # noqa: BLE001 - the page stays usable without it
            logger.warning("The connector list could not be read: %s", type(exc).__name__)
            return None, False

    async def _read_listed(self) -> None:
        self._listed, self._out_of_date = await self._read_entry()
        self._reading = False
        busy = self.query(f"#{self.PANEL_ID}_reading")
        if self.is_attached and busy:
            busy.first(BusyIndicator).stop()
            self._show_texts()

    # -- the way to the Connectors page -----------------------------------------------

    @on(Button.Pressed, ".connector-about-link")
    def _about_pressed(self, event: Button.Pressed) -> None:
        event.stop()
        self.run_worker(
            self._show_about(), group="connector_about_page", exclusive=True,
            exit_on_error=False,
        )

    async def _show_about(self) -> None:
        from servonaut.screens.connectors.details import ConnectorDetailsScreen

        listed, out_of_date = await self._read_entry()
        if listed is None:
            self.app.notify(
                tr("The Connectors page can't show this connector right now."),
                severity="warning", markup=False,
            )
            return
        if not self.is_attached or not self.display:
            return  # the person went elsewhere meanwhile
        self.app.push_screen(
            ConnectorDetailsScreen(
                links.shown_entry(self.app, listed),
                can_change=listed.connector is not None and not out_of_date,
                from_settings=True,
            ),
            partial(self._about_closed, listed.id),
        )

    def _about_closed(self, connector_id: str, wanted: Optional[str]) -> None:
        """Installing, updating and removing are asked on the Connectors page."""
        if wanted:
            from servonaut.screens.connectors import ConnectorsScreen

            self.app.push_screen(ConnectorsScreen(selected=connector_id, then=wanted))

    # -- the page -----------------------------------------------------------------------

    def on_mount(self) -> None:
        # Textual runs the base class's handler as well, which loads the page.
        if not self._usable:
            # Nothing here can be saved, so there is no Save button.
            self.query_one(f"#panel_save_dock_{self.PANEL_ID}").display = False

    def on_show(self) -> None:
        if self._loaded:
            self._accounts.refresh_accounts()

    def load(self) -> None:
        self._read_list()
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
        self._restore_switch()
        if self.restore_when_loaded is not None:
            typed, self.restore_when_loaded = self.restore_when_loaded, None
            self.call_after_refresh(self._restore_typed, typed)
        elif self.add_when_loaded:
            self.add_when_loaded = False
            self.call_after_refresh(self.start_add)

    def unsaved_switch(self) -> Optional[bool]:
        """The switch as the person left it, when that is not saved."""
        if not self._usable or not self._loaded or not self.has_unsaved_changes():
            return None
        return self.query_one(f"#{self._switch_id}", Switch).value

    def _restore_switch(self) -> None:
        wanted = self.switch_when_loaded
        if wanted is None:
            return
        if not self._usable:
            self.switch_when_loaded = None
            self.app.notify(
                tr("{provider} changed. Your change to its settings wasn't saved.",
                   provider=self._shown_name),
                severity="warning", timeout=10, markup=False,
            )
            return
        # While the page settles, a change is taken as what is saved.
        if self._settling:
            self.call_after_refresh(self._restore_switch)
            return
        self.switch_when_loaded = None
        self.query_one(f"#{self._switch_id}", Switch).value = wanted

    def _restore_typed(self, typed: TypedForm) -> None:
        result = self._accounts.restore_form(typed)
        name = self._shown_name
        if result == RESTORED:
            said = tr("{provider} changed. What you typed is still in the form.", provider=name)
        elif result == PARTLY:
            said = tr(
                "{provider} changed. Some of what you typed no longer fits: check the form.",
                provider=name,
            )
        elif result == ACCOUNT_GONE:
            said = tr(
                "{provider} changed. The account you were editing is gone, so what you typed "
                "wasn't saved.", provider=name,
            )
        else:
            said = tr("{provider} changed. What you typed into its account form wasn't saved.",
                      provider=name)
        self.app.notify(
            said, severity="information" if result == RESTORED else "warning",
            timeout=10, markup=False,
        )

    def start_add(self) -> None:
        """Open the form for a new account, where that is possible."""
        self._accounts.start_add()

    def typed_form(self) -> Optional[TypedForm]:
        """An open account form that holds something the person typed."""
        return self._accounts.typed_form()

    @property
    def form_save_id(self) -> str:
        return self._accounts.form_save_id

    def close_open_form(self) -> bool:
        return self._accounts.close_open_form()

    def refresh_after_demo_toggle(self) -> None:
        self._show_texts()
        self._accounts.refresh_after_demo_toggle()

    def refresh_external_state(self) -> None:
        if not self._loaded:
            return  # ``load`` reads it all
        self._read_list()
        self._show_texts()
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
