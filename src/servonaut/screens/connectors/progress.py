"""An install or update at work: its real steps, the time, and Cancel.

It starts only after the question was answered with yes. The work runs on a
thread of its own; leaving is held back until it has ended, and Cancel asks it
to stop.
"""

from __future__ import annotations

import logging
import threading
import time
import urllib.parse
from typing import Dict, List, Optional

from rich.table import Table
from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import Button, Footer, Static

from servonaut.connectors.market.service import ConnectorMarket, MarketError, Offer
from servonaut.connectors.store import Record, default_root
from servonaut.i18n import tr
from servonaut.screens._button_keys import ButtonKeysMixin
from servonaut.screens.connectors import _about, _text as text, links
from servonaut.utils.markup import literal
from servonaut.utils.theme_text import themed_text
from servonaut.widgets.action_button import ActionButton, ActionRow
from servonaut.widgets.busy_indicator import BusyIndicator
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen

logger = logging.getLogger(__name__)

_INSTALL_STEPS = (
    "download", "uv", "python", "environment", "packages", "bytecode", "check", "activate",
)
_WAITING, _RUNNING, _DONE, _FAILED = "waiting", "running", "done", "failed"


def _host(url: str) -> str:
    return text.clean(urllib.parse.urlsplit(url).hostname)


class ConnectorProgressScreen(ButtonKeysMixin, WorkspaceScreen):
    """Installs *offer* and says how it ended; dismisses when the user is done."""

    CHAT_REFLOW = True
    CHAT_MIN_CONTENT_WIDTH = 60
    CONTENT_NARROW_WIDTH = 110
    AUTO_FOCUS = "#connectors_progress_cancel, #connectors_progress_done"

    BINDINGS = [
        Binding("escape", "press_button('connectors_progress_cancel')", tr("Cancel")),
        Binding("escape", "press_button('connectors_progress_done')", tr("Back")),
        Binding("escape", "still_working", tr("Wait"), show=False),
        Binding("a", "press_button('connectors_progress_add_account')", tr("Add an account")),
    ]

    def __init__(
        self, market: ConnectorMarket, offer: Offer, *, package_index: str, python: str,
    ) -> None:
        super().__init__()
        self._market, self._offer, self._python = market, offer, python
        self._steps: List[str] = list(_INSTALL_STEPS)
        if offer.plan.installed is not None:
            self._steps.append("start_check")
        connectors = _host(offer.plan.version.release.wheel_url)
        github = "github.com" if python else ""  # not-ui: a host name
        self._sources = {
            "download": connectors, "uv": github, "python": github,
            "packages": _host(package_index),
        }
        self._states: Dict[str, str] = {name: _WAITING for name in self._steps}
        self._started: Dict[str, float] = {}
        self._took: Dict[str, float] = {}
        self._cancel = threading.Event()
        self._at_work = True
        self._can_add = False
        self._done = False
        self._since = time.monotonic()
        plan = offer.plan
        self._what = f"{text.clean(plan.connector.title)} {text.clean(plan.version.version)}"

    def compose(self) -> ComposeResult:
        title = text.clean(self._offer.plan.connector.title)
        yield SafeHeader()
        yield WorkspaceControls(tr("Connectors › Installing {title}", title=title))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            with Vertical(id="connectors_progress", classes="workspace-content"):
                with VerticalScroll(id="connectors_progress_scroll"):
                    yield _about.block(
                        literal(tr("Installing {name}", name=self._what), "bold"),
                    )
                    if self._python:
                        yield _about.block(text.first_download(self._python))
                    yield Static(id="connectors_steps", markup=False)
                    yield BusyIndicator(id="connectors_working", show_elapsed=False)
                    yield Static(id="connectors_elapsed", markup=False)
                    yield Static(id="connectors_outcome", markup=False)
                with Horizontal(id="connectors_progress_bar"):
                    yield Static(
                        tr("You can stop until the last step. If you do, nothing is changed."),
                        id="connectors_stop_note", markup=False,
                    )
                    yield ActionRow(
                        ActionButton(
                            tr("Cancel"), "esc", role="primary", id="connectors_progress_cancel",
                        ),
                        ActionButton(
                            tr("Add an account"), "a", role="primary",
                            id="connectors_progress_add_account",
                        ),
                        ActionButton(
                            tr("Done"), "esc", role="primary", id="connectors_progress_done",
                        ),
                        id="connectors_progress_actions",
                    )
        yield Footer()

    async def on_mount(self) -> None:
        self.query_one("#connectors_progress_done").display = False
        self.query_one("#connectors_progress_add_account").display = False
        self.query_one("#connectors_working", BusyIndicator).start(
            tr("Installing {name}", name=self._what)
        )
        self._draw()
        self.set_interval(1.0, self._draw)
        self.app.theme_changed_signal.subscribe(self, lambda _theme: self._draw())
        self.run_worker(
            self._install, thread=True, group="connector_install", exit_on_error=False,
        )

    def on_unmount(self) -> None:
        self._cancel.set()  # the app is leaving: the thread has to end

    def navigation_hold_reason(self) -> Optional[str]:
        if not self._at_work:
            return None
        return tr("A connector is being installed. Cancel it or wait until it has ended.")

    # -- the work ------------------------------------------------------------------

    def _install(self) -> None:
        """On a thread. The questions were answered on the screen before."""
        record, problem = None, None
        try:
            record = self._market.install(
                self._offer, lambda _question, _offer: True,
                progress=lambda step: self._from_thread(self._begin, step),
                cancel=self._cancel,
            )
        except MarketError as exc:
            logger.warning("connector install: %s %r", exc.code, exc.detail)
            problem = exc
        except Exception:  # the thread's boundary: the screen has to say something
            logger.exception("The install failed")
            problem = MarketError("store_failed", "unexpected error")  # not-ui: the log has it
        self._from_thread(self._finished, record, problem)

    def _from_thread(self, call, *args) -> None:
        try:
            self.app.call_from_thread(call, *args)
        except RuntimeError:  # the app is gone; there is nothing to show it on
            logger.info("The app closed while a connector was being installed")

    def _close_running(self, state: str) -> None:
        for name, current in self._states.items():
            if current == _RUNNING:
                self._states[name] = state
                self._took[name] = time.monotonic() - self._started[name]

    def _begin(self, step: str) -> None:
        if not self.is_attached or step not in self._states:
            return
        self._close_running(_DONE)
        self._states[step] = _RUNNING
        self._started[step] = time.monotonic()
        # An update's last step is a start, which can still be stopped.
        if step == "activate" and self._steps[-1] == step:
            self.query_one("#connectors_progress_cancel", Button).disabled = True
        self._draw()

    def _finished(self, record: Optional[Record], problem: Optional[MarketError]) -> None:
        if not self.is_attached:
            return
        self._at_work = False
        self._close_running(_DONE if problem is None else _FAILED)
        self.query_one("#connectors_working", BusyIndicator).stop()
        self.query_one("#connectors_progress_cancel").display = False
        self.query_one("#connectors_stop_note").display = False
        done = self.query_one("#connectors_progress_done", Button)
        done.display = True
        outcome = self.query_one("#connectors_outcome", Static)
        self._can_add = False
        if problem is not None:
            outcome.update(literal(
                text.error(
                    problem, self._what, app=self._app_version(), folder=str(default_root()),
                ),
                "" if problem.code == "cancelled" else "$text-error",
            ))
        elif record is not None:
            outcome.update(_about.lines(self._success(record)))
        add = self.query_one("#connectors_progress_add_account", Button)
        add.display = self._can_add
        self._draw()
        (add if self._can_add else done).focus()
        self.call_after_refresh(outcome.scroll_visible, animate=False)
        self.refresh_bindings()

    def _app_version(self) -> str:
        import servonaut

        return servonaut.__version__

    def _success(self, record: Record) -> list:
        before = self._offer.plan.installed
        title, version = text.clean(record.title), text.clean(record.version)
        updated = before is not None and before.id == record.id and before.version != record.version
        said = (
            tr("Updated {title} to {version}.", title=title, version=version) if updated
            else tr("Installed {title} {version}.", title=title, version=version)
        )
        rows: list = [literal(said, "bold $text-success")]
        if not self._offer.accounts:
            # The next step is offered where the account form is.
            self._can_add = links.has_page(self.app, record.family)
            family = text.clean(record.family)
            if self._can_add:
                rows.append(tr(
                    "It lists no servers until it has an account. Add one now, or later "
                    "in Settings under Cloud providers."
                ))
            else:
                command = f"servonaut connector account add {family}"  # not-ui: a command
                rows.append(tr(
                    "It lists no servers until it has an account. Add one with: {command}",
                    command=command,
                ))
        return rows

    # -- showing -------------------------------------------------------------------

    def _draw(self) -> None:
        if not self.is_attached or not self.query("#connectors_steps"):
            return
        self.query_one("#connectors_steps", Static).update(self._table())
        running = [
            index for index, name in enumerate(self._steps, 1)
            if self._states[name] != _WAITING
        ]
        line = self.query_one("#connectors_elapsed", Static)
        line.display = self._at_work
        if self._at_work:
            line.update(literal(tr(
                "Step {step} of {total}   Elapsed: {seconds} s",
                step=max(running, default=1), total=len(self._steps),
                seconds=int(time.monotonic() - self._since),
            )))

    def _table(self) -> Table:
        table = Table.grid(padding=(0, 2), expand=True)
        table.add_column(width=1)
        table.add_column(ratio=1, no_wrap=True, overflow="ellipsis")
        table.add_column(max_width=26, no_wrap=True, overflow="ellipsis")
        table.add_column(width=8, no_wrap=True)
        table.add_column(width=6, no_wrap=True, justify="right")
        table.add_row(
            "", Text(tr("Step"), style="bold"), Text(tr("From"), style="bold"),
            Text(tr("State"), style="bold"), Text(tr("Time"), style="bold"),
        )
        looks = {
            _WAITING: ("○", "dim", tr("waiting")),
            _RUNNING: ("◐", "bold $text-accent", tr("running")),
            _DONE: ("✓", "$text-success", tr("done")),
            _FAILED: ("×", "bold $text-error", tr("failed")),
        }
        now = time.monotonic()
        for name in self._steps:
            state = self._states[name]
            sign, style, word = looks[state]
            took = self._took.get(name)
            if state == _RUNNING:
                took = now - self._started[name]
            row_style = "dim" if state == _WAITING else ""
            table.add_row(
                themed_text(self.app, sign, style),
                themed_text(self.app, text.step(name, self._what, self._python), row_style),
                themed_text(self.app, self._sources.get(name, ""), row_style),
                themed_text(self.app, word, style),
                themed_text(
                    self.app, "" if took is None else tr("{seconds} s", seconds=int(took)),
                    row_style,
                ),
            )
        return table

    def check_action(self, action: str, parameters: tuple) -> Optional[bool]:
        if action == "still_working":
            # Only when neither button can answer Esc.
            cancel = self.query("#connectors_progress_cancel")
            return self._at_work and bool(cancel) and cancel.first(Button).disabled
        return super().check_action(action, parameters)

    def action_still_working(self) -> None:
        self.app.notify(
            tr("It is stopping. Wait until it has ended.") if self._cancel.is_set()
            else tr("The last step can't be stopped. Wait until it has ended."),
            markup=False,
        )

    def _answer(self, wanted: Optional[str]) -> None:
        if not self._done:
            self._done = True
            self.dismiss(wanted)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "connectors_progress_cancel":
            event.stop()
            self._cancel.set()
            event.button.disabled = True
            self.query_one("#connectors_working", BusyIndicator).start(tr("Stopping…"))
        elif event.button.id == "connectors_progress_add_account":
            event.stop()
            self._answer("add_account")
        elif event.button.id == "connectors_progress_done":
            event.stop()
            self._answer(None)
