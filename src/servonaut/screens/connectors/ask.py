"""The question before an install or an update.

Nothing is fetched or changed here: the screen shows what would be installed and
returns True only for a yes. The warning and the two buttons stay in view while
the rest scrolls, and Cancel has the focus first.
"""

from __future__ import annotations

from typing import List

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.content import Content
from textual.widgets import Button, Footer, Static

from servonaut.connectors.market.plan import Plan
from servonaut.connectors.market.service import Offer
from servonaut.i18n import tr
from servonaut.screens._button_keys import ButtonKeysMixin
from servonaut.screens.connectors import _about, _text as text
from servonaut.screens._provider_accounts import shown_label
from servonaut.screens.confirm_action import ConfirmActionScreen
from servonaut.utils.markup import literal
from servonaut.widgets.action_button import ActionButton, ActionRow
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen


def _is_again(plan: Plan) -> bool:
    old = plan.installed
    return old is not None and (old.id, old.version) == (plan.connector.id, plan.version.version)


class ConnectorAskScreen(ButtonKeysMixin, WorkspaceScreen):
    """Dismisses with True for yes, False for anything else."""

    CHAT_REFLOW = True
    CHAT_MIN_CONTENT_WIDTH = 60
    CONTENT_NARROW_WIDTH = 110
    AUTO_FOCUS = "#connectors_ask_cancel"

    BINDINGS = [
        Binding("escape", "press_button('connectors_ask_cancel')", tr("Cancel")),
        Binding("up", "scroll_body(-1)", tr("Scroll"), key_display="↑↓"),
        Binding("down", "scroll_body(1)", tr("Scroll"), show=False),
        Binding("pageup", "scroll_page(-1)", tr("Page up"), show=False),
        Binding("pagedown", "scroll_page(1)", tr("Page down"), show=False),
    ]

    def __init__(self, offer: Offer, *, package_index: str, python: str) -> None:
        """Args:
            python: The version a first install also downloads, "" when it is there.
        """
        super().__init__()
        self._offer = offer
        self._package_index = package_index
        self._python = python
        # One answer per question, however fast the presses come.
        self._done = False
        self._asking = False

    def _answer(self, yes: bool) -> None:
        if not self._done:
            self._done = True
            self.dismiss(yes)

    @property
    def _is_update(self) -> bool:
        return self._offer.changes is not None and not _is_again(self._offer.plan)

    def _yes_words(self) -> str:
        plan = self._offer.plan
        title = text.clean(plan.connector.title)
        if _is_again(plan):
            return tr("Install {title} again", title=title)
        if self._is_update:
            return tr("Update to {version}", version=text.clean(plan.version.version))
        return tr("Install {title}", title=title)

    def compose(self) -> ComposeResult:
        title = text.clean(self._offer.plan.connector.title)
        context = (
            tr("Connectors › Update {title}", title=title) if self._is_update
            else tr("Connectors › Install {title}", title=title)
        )
        yield SafeHeader()
        yield WorkspaceControls(context)
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            with Vertical(id="connectors_ask", classes="workspace-content"):
                with VerticalScroll(id="connectors_ask_scroll"):
                    yield from self._update_blocks() if self._is_update else self._install_blocks()
                with Horizontal(id="connectors_ask_bar"):
                    yield Static(_about.warning(), id="connectors_runs", markup=False)
                    yield ActionRow(
                        ActionButton(
                            tr("Cancel"), "esc", role="primary", id="connectors_ask_cancel",
                        ),
                        ActionButton(self._yes_words(), role="warning", id="connectors_ask_yes"),
                        id="connectors_ask_actions",
                    )
        yield Footer()

    def _first_blocks(self) -> List[Static]:
        """What has to be seen before anything else is read."""
        plan = self._offer.plan
        said = [text.replaces(plan), *text.plan_notes(plan)]
        return [
            _about.block(literal(words, "bold $text-warning")) for words in said if words
        ]

    def _download_blocks(self) -> List[Static]:
        return [_about.block(_about.lines(
            text.downloads(self._offer.plan, self._package_index, self._python)
        ))]

    def _install_blocks(self) -> List[Static]:
        connector, version = self._offer.plan.connector, self._offer.plan.version
        return [
            _about.title(connector, version.version),
            *self._first_blocks(),
            _about.who(connector, version),
            *_about.may_do(version),
            _about.block(text.host_key_note()),
            *self._download_blocks(),
        ]

    def _update_blocks(self) -> List[Static]:
        offer = self._offer
        plan, old = offer.plan, offer.plan.installed
        connector, version = plan.connector, plan.version
        heading = Content.assemble(
            literal(
                tr(
                    "{title} {old} → {new}", title=text.clean(connector.title),
                    old=text.clean(old.version), new=text.clean(version.version),
                ),
                "bold",
            ),
            literal(f"  ({text.clean(connector.id)}, {text.label(connector.label)})", "$text-muted"),
        )
        said = [tr("Reviewed on {day}.", day=text.day(version.release.reviewed_at))]
        if words := text.notes(version.release.notes):
            said.append(tr("What is new, in the author's words:"))
            said += [f"    {line}" for line in words]
        found = [
            _about.block(heading), *self._first_blocks(), _about.block(_about.lines(said)),
        ]
        rows = text.changes(offer.changes)
        if rows:
            found.append(_about.block(_about.heading(
                tr("This version differs from the one you have in what it may do:")
            )))
            found.append(_about.block(_about.lines(
                Content.assemble(
                    literal(sign, "bold $text-warning"), " ",
                    literal(f"{text.change_word(sign):<9}"), literal(words),
                )
                for sign, words in rows
            ), classes="connector-state"))
        else:
            found.append(_about.block(
                tr("This version may do exactly what the one you have may do.")
            ))
        if after := self._carried_lines():
            block = _about.block(_about.lines(after))
            block.id = "connectors_ask_carried"
            found.append(block)
        found += self._download_blocks()
        return found

    def _carried_lines(self) -> list:
        """What the new version gets of the saved accounts."""
        offer = self._offer
        old, version = offer.plan.installed, offer.plan.version
        # Another publisher's accounts are asked about on their own.
        carried = () if offer.other_publisher else tuple(
            shown_label(self.app, item) for item in offer.accounts
        )
        return text.carried_over(carried, old.version, version.version)

    def refresh_after_demo_toggle(self) -> None:
        """Account labels are shown as demo mode has them."""
        for block in self.query("#connectors_ask_carried").results(Static):
            block.update(_about.lines(self._carried_lines()))

    def action_scroll_body(self, direction: int) -> None:
        self.query_one("#connectors_ask_scroll", VerticalScroll).scroll_relative(
            y=direction * 2, animate=False,
        )

    def action_scroll_page(self, direction: int) -> None:
        body = self.query_one("#connectors_ask_scroll", VerticalScroll)
        body.scroll_relative(y=direction * max(1, body.size.height - 1), animate=False)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "connectors_ask_cancel":
            event.stop()
            self._answer(False)
        elif event.button.id == "connectors_ask_yes":
            event.stop()
            self._yes()

    def _yes(self) -> None:
        offer = self._offer
        if self._done or self._asking:
            return
        if "pass_accounts" not in offer.questions():
            self._answer(True)
            return
        self._asking = True
        connector = offer.plan.connector
        self.app.push_screen(
            ConfirmActionScreen(
                title=tr("Pass your saved accounts?"),
                description=literal(tr(
                    "{id} would get your saved accounts ({labels}), with their passwords "
                    "and tokens.", id=text.clean(connector.id),
                    labels=", ".join(
                        text.clean(shown_label(self.app, item)) for item in offer.accounts
                    ),
                )),
                consequences=[tr("Another publisher's program reads these credentials.")],
                confirm_text=connector.family,
                action_label=tr("Pass accounts"),
                severity="warning",
            ),
            self._accounts_answered,
        )

    def _accounts_answered(self, agreed: bool | None) -> None:
        self._asking = False
        if self._done:
            return
        if agreed:
            self._answer(True)
            return
        self.app.notify(
            tr(
                "Nothing was changed. To start without the saved accounts, remove the old "
                "connector first."
            ),
            markup=False,
        )
        self._answer(False)
