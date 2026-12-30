"""The screens of adding a computer with the newer format.

On the computer that approves: the safety number both computers show.  On the
new computer: every handed-over entry that differs from what is stored here,
on one screen, taken over only where the person ticks it.
"""
from __future__ import annotations

import re
from collections.abc import Callable, Mapping, Sequence
from typing import Any, Optional

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.content import Content
from textual.css.query import NoMatches
from textual.screen import ModalScreen
from textual.widgets import Button, Checkbox, Footer, Static

from servonaut.i18n import tr, trn
from servonaut.screens._button_keys import ButtonKeysMixin
from servonaut.screens._close_when_shown import CloseWhenShownMixin
from servonaut.screens._numbers_hidden import (
    approval_button, numbers_hidden, numbers_note, refuse_hidden_numbers, sync_approval,
)
from servonaut.screens._read_through import ReadThrough, read_first_hint
from servonaut.services.vault.display import strip_terminal_controls, terminal_safe
from servonaut.services.vault.safety_numbers import covering
from servonaut.utils.markup import literal
from servonaut.widgets.action_button import ActionButton, ActionRow, action_label
from servonaut.widgets.dialogs import (
    DIALOG_VERTICAL_BREAKPOINTS,
    DialogActions,
    DialogBody,
    DialogFrame,
    DialogNotificationSpace,
)
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.tick_boxes import TickBox
from servonaut.widgets.workspace.controls import WorkspaceControls
from servonaut.widgets.workspace.screen import WorkspaceScreen

#: Gives foreign text as it may be shown now, so that a demo toggle redraws it.
Scrub = Callable[[object], str]
#: Gives a member's name and address, quoted, as they may be shown now.
Person = Callable[[str, str], str]

_GROUPS_PER_LINE = 6
#: How a vault's state is described by the service layer.
_VAULT_STATE = re.compile(r"version (\d+), format (\d+), record ([0-9a-f]{64})\Z")  # not-ui: a pattern
_SHORT = 8


def two_lines(number: str) -> str:
    """A safety number as two lines of six groups; anything else as it is."""
    groups = number.split()
    if len(groups) != 2 * _GROUPS_PER_LINE:
        return number
    return " ".join(groups[:_GROUPS_PER_LINE]) + "\n" + " ".join(groups[_GROUPS_PER_LINE:])


class VaultAddComputerConfirmModal(CloseWhenShownMixin, ButtonKeysMixin, ModalScreen[bool]):
    """Ask whether the new computer shows the same safety number."""

    DEFAULT_CLASSES = "dialog-screen"
    VERTICAL_BREAKPOINTS = DIALOG_VERTICAL_BREAKPOINTS
    AUTO_FOCUS = "#vault_add_differ"
    DEFAULT_CSS = """
    VaultAddComputerConfirmModal #vault_add_number {
        border: round $accent; padding: 0 1; margin-bottom: 1; text-style: bold;
    }
    """
    BINDINGS = [
        Binding("escape", "press_button('vault_add_differ')", tr("They differ"), show=False),
        Binding("n", "press_button('vault_add_differ')", tr("They differ"), show=False),
        # A match has no key: the key that opened this dialog, or its repeat,
        # must never accept the comparison before the number is read.
    ]

    def __init__(self, number: str, *, name: str, platform: str, scrub: Scrub) -> None:
        super().__init__()
        self._number = number
        self._name = name
        self._platform = platform
        self._scrub = scrub

    def _calls_itself(self) -> Content:
        return literal(tr(
            "It calls itself “{name}” ({platform}). Anybody can type that name: only the number shows which "
            "computer you add.",
            name=self._scrub(self._name), platform=self._scrub(self._platform),
        ))

    def _number_shown(self) -> Content:
        if numbers_hidden(self.app):
            return literal(tr("(hidden)"))
        return literal(two_lines(strip_terminal_controls(self._number)))

    def _sync_match(self) -> None:
        sync_approval(self, "#vault_add_match", "#vault_add_differ", hidden=numbers_hidden(self.app))

    def on_mount(self) -> None:
        self._sync_match()

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(tr("[bold]Does the new computer show the same safety number?[/bold]")),
            body=DialogBody(
                Static(self._number_shown(), id="vault_add_number"),
                Static(self._calls_itself(), id="vault_add_name"),
                numbers_note(),
            ),
            status=Static(tr("They differ: the request is refused, nothing is handed over.")),
            actions=DialogActions(
                Button(action_label(tr("They differ"), "n"), id="vault_add_differ"),
                approval_button(self.app, Button(tr("They match: add it"), id="vault_add_match")),
            ),
            id="vault_add_modal",
        )

    def refresh_after_demo_toggle(self) -> None:
        self.query_one("#vault_add_name", Static).update(self._calls_itself())
        self.query_one("#vault_add_number", Static).update(self._number_shown())
        self._sync_match()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "vault_add_match" and refuse_hidden_numbers(self.app):
            return
        self.dismiss(event.button.id == "vault_add_match")


class _Entry(Vertical):
    """One handed-over entry: what is stored here, what came, and the choice."""

    def __init__(
        self, index: int, conflict: Any, *, vault_name: str, member: Optional[tuple[str, str]],
        scrub: Scrub, person: Person,
    ) -> None:
        super().__init__(classes="vdf-entry")
        self.conflict = conflict
        self._index = index
        self._vault_name = vault_name
        self._member = member
        self._scrub = scrub
        self._person = person

    def _member_title(self, name: str) -> str:
        """The title of an entry about a member, by name where the service gave one."""
        fixed = not self.conflict.askable
        person = self._person(*self._member) if self._member else ""
        if self.conflict.kind == "identity":
            if person:
                return (tr("{person} · trusted identity · can't be replaced", person=person) if fixed
                        else tr("{person} · trusted identity", person=person))
            return (tr("A team member (account {id}) · trusted identity · can't be replaced", id=name) if fixed
                    else tr("A team member (account {id}) · trusted identity", id=name))
        if person:
            return (tr("{person} · newer keys · can't be replaced", person=person) if fixed
                    else tr("{person} · newer keys", person=person))
        return (tr("A team member (account {id}) · newer keys · can't be replaced", id=name) if fixed
                else tr("A team member (account {id}) · newer keys", id=name))

    def _title(self) -> str:
        kind = self.conflict.kind
        name = self._scrub(self.conflict.name)
        fixed = not self.conflict.askable
        if kind in ("identity", "keys"):
            return self._member_title(name)
        if kind == "vault":
            if not self._vault_name:
                return (tr("Vault {id} · latest state · can't be replaced", id=name) if fixed
                        else tr("Vault {id} · latest state", id=name))
            shown = self._scrub(self._vault_name)
            return (tr("Vault “{name}” · latest state · can't be replaced", name=shown) if fixed
                    else tr("Vault “{name}” · latest state", name=shown))
        if kind == "ca_host":
            return (tr("Team {name} · SSH host certificate authority · can't be replaced", name=name) if fixed
                    else tr("Team {name} · SSH host certificate authority", name=name))
        return (tr("Team {name} · SSH certificate authority · can't be replaced", name=name) if fixed
                else tr("Team {name} · SSH certificate authority", name=name))

    def _number(self, fingerprint: str, keys: Optional[str]) -> str:
        """The safety number of an identity with these keys, as two lines; ``""`` if these are no fingerprints."""
        try:
            identity = bytes.fromhex(fingerprint)
            newer = None if keys is None else bytes.fromhex(keys)
        except ValueError:
            return ""
        if len(identity) != 32:
            return ""
        return two_lines(covering(identity, newer).number)

    def _value(self, value: object, keys: Optional[str] = None) -> str:
        """A stored or handed-over value in the form a person can compare."""
        if getattr(self.app, "demo_mode", False):
            return tr("(hidden)")
        text = str(value)
        number = ""
        if self.conflict.kind == "identity":
            number = self._number(text, keys)
        elif self.conflict.kind == "keys" and self.conflict.fingerprint is not None:
            number = self._number(self.conflict.fingerprint, text)
        return number or terminal_safe(text)

    def _vault_values(self) -> tuple[str, str]:
        """Both states of a vault; where their formats differ, each says which it has."""
        if getattr(self.app, "demo_mode", False):
            return tr("(hidden)"), tr("(hidden)")
        states = [_VAULT_STATE.match(str(value)) for value in (self.conflict.here, self.conflict.handed_over)]
        if not all(states):
            return self._value(self.conflict.here), self._value(self.conflict.handed_over)
        formats = [int(state[2]) for state in states]
        shown = []
        for state, own, other in zip(states, formats, reversed(formats)):
            words = {"version": state[1], "record": state[3][:_SHORT]}
            if own < other:
                shown.append(tr("version {version}, older format (record {record})", **words))
            elif own > other:
                shown.append(tr("version {version}, newer format (record {record})", **words))
            else:
                shown.append(tr("version {version} (record {record})", **words))
        return shown[0], shown[1]

    def _values(self) -> str:
        conflict = self.conflict
        here, theirs = (self._vault_values() if conflict.kind == "vault"
                        else (self._value(conflict.here, conflict.keys_here),
                              self._value(conflict.handed_over, conflict.keys_handed_over)))
        if conflict.kind == "keys" and conflict.fingerprint is not None:
            return "\n".join((
                tr("Both are the same identity with different newer keys."),
                tr("Here, safety number:"), here, tr("Handed over, safety number:"), theirs))
        if conflict.kind == "identity":
            return "\n".join((
                tr("Here, safety number:"), here, tr("Handed over, safety number:"), theirs))
        if conflict.kind == "ca":
            lines = [tr("User CA here: {value}", value=here), tr("User CA handed over: {value}", value=theirs)]
            if conflict.host_here is not None:
                lines += [
                    tr("Host CA here: {value}", value=self._value(conflict.host_here)),
                    tr("Host CA handed over: {value}", value=self._value(conflict.host_handed_over)),
                ]
            return "\n".join(lines)
        if conflict.kind == "ca_host":
            return "\n".join((
                tr("Host CA here: {value}", value=here), tr("Host CA handed over: {value}", value=theirs)))
        return "\n".join((tr("Here: {value}", value=here), tr("Handed over: {value}", value=theirs)))

    def _fixed_reason(self) -> str:
        if self.conflict.kind == "keys":
            return tr("Stays as it is here: an identity has one set of newer keys, so another one is never "
                      "taken over.")
        if self.conflict.kind == "ca_host":
            return tr("Stays as it is here: what was handed over is older than what this computer has already "
                      "checked.")
        if self.conflict.kind == "ca" and self.conflict.here == self.conflict.handed_over:
            return tr("Stays as it is here: both computers know the same authority, but count its changes "
                      "differently.")
        return tr("Stays as it is here: what was handed over is older than what this computer has already "
                  "checked, or contradicts it.")

    def compose(self) -> ComposeResult:
        conflict = self.conflict
        yield Static(self._values(), classes="vdf-values", markup=False)
        if conflict.earlier:
            yield Static(trn(
                "{count} earlier identity of this member comes along.",
                "{count} earlier identities of this member come along.",
                count=conflict.earlier,
            ), markup=False)
        if not conflict.askable:
            yield Static(Content.styled(self._fixed_reason(), "$text-warning"), classes="vdf-fixed")
            return
        if conflict.kind == "identity":
            words = tr("Replace with the handed-over identity")
        elif conflict.host_here is not None:
            words = tr("Replace both with the handed-over ones (one answer for the pair)")
        else:
            words = tr("Replace with the handed-over value")
        yield TickBox(words, id=f"vdf_take_{self._index}", compact=True)

    def on_mount(self) -> None:
        self.border_title = literal(self._title())

    def redraw(self) -> None:
        self.border_title = literal(self._title())
        self.query_one(".vdf-values", Static).update(self._values())


class VaultDifferencesScreen(CloseWhenShownMixin, ReadThrough, ButtonKeysMixin, WorkspaceScreen):
    """Every handed-over entry that differs, decided once.

    Gives the ticked entries.  Keeping, leaving or closing gives none.
    """

    CHAT_REFLOW = True
    CHAT_MIN_CONTENT_WIDTH = 64
    CONTENT_NARROW_WIDTH = 110
    AUTO_FOCUS = "#vdf_keep"
    _LISTS = ("#vdf_main",)

    DEFAULT_CSS = """
    VaultDifferencesScreen #vdf_heading { height: auto; }
    VaultDifferencesScreen #vdf_intro { height: auto; }
    VaultDifferencesScreen #vdf_main {
        height: 1fr; border: round $border-blurred; border-subtitle-color: $text-muted; padding: 0 1;
    }
    VaultDifferencesScreen .vdf-entry {
        height: auto; border: round $border; border-title-color: $foreground; border-title-style: bold; padding: 0 1;
    }
    VaultDifferencesScreen #vdf_main { border-title-color: $text-muted; }
    VaultDifferencesScreen #vdf_advice, VaultDifferencesScreen #vdf_actions { height: auto; }
    """

    BINDINGS = [
        Binding("escape", "press_button('vdf_keep')", tr("Keep what is here"), show=True),
        *ReadThrough._SCROLL_BINDINGS,
    ]

    def __init__(
        self, conflicts: Sequence[Any], *, added: bool, scrub: Scrub, person: Person,
        vault_names: Optional[Mapping[str, str]] = None,
        members: Optional[Mapping[str, tuple[str, str]]] = None,
    ) -> None:
        super().__init__()
        self._conflicts = tuple(conflicts)
        self._added = added
        self._scrub = scrub
        self._person = person
        self._vault_names = dict(vault_names or {})
        self._members = dict(members or {})

    def _heading_text(self) -> str:
        count = len(self._conflicts)
        if self._added:
            return trn(
                "This computer was added. {count} entry differs from what it trusts",
                "This computer was added. {count} entries differ from what it trusts",
                count=count,
            )
        return trn(
            "This computer's keys are saved. {count} entry differs from what it trusts",
            "This computer's keys are saved. {count} entries differ from what it trusts",
            count=count,
        )

    def _intro_text(self) -> str:
        askable = sum(1 for conflict in self._conflicts if conflict.askable)
        fixed = len(self._conflicts) - askable
        sentences = [
            tr("The computer that approved this one handed over what it trusts. "
               "Nothing here is replaced unless you tick it.") if askable else
            tr("The computer that approved this one handed over what it trusts. Nothing here is replaced."),
        ]
        if askable:
            sentences.append(trn("{count} can be replaced.", "{count} can be replaced.", count=askable))
        if fixed:
            sentences.append(trn("{count} can't be replaced.", "{count} can't be replaced.", count=fixed))
        if askable:
            sentences.append(tr("You are asked once."))
        if any(conflict.kind == "identity" for conflict in self._conflicts):
            sentences.append(tr("Names are what the service says: compare the safety number with the person."))
        return " ".join(sentences)

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield WorkspaceControls(tr("Vault"))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            with Vertical(id="vdf_content", classes="workspace-content"):
                yield Static(self._heading_text(), id="vdf_heading", classes="screen-title", markup=False)
                yield Static(self._intro_text(), id="vdf_intro", classes="screen-description", markup=False)
                with VerticalScroll(id="vdf_main"):
                    for index, conflict in enumerate(self._conflicts):
                        yield _Entry(
                            index, conflict, vault_name=self._vault_names.get(conflict.name, ""),
                            member=self._members.get(conflict.name), scrub=self._scrub, person=self._person)
                if any(conflict.askable for conflict in self._conflicts):
                    yield Static(Content.assemble(
                        (tr("Tick only what you can explain."), "bold"), " ",
                        tr("If you don't know why the two computers differ, keep what is here."),
                    ), id="vdf_advice")
                yield numbers_note()
                with ActionRow(id="vdf_actions"):
                    yield ActionButton(tr("Keep what is here"), "esc", id="vdf_keep")
                    yield Button("", id="vdf_replace", variant="warning")
        yield Footer()

    def on_mount(self) -> None:
        if self.is_being_dismantled():
            return
        self.query_one("#vdf_main", VerticalScroll).border_title = tr("Stored here and handed over")
        self._watch_lists()
        self._sync_replace()

    def _looked(self) -> None:
        self._sync_replace()

    def _has_numbers(self) -> bool:
        """Whether a replacement would have to be judged by a safety number."""
        return any(conflict.askable and conflict.kind in ("identity", "keys") for conflict in self._conflicts)

    def _ticked(self) -> list[Any]:
        return [
            entry.conflict for entry in self.query(_Entry)
            if entry.conflict.askable and any(box.value for box in entry.query(Checkbox))
        ]

    def _sync_replace(self) -> None:
        """The button counts the ticks, and waits until every row of the list was on screen."""
        try:
            box = self.query_one("#vdf_main", VerticalScroll)
            button = self.query_one("#vdf_replace", Button)
        except NoMatches:
            return
        more = box.max_scroll_y > 0
        ticked = len(self._ticked())
        if ticked and not self._read_to_end:
            box.border_subtitle = read_first_hint()
        else:
            box.border_subtitle = tr("Scroll for all details") if more else ""
        label = trn("Replace the {count} ticked entry", "Replace the {count} ticked entries", count=ticked)
        hidden = numbers_hidden(self.app) and self._has_numbers()
        button.display = bool(ticked) and not hidden
        button.disabled = not self._read_to_end
        for note in self.query(".numbers-hidden-note"):
            note.display = hidden
        if hidden and self.focused is button:
            self.query_one("#vdf_keep", Button).focus()
        if str(button.label) != label:
            button.label = label
            button.refresh(layout=True)
        self.query_one("#vdf_actions", ActionRow).fit()

    def on_checkbox_changed(self) -> None:
        self._sync_replace()

    def navigation_hold_reason(self) -> str | None:
        """The adding waits for this answer: leaving would leave it waiting for good."""
        return tr("Answer first: “Keep what is here” changes nothing.")

    def refresh_after_demo_toggle(self) -> None:
        for entry in self.query(_Entry):
            entry.redraw()
        self._sync_replace()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "vdf_keep":
            self.dismiss([])
        elif event.button.id == "vdf_replace" and self._read_to_end:
            if self._has_numbers() and refuse_hidden_numbers(self.app):
                return
            self.dismiss(self._ticked())
