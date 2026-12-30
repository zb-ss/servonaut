"""Who gets the vault key for the first time, shown before a key change is confirmed."""
from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from typing import Any

from textual.content import Content
from textual.widgets import Button, Input, Static

from servonaut.i18n import tr, trn
from servonaut.screens._numbers_hidden import numbers_hidden_sentence, refuse_hidden_numbers
from servonaut.screens._read_through import ReadThrough, read_first_hint
from servonaut.screens._vault_recovery_keys_part import _written_day
from servonaut.screens.confirm_action import ConfirmActionScreen
from servonaut.screens.vault_add_computer import two_lines
from servonaut.services.vault.display import NAME_LENGTH, shown_text
from servonaut.utils.markup import literal
from servonaut.utils.vault_demo import learn, stand_in
from servonaut.widgets.dialogs import DialogBody, DialogFrame, DialogNotificationSpace

# More than these are only counted.
_SHOWN = 8


class NamingConfirmScreen(ReadThrough, ConfirmActionScreen):
    """A typed confirmation that names who gets the vault key for the first time.

    With nobody to name it is the plain confirmation.  With somebody, the yes
    opens only after the whole list was on screen.
    """

    _LISTS = ("#modal_container DialogBody",)
    _people: Sequence[Mapping[str, Any]] = ()
    BINDINGS = [*ConfirmActionScreen.BINDINGS, *ReadThrough._SCROLL_BINDINGS]

    def _give_the_list_room(self) -> None:
        """Let the dialog take the whole height and drop what only repeats the buttons.

        Set on the widgets: the shared dialog rules would win over a rule of this screen.
        """
        frame = self.query_one(DialogFrame)
        frame.styles.height = frame.styles.max_height = "100%"
        frame.styles.padding = (0, 2)
        self.query_one(DialogNotificationSpace).display = False
        for selector in ("#severity_message", "#consequences_label"):
            self.query_one(selector).display = False
        for widget in (self.query_one("#modal_title"), *self.query(".consequence_item")):
            widget.styles.margin = 0

    def _lists(self) -> list[Any]:
        return super()._lists() if self._people else []  # nothing has to be read

    def name_first(self, people: Sequence[Mapping[str, Any]]) -> None:
        """The people to name; set before the screen is shown."""
        self._people = [person for person in people if isinstance(person, Mapping)]

    def _hidden(self) -> bool:
        return bool(getattr(self.app, "demo_mode", False))

    def _person(self, person: Mapping[str, Any]) -> str:
        learn(self.app, "person", person.get("name"))
        name = shown_text(person.get("name") or "", limit=NAME_LENGTH)
        if name:
            name = stand_in(self.app, "person", name)
        user = shown_text(person.get("user_id"))
        said = tr("{name} (user {user})", name=name, user=user) if name else tr("user {user}", user=user)
        since = person.get("new_since")
        if since:
            said = f"{said} · {tr('new on this computer since {day}', day=_written_day(since))}"
        number = tr("(hidden)") if self._hidden() else two_lines(str(person.get("safety_number") or ""))
        return f"{said}\n{number}"

    def _listed(self) -> str:
        entries = [self._person(person) for person in self._people[:_SHOWN]]
        more = len(self._people) - len(entries)
        if more > 0:
            entries.append(trn("and {count} more", "and {count} more", count=more))
        return "\n\n".join([
            tr("These people get this vault's key from this computer for the first time:"),
            *entries,
            tr("Compare a safety number with the person if you don't expect them here."),
        ])

    async def on_mount(self) -> None:  # the plain dialog's own runs as well
        if not self._people:
            return
        self._give_the_list_room()
        body = self.query_one("#modal_container").query_one(DialogBody)
        await body.mount(
            Static(literal(self._listed()), id="first_recipients"), before="#consequences_label")
        await self.query_one("#modal_container").mount(
            Static("", id="first_recipients_hint"), before="#severity_message")
        self._watch_lists()
        self._sync_confirm()

    def _numbers_unread(self) -> bool:
        """Somebody is named, and their number can't be compared now."""
        return bool(self._people) and self._hidden()

    def _hint(self) -> str | Content:
        if self._numbers_unread():
            return Content.styled(numbers_hidden_sentence(), "$warning")
        return "" if self._read_to_end else Content.styled(read_first_hint(), "$warning")

    def _looked(self) -> None:
        self.query_one("#first_recipients_hint", Static).update(self._hint())
        self._sync_confirm()

    def _sync_confirm(self) -> None:
        typed = self.query_one("#confirm_input", Input).value == self._confirm_text
        read = not self._people or self._read_to_end
        confirm = self.query_one("#btn_confirm", Button)
        confirm.disabled = not (typed and read)
        confirm.display = not self._numbers_unread()
        if self._numbers_unread() and self.focused is confirm:
            self.query_one("#btn_cancel", Button).focus()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id == "confirm_input" and self._numbers_unread():
            event.prevent_default()  # there is no yes to move to
            event.stop()
            refuse_hidden_numbers(self.app)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn_confirm" and self._numbers_unread():
            event.prevent_default()
            refuse_hidden_numbers(self.app)

    def on_input_changed(self, event: Input.Changed) -> None:
        event.prevent_default()  # the plain rule would open the button on the typed word alone
        if event.input.id == "confirm_input":
            self._sync_confirm()

    def refresh_after_demo_toggle(self) -> None:
        super().refresh_after_demo_toggle()
        for listed in self.query("#first_recipients").results(Static):
            listed.update(literal(self._listed()))
        if self._people:
            self._looked()
