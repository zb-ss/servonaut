"""The drawn questions of a vault key change.

Each shows what a service's question holds, grouped and in the screen's own
words; what the screen does not know it shows in the service's sentences.  All
of them answer like the plain dialog: "Not now" has the focus, and closing in
any other way is "not now".
"""
from __future__ import annotations

from collections.abc import Callable
from typing import Any, Optional

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.content import Content
from textual.widgets import Button, Checkbox, Footer, Static

from servonaut.i18n import tr, trc, trn
from servonaut.screens._button_keys import ButtonKeysMixin
from servonaut.screens._vault_questions import Answering, VaultQuestionModal
from servonaut.services.vault.display import safety_number
from servonaut.services.vault.removed_keys import short_id
from servonaut.utils.markup import literal
from servonaut.widgets.action_button import ActionButton, ActionRow
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.workspace.controls import WorkspaceControls
from servonaut.widgets.workspace.screen import WorkspaceScreen

# What the service says about a recovery key it cannot vouch for, in the screen's words.
_PROBLEMS = {
    "Nothing shows that it was given the current vault key.":  # not-ui: matches a service line
        lambda: tr("Nothing shows that it was given the current vault key."),
    "The note of who gave it access is wrong.":  # not-ui: matches a service line
        lambda: tr("The note of who gave it access is wrong."),
    "Its record cannot be checked.":  # not-ui: matches a service line
        lambda: tr("Its record cannot be checked."),
    "It is listed with other keys than the ones this computer checked before.":  # not-ui: matches a service line
        lambda: tr("It is listed with other keys than the ones this computer checked before."),
    "No identity of the owner known here signed it.":  # not-ui: matches a service line
        lambda: tr("No identity of the owner known here signed it."),
}
# The service's line that asks for the paper; the screen's field says it.
_TYPING = "Type its printed key"  # not-ui: matches a service line


def _read_first() -> str:
    return tr("Scroll through the whole list before you continue.")


def _key_stays() -> Content:
    return _choice(tr("Yes, keep it: it stays a recovery key of this vault."))


def _not_now() -> Content:
    """Not a question: plain also where the dialog's prompt is bold."""
    return Content.styled(
        tr("Not now: nothing changes, and the vault key is not changed until you answer."),
        "not bold",  # not-ui: a text style
    )


def _choice(sentence: str) -> Content:
    """A button and what it does, the button's words in bold."""
    words, colon, rest = sentence.partition(":")
    return Content.assemble((words + colon, "bold"), rest)


class _ReadThrough:
    """A yes that opens only once every row of a scrolling list was on screen.

    Jumping to the end leaves the rows in between unread.  The screen names the
    list, calls ``_watch_list`` on mount and reacts in ``_looked``.
    """

    _LIST = ""
    #: Every row of the list, at its present size, was on screen.
    _read_to_end = False
    _seen_size = (0, 0)
    # The arrows move through the list while the focus stays on a button.
    _SCROLL_BINDINGS = [
        Binding("up", "scroll_body(-1)", tr("Scroll"), key_display="↑↓"),
        Binding("down", "scroll_body(1)", tr("Scroll"), show=False),
        Binding("pageup", "scroll_page(-1)", tr("Page up"), show=False),
        Binding("pagedown", "scroll_page(1)", tr("Page down"), show=False),
        Binding("home", "scroll_end(-1)", tr("Top"), show=False),
        Binding("end", "scroll_end(1)", tr("End"), show=False),
    ]

    def _watch_list(self) -> None:
        self._seen_rows: set[int] = set()
        listed = self.query_one(self._LIST)
        for measure in ("scroll_y", "virtual_size", "show_vertical_scrollbar"):
            self.watch(listed, measure, self._queue_look)
        self._queue_look()

    def on_resize(self) -> None:
        self._queue_look()

    def _queue_look(self) -> None:
        if self.is_attached:
            self.call_after_refresh(self._look)

    def _look(self) -> None:
        """Note the rows now on screen."""
        for listed in self.query(self._LIST).results(VerticalScroll):
            height, size = listed.scrollable_content_region.height, listed.virtual_size
            if height <= 0 or size.height <= 0:
                return
            if (size.width, size.height) != self._seen_size:  # other lines than the ones seen
                self._seen_size, self._seen_rows = (size.width, size.height), set()
            top = round(listed.scroll_y)
            self._seen_rows.update(range(top, min(top + height, size.height)))
            self._read_to_end = len(self._seen_rows) >= size.height
            self._looked(listed)

    def _looked(self, listed: VerticalScroll) -> None:
        raise NotImplementedError

    def _scroll(self, rows: int) -> None:
        self.query_one(self._LIST, VerticalScroll).scroll_relative(y=rows, animate=False)

    def _page(self) -> int:
        return max(1, self.query_one(self._LIST).scrollable_content_region.height - 1)

    def action_scroll_body(self, direction: int) -> None:
        self._scroll(2 * direction)

    def action_scroll_page(self, direction: int) -> None:
        self._scroll(self._page() * direction)

    def action_scroll_end(self, direction: int) -> None:
        listed = self.query_one(self._LIST, VerticalScroll)
        listed.scroll_to(y=listed.max_scroll_y if direction > 0 else 0, animate=False)


class VaultKeepItemsScreen(_ReadThrough, ButtonKeysMixin, Answering, WorkspaceScreen):
    """Items kept only by a yes, grouped by who wrote them; a yes is for all of them.

    "Continue" opens once every person is ticked and every row of the list has
    been on screen.
    """

    CHAT_REFLOW = True
    CHAT_MIN_CONTENT_WIDTH = 64
    CONTENT_NARROW_WIDTH = 110
    AUTO_FOCUS = "#vkc_later"
    _LIST = "#vkc_people"

    DEFAULT_CSS = """
    VaultKeepItemsScreen #vkc_heading { height: auto; }
    VaultKeepItemsScreen #vkc_warning { height: auto; border: round $error; padding: 0 1; }
    VaultKeepItemsScreen #vkc_warning > Static { height: auto; }
    VaultKeepItemsScreen #vkc_notice { height: auto; }
    VaultKeepItemsScreen #vkc_people {
        height: 1fr; min-height: 5; border: round $border-blurred; padding: 0 1;
        border-title-color: $foreground; border-subtitle-color: $text-muted;
    }
    VaultKeepItemsScreen .vkc_person { height: auto; margin-bottom: 1; }
    VaultKeepItemsScreen .vkc_person > Static { height: auto; }
    VaultKeepItemsScreen #vkc_leave_out, VaultKeepItemsScreen #vkc_fixed { height: auto; }
    VaultKeepItemsScreen #vkc_hint { height: 1; }
    VaultKeepItemsScreen #vkc_actions { height: auto; }
    """

    BINDINGS = [
        Binding("escape", "press_button('vkc_later')", tr("Not now"), show=True),
        *_ReadThrough._SCROLL_BINDINGS,
        Binding("ctrl+s", "press_button('vkc_continue')", tr("Continue"), show=True),
    ]

    def __init__(
        self, question: Any, *, vault_name: Callable[[], str], show: Callable[[object], str],
        step: Optional[tuple[int, int]] = None, asked_again: bool = False,
        closed: Optional[Callable[[Any], None]] = None,
    ) -> None:
        super().__init__()
        self._question = question
        self._vault_name = vault_name
        self._show = show
        self._step = step
        self._asked_again = asked_again
        self._on_closed = closed
        self._reported = question.kind == "reported_items"
        people: dict[tuple[int, bytes], list[Any]] = {}
        for entry in question.items:
            author = (entry.question.author_user_id, entry.question.author_fingerprint)
            people.setdefault(author, []).append(entry)
        self._people = list(people.values())
        self._scrollable = False

    # -- what is shown ---------------------------------------------------------

    def _title(self) -> str:
        return tr("Change the vault key of “{vault}”", vault=self._vault_name())

    def _account_line(self) -> str:
        email = getattr(getattr(self.app, "auth_service", None), "account_email", "")
        return tr("Signed in as {email}", email=self._show(email)) if email else ""

    def _claims_report(self) -> bool:
        """Whether every item's author is marked as compromised; anything less is not said."""
        return self._reported and all(entry.question.author_compromised for entry in self._question.items)

    def _step_line(self) -> str:
        count = len(self._question.items)
        if self._claims_report():
            items = trn("{count} item of an identity that was reported as compromised.",
                        "{count} items of an identity that was reported as compromised.", count=count)
            what = f"{items} {tr('Asked apart from the others on purpose: one yes never covers both.')}"
        else:
            what = trn("{count} item needs your decision.", "{count} items need your decision.", count=count)
            if not self._reported and all(
                    entry.standing in ("viewer", "not_member") for entry in self._question.items):
                why = tr(
                    "They were last saved by people who can't write to this vault any more, and this computer has "
                    "not checked them before. Tick a person to keep their items.")
            else:
                why = tr("Tick a person to keep their items.")
            what = f"{what} {why}"
        if self._step is None:
            return what
        return f"{tr('Step {step} of {steps}', step=self._step[0], steps=self._step[1])} · {what}"

    def _person_name(self, entries: list[Any]) -> str:
        return self._as_name(entries[0].author_name)

    def _person_line(self, entries: list[Any]) -> str:
        count, standing = len(entries), entries[0].standing
        if standing == "own_earlier":
            return trn("You, with an earlier vault identity · {count} item",
                       "You, with an earlier vault identity · {count} items", count=count)
        if standing == "own":
            return trn("You, with the vault identity on this computer · {count} item",
                       "You, with the vault identity on this computer · {count} items", count=count)
        name = self._person_name(entries)
        if standing == "not_member" and not self._reported:
            return trn("{name} · is no longer a member · {count} item",
                       "{name} · is no longer a member · {count} items", count=count, name=name)
        if standing == "viewer" and not self._reported:
            return trn("{name} · is a viewer now · {count} item",
                       "{name} · is a viewer now · {count} items", count=count, name=name)
        return trn("{name} · {count} item", "{name} · {count} items", count=count, name=name)

    def _identity(self, entries: list[Any]) -> Content:
        first = entries[0].question
        number = self._hidden_in_demo(safety_number(first.author_fingerprint.hex()))
        parts = [Content.styled(self._person_line(entries), "bold")]
        if first.author_seen_before:
            parts.append(Content(tr("This computer has seen this identity before.")))
        else:
            parts.append(Content.styled(tr(
                "This computer has never seen this identity: the name is only what the service says."), "$warning"))
        parts.append(Content(tr("Safety number: {number}", number=number)))
        if any(entry.question.identity_here_differs for entry in entries):
            parts.append(Content.styled(tr(
                "This computer knows this person under another identity: the name is not confirmed."), "$warning"))
        if not self._reported and any(entry.question.author_compromised is None for entry in entries):
            parts.append(Content(tr("Whether this identity was ever reported is not known.")))
        return Content("\n").join(parts)

    def _items_text(self, entries: list[Any]) -> Content:
        lines: list[Content] = []
        for entry in entries:
            kind = entry.question.item_type
            if kind == "ssh_key":
                kind = trc("vault item type", "SSH key")
            elif kind == "secret":
                kind = trc("vault item type", "named secret")
            elif kind == "break_glass":
                kind = trc("vault item type", "emergency key")
            else:
                kind = trc("vault item type", "other item")
            lines.append(Content(f"  {self._as_name(entry.item_name)} · {kind}"))
            lines.extend(Content.styled(f"    {self._shown(reason)}", "$foreground-muted") for reason in entry.reasons)
        return Content("\n").join(lines)

    def _keep_words(self, entries: list[Any]) -> str:
        count = len(entries)
        if entries[0].standing in ("own", "own_earlier"):
            if self._claims_report():
                return trn("Keep this item of yours anyway", "Keep these {count} items of yours anyway", count=count)
            return trn("Keep this item of yours", "Keep these {count} items of yours", count=count)
        name = self._person_name(entries)
        if self._claims_report():
            return trn("Keep this item of {name} anyway", "Keep these {count} items of {name} anyway",
                       count=count, name=name)
        return trn("Keep this item of {name}", "Keep these {count} items of {name}", count=count, name=name)

    def _warning_lines(self) -> list[Content]:
        lines: list[Content] = []
        if self._claims_report():
            written: dict[str, int] = {}
            for entries in self._people:
                name = self._person_name(entries)
                written[name] = written.get(name, 0) + len(entries)
            for name, count in written.items():
                lines.append(Content.styled(tr("{name}'s identity was reported as compromised.", name=name), "bold"))
                lines.append(Content(trn(
                    "Somebody else may have written this item with {name}'s keys.",
                    "Somebody else may have written these items with {name}'s keys.", count=count, name=name)))
        lines.append(Content(trn(
            "Not sure it is what it should be? Don't keep it: delete it under Items and store it again from a copy "
            "you trust.",
            "Not sure they are what they should be? Don't keep them: delete them under Items and store them again "
            "from a copy you trust.", count=len(self._question.items))))
        return lines

    def _texts(self) -> dict[str, str | Content]:
        texts: dict[str, str | Content] = {
            "vkc_title": self._title(),
            "vkc_account": self._account_line(),
            "vkc_step": self._step_line(),
            "vkc_notice": Content.styled(self._asked_again_notice() if self._asked_again else "", "$warning"),
            "vkc_fixed": Content.styled(tr(
                "Not answered: the vault key is not changed, and the vault takes no new items or members."),
                "$warning"),
            "vkc_hint": Content.styled("" if self._read_to_end else _read_first(), "$warning"),
        }
        if self._reported:
            texts["vkc_warning_text"] = Content("\n").join(self._warning_lines())
        else:
            texts["vkc_leave_out"] = Content.styled(tr(
                "Not keeping somebody's items? Choose Not now, delete them under Items, then change the vault key "
                "again."), "$foreground-muted")
        return texts

    def compose(self) -> ComposeResult:
        texts = self._texts()

        def shown(name: str, **more: Any) -> Static:
            text = texts[name]
            return Static(text if isinstance(text, Content) else literal(text), id=name, **more)

        yield SafeHeader()
        yield WorkspaceControls(tr("Vault"))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            with Vertical(id="vkc_content", classes="workspace-content"):
                with Horizontal(id="vkc_heading"):
                    yield shown("vkc_title", classes="screen-title")
                    yield shown("vkc_account", classes="screen-status")
                yield shown("vkc_step", classes="screen-description")
                notice = shown("vkc_notice")
                notice.display = self._asked_again
                yield notice
                if self._reported:
                    warning = Vertical(shown("vkc_warning_text"), id="vkc_warning")
                    if self._claims_report():
                        warning.border_title = tr("Reported as compromised")
                    yield warning
                with VerticalScroll(id="vkc_people", can_focus=False) as people:
                    people.border_title = tr("Items that need your decision")
                    for number, entries in enumerate(self._people):
                        with Vertical(classes="vkc_person"):
                            yield Static(self._identity(entries), classes="vkc_identity")
                            yield Static(self._items_text(entries), classes="vkc_items")
                            yield Checkbox(literal(self._keep_words(entries)), id=f"vkc_keep_{number}", compact=True)
                if not self._reported:  # there the warning says it
                    yield shown("vkc_leave_out")
                yield shown("vkc_fixed")
                yield shown("vkc_hint")
                with ActionRow(id="vkc_actions"):
                    yield ActionButton(tr("Not now"), "esc", id="vkc_later")
                    yield ActionButton(
                        tr("Continue") if self._question.more_follow else tr("Change the vault key"),
                        "ctrl+s", id="vkc_continue", disabled=True)
        yield Footer()

    def on_mount(self) -> None:
        if not self.is_being_dismantled():
            self._watch_list()

    def _looked(self, people: VerticalScroll) -> None:
        """Say on the frame that there is more."""
        scrollable = people.max_scroll_y > 0
        people.border_subtitle = tr("Scroll for all details") if scrollable else ""
        if scrollable != self._scrollable:
            self._scrollable = scrollable
            self.refresh_bindings()
        self._sync_continue()

    def _sync_continue(self) -> None:
        ticked = all(box.value for box in self.query(Checkbox))
        self.query_one("#vkc_continue", Button).disabled = not (ticked and self._read_to_end)
        self.query_one("#vkc_hint", Static).update(self._texts()["vkc_hint"])

    def on_checkbox_changed(self, event: Checkbox.Changed) -> None:
        event.stop()
        self._sync_continue()

    # -- answering ---------------------------------------------------------------

    def check_action(self, action: str, parameters: tuple) -> bool | None:
        if action.startswith("scroll_") and not self._scrollable:
            return False
        return super().check_action(action, parameters)

    def navigation_hold_reason(self) -> str | None:
        """Leaving would strand the work that is waiting for the answer."""
        return tr("Answer the question first, or choose Not now.")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "vkc_later":
            event.stop()
            self._give(None)
        elif event.button.id == "vkc_continue":
            event.stop()
            self._give("yes")

    def refresh_after_demo_toggle(self) -> None:
        texts = self._texts()
        for name, text in texts.items():
            self.query_one(f"#{name}", Static).update(text if isinstance(text, Content) else literal(text))
        for person, entries in zip(self.query(".vkc_person"), self._people):
            person.query_one(".vkc_identity", Static).update(self._identity(entries))
            person.query_one(".vkc_items", Static).update(self._items_text(entries))
            person.query_one(Checkbox).label = literal(self._keep_words(entries))
        self._queue_look()


class VaultReturnedKeyModal(VaultQuestionModal):
    """A recovery key that vanished, or was to be removed, and is listed."""

    def __init__(self, question: Any, *, vault_name: Callable[[], str], **given: Any) -> None:
        super().__init__(question, **given)
        self._vault_name = vault_name

    def _yes_words(self) -> str:
        return tr("Yes, keep it")

    def _heading_text(self) -> str:
        kind = self._question.returned.kind
        if kind == "back":
            return tr("A recovery key is listed again. Is it yours?")
        if kind == "removal_refused":
            return tr("You wanted this recovery key removed, and the service refused")
        return tr("A removed recovery key is listed again")

    def _lines(self) -> Content:
        returned = self._question.returned
        values = {"key": self._hidden_in_demo(short_id(returned.escrow_id)), "vault": self._vault_name(),
                  "label": self._as_name(returned.label)}
        warning = Content.styled(tr(
            "Give it the new vault key only if you know where the printed key is and nobody else had it."), "$warning")
        if returned.kind == "back":
            said = (tr("“{label}” ({key}) was missing from “{vault}” and is listed again.", **values)
                    if returned.label else
                    tr("A recovery key without a readable label ({key}) was missing from “{vault}” and is listed "
                       "again.", **values))
            if not returned.owner:
                return Content("\n\n").join((Content(said), Content(tr(
                    "Only say yes if the vault's owner told you two things: that they still have this key, and that "
                    "they did not remove it."))))
            does = Content("\n").join((_key_stays(), Content(tr(
                "Don't know it? Choose Not now, then Remove key under Recovery keys."))))
            return Content("\n\n").join((Content(said), does))
        if returned.owner:
            warning = Content("\n\n").join((warning, _key_stays()))
        if not returned.label:  # nothing to call it by: the service's sentence names it
            return Content("\n\n").join((Content(super()._lines()), warning))
        if returned.kind == "removal_refused":
            said = tr("“{label}” ({key}) of “{vault}” is still listed. Keep it after all?", **values)
            return Content("\n\n").join((Content(said), warning))
        lines = [Content(
            tr("The service confirmed on {day} that “{label}” ({key}) was removed. Now it lists the key again and "
               "refuses to remove it. That should not happen.", day=self._shown(returned.confirmed_on), **values)
            if returned.confirmed_on else
            tr("This computer noted “{label}” ({key}) as removed, and the service lists it.", **values))]
        if returned.kept_on:
            lines.append(Content(tr("You kept it on {day}.", day=self._shown(returned.kept_on))))
        return Content("\n\n").join((*lines, warning))

    def _prompt(self) -> Content:
        return _not_now()


class VaultRecoveryKeyQuestionModal(VaultQuestionModal):
    """What happens to a recovery key that cannot simply get the new vault key."""

    def _heading_text(self) -> str:
        return tr("What happens to this recovery key?")

    def _lines(self) -> Content:
        recovery = self._question.recovery
        key = self._hidden_in_demo(short_id(recovery.escrow_id))
        label = recovery.label if recovery.label is not None else recovery.known_label
        lines = [tr("Vault recovery key “{label}” ({key}).", label=self._as_name(label), key=key) if label
                 else tr("Vault recovery key without a checked label ({key}).", key=key)]
        if recovery.known_label is None:
            lines.append(tr("This computer has never seen this recovery key."))
        said = list(self._question.lines)
        if self._question.type_to_keep:
            typing = next((at for at, line in enumerate(said) if line.startswith(_TYPING)), len(said))
            said = said[:typing]
        for line in said[1:]:  # the first names the key, which the screen said already
            known = _PROBLEMS.get(line)
            lines.append(known() if known else self._shown(line))
        may_keep, may_remove = self._offered()
        does: list[Content] = []
        if may_keep:
            does.append(_choice(tr("Keep it: it stays a recovery key of this vault.")))
        if may_remove:
            does.append(_choice(tr(
                "Remove it: the printed key stops working for good, and the vault key is changed right after.")))
        if self._question.type_to_keep and may_keep:  # the prompt is about the field there
            does.append(_not_now())
        blocks = [Content("\n".join(lines))]
        if does:
            blocks.append(Content("\n").join(does))
        return Content("\n\n").join(blocks)

    def _prompt(self) -> str | Content:
        may_keep, may_remove = self._offered()
        if (may_keep and self._question.type_to_keep) or not (may_keep or may_remove):
            return super()._prompt()
        return _not_now()


class VaultLeftOutModal(_ReadThrough, VaultQuestionModal):
    """Who gets no new vault key, before the key is changed without them."""

    _LIST = "DialogBody"
    _HOLDS_YES = True
    BINDINGS = list(_ReadThrough._SCROLL_BINDINGS)

    def on_mount(self) -> None:
        self._watch_list()

    def _hint_text(self) -> str:
        return "" if self._read_to_end else _read_first()

    def _looked(self, body: VerticalScroll) -> None:
        hint = self.query_one("#vault_question_hint", Static)
        # Once shown it keeps its row, so the buttons do not move under the pointer.
        hint.display = hint.display or not self._read_to_end
        hint.update(Content.styled(self._hint_text(), "$warning"))
        self.query_one("#vault_question_yes", Button).disabled = not self._read_to_end

    def _yes_words(self) -> str:
        return tr("Change the vault key")

    def _heading_text(self) -> str:
        return tr("Who gets no new vault key")

    def _lines(self) -> Content:
        question = self._question
        blocks: list[Content] = []
        if question.alone:
            blocks.append(Content.styled(tr(
                "Nobody but you gets the new key, although others can open the vault now."), "$warning"))
        groups: list[tuple[str, list[str]]] = [
            (tr("They can open the vault now and can't afterwards:"), []),
            (tr("They were waiting for access and still get none:"), []),
            (tr("They get no access until they update Servonaut:"), []),
        ]
        for person in question.left_out:
            if person.reason == "no_keys":  # a whole sentence already
                groups[2][1].append(self._shown(person.name))
                continue
            name = self._as_name(person.name)
            if person.reason == "waits_for_approval":
                row = tr("{name}: waits for your approval (Process grants asks about them)", name=name)
            elif person.reason == "other_identity_listed":
                row = tr("{name}: the service lists another vault identity for them", name=name)
            else:
                row = tr("{name}: can't be given a key as they are listed", name=name)
            groups[0 if person.holds else 1][1].append(row)
        blocks.extend(
            Content("\n").join((Content.styled(title, "bold"), *(Content(f"  {row}") for row in rows)))
            for title, rows in groups if rows)
        if question.unnamed:
            blocks.append(Content(trn(
                "{count} more holder of the current key is not in the member list.",
                "{count} more holders of the current key are not in the member list.", count=question.unnamed)))
        blocks.append(_choice(tr("Change the vault key: the people named here get no new key.")))
        return Content("\n\n").join(blocks)

    def _prompt(self) -> Content:
        return _not_now()
