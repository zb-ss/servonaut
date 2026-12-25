"""Forms that open inside a page, in place of its action buttons.

The buttons and the forms share one panel. A form that opened below the
buttons was out of sight in most terminals, so an open form takes the place of
the buttons, and a page that scrolls moves to the form. Closing the form
brings the buttons back.
"""

from __future__ import annotations

from textual.containers import Container


class InlineForm(Container):
    """One form of the page; it scrolls into view whenever it appears."""

    def on_show(self) -> None:
        # Sent once the layout has a place for the form. Any earlier, it still
        # has the position from the last time it was open.
        if self.display:
            self.scroll_visible(animate=False, immediate=True)


class InlineFormsMixin:
    """Opens one of a screen's forms at a time.

    The host names its forms (each an :class:`InlineForm`), the container of its
    action buttons and the table that gets the focus back.
    """

    INLINE_FORMS: tuple[str, ...] = ()
    INLINE_ACTIONS: str = ""
    INLINE_TABLE: str = ""

    def _form_open(self) -> bool:
        return any(self.query_one(f"#{form_id}").display for form_id in self.INLINE_FORMS)

    def _open_form(self, form_id: str, first: str) -> None:
        """Show *form_id* instead of the buttons and focus its widget *first*."""
        self._hide_all_forms()
        form = self.query_one(f"#{form_id}")
        self.query_one(f"#{self.INLINE_ACTIONS}").display = False
        form.display = True
        # The form brings itself into view, see InlineForm.
        self.query_one(f"#{first}").focus(scroll_visible=False)
        self.refresh_bindings()

    def _hide_all_forms(self) -> None:
        """Close whatever form is open and bring the buttons back."""
        focused = self.focused
        for form_id in self.INLINE_FORMS:
            form = self.query_one(f"#{form_id}")
            if focused is not None and form in focused.ancestors:
                self._focus_table()
            form.display = False
        self.query_one(f"#{self.INLINE_ACTIONS}").display = True
        self.refresh_bindings()

    def _focus_table(self) -> None:
        self.query_one(f"#{self.INLINE_TABLE}").focus()

    def _close_open_form(self) -> bool:
        """Close the open form and return to the table; False when none is open."""
        if not self._form_open():
            return False
        self._hide_all_forms()
        self._focus_table()
        return True
