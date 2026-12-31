"""The command palette with its own few words taken from the message catalogue.

Textual's palette finds and shows the commands; the words it brings along
itself (the hint in the search field, the line for an empty result and the
names of its built-in commands) are plain English inside Textual. They are
listed here once, so that they can be translated like every other text.
"""

from __future__ import annotations

from rich.align import Align
from rich.text import Text
from textual import command
from textual.app import SystemCommand
from textual.content import Content
from textual.system_commands import SystemCommandsProvider
from textual.theme import ThemeProvider
from textual.widgets.option_list import Option

from servonaut.i18n import tr

# Textual's own words -> ours. A word Textual adds later is shown as it is.
_BUILT_IN_WORDS = {
    "Theme": tr("Theme"),
    "Change the current theme": tr("Change the current theme"),
    "Quit": tr("Quit"),
    "Quit the application as soon as possible": tr("Quit the application as soon as possible"),
    "Keys": tr("Keys"),
    "Hide the keys and widget help panel": tr("Hide the keys and widget help panel"),
    "Show help for the focused widget and a summary of available keys": tr(
        "Show help for the focused widget and a summary of available keys"
    ),
    "Minimize": tr("Minimize"),
    "Minimize the widget and restore to normal size": tr(
        "Minimize the widget and restore to normal size"
    ),
    "Maximize": tr("Maximize"),
    "Maximize the focused widget": tr("Maximize the focused widget"),
    "Screenshot": tr("Screenshot"),
    "Save an SVG 'screenshot' of the current screen": tr(
        "Save an SVG 'screenshot' of the current screen"
    ),
}


def built_in_command(entry: SystemCommand) -> SystemCommand:
    """One of Textual's own commands with its name and help line translated."""
    return entry._replace(
        title=_BUILT_IN_WORDS.get(entry.title, entry.title),
        help=_BUILT_IN_WORDS.get(entry.help, entry.help),
    )


class PlainSystemCommandsProvider(SystemCommandsProvider):
    """The app's commands, with their names shown as they are.

    Textual reads a name as markup, in the opening list and in search results,
    and a name can hold the title of a connector.
    """

    async def discover(self) -> command.Hits:
        async for hit in super().discover():
            yield command.DiscoveryHit(
                Content(hit.text), hit.command, text=hit.text, help=hit.help,
            )

    async def search(self, query: str) -> command.Hits:
        matcher = self.matcher(query)
        for name, help_text, callback, *_ in self.app.get_system_commands(self.screen):
            if (score := matcher.match(name)) > 0:
                # Without a bracket nothing is markup, and every letter keeps
                # its place, so the marks found here fit the real name.
                marks = matcher.highlight(name.replace("[", "(")).spans
                yield command.Hit(
                    score, Content(name, spans=marks), callback, text=name, help=help_text,
                )


class CommandPalette(command.CommandPalette):
    """Textual's palette, with a translated line when nothing was found."""

    @classmethod
    def for_commands(cls) -> "CommandPalette":
        """The palette behind Ctrl+P."""
        return cls(id="--command-palette", placeholder=tr("Search for commands…"))

    @classmethod
    def for_themes(cls) -> "CommandPalette":
        """The list of themes behind the Theme command."""
        return cls(providers=[ThemeProvider], placeholder=tr("Search for themes…"))

    def _start_no_matches_countdown(self, search_value: str) -> None:
        """Say that nothing matches after a moment, as Textual does, in our words.

        Textual builds its line inside this method, so the method is replaced
        as a whole; a test types a search without results to keep the two in step.
        """
        self._stop_no_matches_countdown()

        def show_no_matches() -> None:
            if search_value:
                self.query_one(command.CommandList).add_option(Option(
                    Align.center(Text(tr("No matches found"), style="not bold")),  # not-ui: a style
                    disabled=True,
                    id=self._NO_MATCHES,
                ))
            self._list_visible = bool(search_value)

        self._no_matches_timer = self.set_timer(self._NO_MATCHES_COUNTDOWN, show_no_matches)


__all__ = ["CommandPalette", "PlainSystemCommandsProvider", "built_in_command"]
