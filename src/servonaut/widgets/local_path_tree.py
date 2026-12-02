"""Local filesystem tree with literal labels and observable directory loading."""

from __future__ import annotations

from pathlib import Path
from typing import Callable, Iterable

from rich.text import Text
from textual.widgets import DirectoryTree

from servonaut.utils.markup import single_line_text


class LocalDirectoryTree(DirectoryTree):
    """Display-only reuse; retain DirectoryTree's native loading and events."""

    def __init__(
        self, *args, directories_only: bool = False,
        scrub: Callable[[str], str] | None = None, **kwargs,
    ) -> None:
        super().__init__(*args, **kwargs)
        self._directories_only, self._scrub = directories_only, scrub

    def filter_paths(self, paths: Iterable[Path]) -> Iterable[Path]:
        return [
            path for path in paths
            if path.is_dir() or (not self._directories_only and path.is_file())
        ]

    def refresh_labels(self) -> None:
        self._clear_line_cache()
        self.refresh()

    def render_label(self, node, base_style, style) -> Text:
        original = node._label
        shown = single_line_text(original.plain)
        path = getattr(node.data, "path", None)
        if self._scrub is not None and path is not None and Path(path) == Path.home():
            shown = "~"
        elif self._scrub is not None:
            shown = self._scrub(shown)
        shown = single_line_text(shown)
        if shown == original.plain:
            return super().render_label(node, base_style, style)
        node._label = Text(shown)
        try:
            return super().render_label(node, base_style, style)
        finally:
            node._label = original
