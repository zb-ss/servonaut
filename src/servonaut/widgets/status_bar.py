"""Status bar widget for Servonaut v2.0."""

from __future__ import annotations
from typing import Optional
from datetime import timedelta

from textual.widgets import Static

from servonaut.i18n import tr


class StatusBar(Static):
    """Status bar showing the cache age and the demo badge."""

    _note = ""

    def __init__(self) -> None:
        """Initialize status bar."""
        super().__init__("")
        self._cache_age: Optional[timedelta] = None
        self._note = ""
        self._update_display()

    def set_note(self, note: str) -> None:
        """Show a short fixed-words note, or nothing for ``""``."""
        if note != self._note:
            self._note = note
            self._update_display()

    def update_cache_age(self, age: Optional[timedelta]) -> None:
        """Update cache age display.

        Args:
            age: Cache age as timedelta, or None if no cache.
        """
        self._cache_age = age
        self._update_display()

    def _update_display(self) -> None:
        """Update the status bar display text."""
        parts = []

        # The count and the filter live in the list's own summary line.
        if self._note:
            parts.append(self._note)

        # Cache age
        if self._cache_age is not None:
            age_str = self._format_age(self._cache_age)
            parts.append(tr("Cache: {age}", age=age_str))

        # Demo mode badge
        try:
            if self.app.demo_mode:
                # TRANSLATORS: badge shown while demo mode hides real names
                parts.append(tr("[bold $background on $warning] DEMO [/bold $background on $warning]"))
        except Exception:
            # app may not be mounted yet during early initialization
            pass

        self.update(" | ".join(parts))

    def _format_age(self, age: timedelta) -> str:
        """Format cache age as human-readable string.

        Args:
            age: Cache age as timedelta.

        Returns:
            Formatted string like "2m 30s" or "1h 5m".
        """
        total_seconds = int(age.total_seconds())

        if total_seconds < 60:
            return tr("{seconds}s ago", seconds=total_seconds)
        elif total_seconds < 3600:
            minutes = total_seconds // 60
            seconds = total_seconds % 60
            return tr("{minutes}m {seconds}s ago", minutes=minutes, seconds=seconds)
        else:
            hours = total_seconds // 3600
            minutes = (total_seconds % 3600) // 60
            return tr("{hours}h {minutes}m ago", hours=hours, minutes=minutes)
