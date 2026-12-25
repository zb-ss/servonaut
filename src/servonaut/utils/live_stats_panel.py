"""Presentation for the dashboard's live SSH metrics section."""

from __future__ import annotations

from rich.cells import cell_len

from servonaut.i18n import tr
from servonaut.utils.markup import escape_markup as escape
from servonaut.utils.live_stats import LiveStats


def stats_bar(pct: float | None, width: int = 12) -> str:
    """Render the dashboard's resource gauge."""
    if pct is None:
        return "[dim]" + "·" * width + "[/dim]"
    filled = max(0, min(width, round(pct / 100 * width)))
    color = "$text-success" if pct < 70 else ("$text-warning" if pct < 90 else "$text-error")
    return f"[{color}]{'█' * filled}[/{color}][dim]{'░' * (width - filled)}[/dim]"


# The server page's toggle_live key; a test keeps the two in step.
STOP_KEY = "w"


def format_live_stats(stats: LiveStats, *, note: str = tr("press [b]{key}[/b] to stop", key=STOP_KEY)) -> str:
    """Render a Linux resource snapshot without implying historical coverage."""
    cpu = f"{stats.cpu_pct:.0f}%" if stats.cpu_pct is not None else "?"
    memory = "?"
    if stats.mem_pct is not None:
        memory = f"{stats.mem_pct:.0f}% [dim]({stats.mem_used_mb}/{stats.mem_total_mb} MB)[/dim]"  # not-ui: unit
    loads = (stats.load_1m, stats.load_5m, stats.load_15m)
    load = " ".join(f"{value:.2f}" if value is not None else "?" for value in loads)
    disk = "?"
    if stats.disk_pct is not None:
        disk = f"{stats.disk_pct}% [dim]({stats.disk_used_gb}/{stats.disk_total_gb} GB)[/dim]"  # not-ui: unit
    uptime = escape(stats.uptime) if stats.uptime else "?"
    labels = (
        tr("CPU"), tr("RAM"), tr("Load"),
        # TRANSLATORS: how long the server has been running, as short as possible.
        tr("Up"),
    )
    width = max(cell_len(label) for label in labels)
    cpu_label, ram_label, load_label, up_label = (
        f"[dim]{label}{' ' * (width - cell_len(label))}[/dim]" for label in labels
    )
    return "\n".join((
        f"[bold]{tr('Live via SSH')}[/bold]  [dim]· {note}[/dim]",
        "",
        f"  {cpu_label} {stats_bar(stats.cpu_pct)} {cpu}",
        f"  {ram_label} {stats_bar(stats.mem_pct)} {memory}",
        f"  {load_label} {load}    [dim]{tr('Disk')}[/dim] {stats_bar(stats.disk_pct)} {disk}",
        f"  {up_label} {uptime}",
    ))
