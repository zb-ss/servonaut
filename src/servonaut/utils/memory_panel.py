"""Compact renderer for the cached server-memory snapshot.

Turns the ``{module: {observed: {...}, probed_at: ..., partial: ...}}`` dict
returned by ``MemoryService.get_all_modules`` into a few human-readable
styled lines for the server actions detail pane.  Pure and side-effect free so
it can be unit-tested without a live store.

Every observed value is built as ``Content`` and never parsed as markup
(probed strings can contain ``[`` sequences).
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple, Union

from rich.cells import cell_len
from textual.content import Content

from servonaut.i18n import tr
from servonaut.utils.markup import literal, message_content

# Runtimes the panel lists, in order, with the name it shows for each.
_RUNTIME_NAMES = (
    ("python", "Python"),  # not-ui: product name
    ("node", "Node"),  # not-ui: product name
    ("php", "PHP"),
    ("go", "Go"),  # not-ui: product name
    ("ruby", "Ruby"),  # not-ui: product name
)
# The label column is this wide, or as wide as the longest label shown.
_LABEL_WIDTH = 10


def human_age(probed_at_str: str) -> str:
    """Return a short age string ("5m", "2h", "3d") for an ISO timestamp."""
    if not probed_at_str:
        return "?"
    try:
        probed_at = datetime.fromisoformat(probed_at_str.rstrip("Z"))
        if not probed_at.tzinfo:
            probed_at = probed_at.replace(tzinfo=timezone.utc)
        secs = (datetime.now(tz=timezone.utc) - probed_at).total_seconds()
    except (ValueError, TypeError):
        return "?"
    if secs < 60:
        return tr("just now")
    if secs < 3600:
        return tr("{minutes}m ago", minutes=int(secs // 60))
    if secs < 86400:
        return tr("{hours}h ago", hours=int(secs // 3600))
    return tr("{days}d ago", days=int(secs // 86400))


def _val(observed: Dict[str, Any], key: str) -> Optional[str]:
    """Return a stripped string for *key* in *observed*, or ``None`` if empty."""
    raw = observed.get(key)
    if raw is None or raw == "" or raw == []:
        return None
    return str(raw)


def format_runtime(runtime: str, version: str) -> str:
    """Show a runtime as its name and version once: ``Python 3.11.2``.

    The runtimes probe stores what each runtime's own version command
    printed, and most of those already start with the runtime's name
    (``Python 3.11.2``, ``PHP 8.2.7``, ``go1.22.1``, ``ruby 3.2.2``) or a
    ``v`` (``v20.11.1``). Both are dropped before the display name is put
    in front, so every runtime reads the same way.

    Args:
        runtime: The probe's key for the runtime (``python``, ``node``...).
        version: The stored version string.

    Returns:
        Plain text (not markup-escaped).
    """
    names = dict(_RUNTIME_NAMES)
    number = re.sub(rf"^\s*{re.escape(runtime)}\s*", "", version, flags=re.IGNORECASE)
    number = re.sub(r"^v(?=\d)", "", number.strip())
    return f"{names.get(runtime, runtime)} {number}".rstrip()


def _newest_probed_at(modules: Dict[str, Dict[str, Any]]) -> str:
    """Return the most recent ``probed_at`` across all modules."""
    stamps = [
        str(data.get("probed_at", ""))
        for data in modules.values()
        if data.get("probed_at")
    ]
    return max(stamps) if stamps else ""


def render_memory_panel(modules: Dict[str, Dict[str, Any]], title: str = tr("Server Memory")) -> Content:
    """Render the cached-memory snapshot as styled content.

    Args:
        modules: Mapping returned by ``MemoryService.get_all_modules``.
        title: Heading shown above the snapshot.

    Returns:
        Content in which every probed value is shown literally. Empty
        modules give a build call-to-action.
    """
    if not modules:
        return Content.assemble(
            Content.styled(title, "bold"),
            "\n\n",
            Content.styled(tr("No memory cached yet."), "dim"),
            "\n",
            Content.from_markup(tr(
                "[dim]Press [bold]{key}[/bold] to build an AI-queryable fact cache "
                "(OS, disk, services, web stack…).[/dim]",
                key="m",
            )),
        )

    age = human_age(_newest_probed_at(modules))
    partial = any(data.get("partial") for data in modules.values())
    header = Content.assemble(
        Content.styled(title, "bold"),
        "  ",
        literal(f"· {age}", "dim"),
    )
    if partial:
        header = Content.assemble(header, "  ", Content.styled(tr("⚠ partial"), "$text-warning"))

    rows: List[Tuple[str, Content]] = []

    def row(label: str, *value: Union[str, Content]) -> None:
        rows.append((label, Content.assemble(*value)))

    def add(label: str, value: Optional[str]) -> None:
        if value:
            row(label, literal(value))

    def obs(module: str) -> Dict[str, Any]:
        return modules.get(module, {}).get("observed", {}) or {}

    # OS
    os_o = obs("os")
    add(tr("OS"), _val(os_o, "pretty_name") or _val(os_o, "id"))
    add(tr("Kernel"), _val(os_o, "kernel"))

    # Disk
    disk_o = obs("disk")
    pct = _val(disk_o, "pct_used")
    mount = _val(disk_o, "mount") or "/"
    if pct:
        row(tr("Disk"), message_content(
            tr("{percent} used [dim]({mount})[/dim]", percent="${percent}", mount="${mount}"),
            percent=pct, mount=mount,
        ))

    # Web stack
    web_o = obs("web_stack")
    web_bits = [
        literal(f"{name} {_val(web_o, name)}")
        for name in ("nginx", "apache")
        if _val(web_o, name)
    ]
    if web_bits:
        row(tr("Web"), _joined(web_bits))

    # Databases
    db_o = obs("databases")
    db_bits = []
    for engine, key in (("postgres", "postgres_version"), ("mysql", "mysql_version"),
                        ("mariadb", "mariadb_version"), ("redis", "redis_version"),
                        ("mongodb", "mongodb_version")):
        v = _val(db_o, key)
        if v:
            db_bits.append(literal(f"{engine} {v}"))
    if db_bits:
        row(tr("DB"), _joined(db_bits))

    # Runtimes
    rt_o = obs("runtimes")
    rt_bits = [
        literal(format_runtime(name, _val(rt_o, name)))
        for name, _label in _RUNTIME_NAMES
        if _val(rt_o, name)
    ]
    if rt_bits:
        row(tr("Runtime"), _joined(rt_bits))

    # Containers
    ct_o = obs("containers")
    dv = _val(ct_o, "docker_version")
    if dv:
        running = _val(ct_o, "docker_running")
        suffix = literal(f" {tr('({total} running)', total=running)}", "dim") if running else ""
        row("Docker", literal(dv), suffix)  # not-ui: product name

    if not rows:
        nothing = tr("No structured facts parsed (modules may be partial).")
        return Content.assemble(header, "\n\n", Content.styled(f"  {nothing}", "dim"))

    width = max(_LABEL_WIDTH, *(cell_len(label) for label, _value in rows))
    lines = [
        Content.assemble(
            "  ", Content.styled(label + " " * (width - cell_len(label)), "dim"), " ", value,
        )
        for label, value in rows
    ]
    return Content.assemble(header, "\n\n", Content("\n").join(lines))


def _joined(parts: List[Content]) -> Content:
    return Content(" · ").join(parts)
