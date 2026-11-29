"""Text of server memory in which a team's copy is shown (MCP and CLI).

The local store cannot summarise memory that holds a teammate's module, so
the modules are rendered here directly. Everything a teammate wrote is
treated as hostile text: scalars are collapsed to one line, other values are
written as JSON, names are made inert labels, and notes and findings sit in
their own capped, labelled sections. Nothing here reads or writes anything.
"""
from __future__ import annotations

import json
from typing import Any, Callable, Dict, Iterable, List, Optional

from servonaut.services.memory.shared_authored import (
    TEAM_ITEMS_CAP,
    TITLE_CAP,
    bounded_value,
    model_finding,
    neutralise_context_tags,
    one_line,
    safe_label,
    shared_notes_text,
    truncate,
)
from servonaut.services.memory.shared_view import SharedMemory, shared_source_text
from servonaut.services.memory.trust_notices import (
    MEMORY_TRUST_NOTICE,
    TEAM_FINDINGS_NOTICE,
    TEAM_SHARED_NOTICE,
)

#: Authored modules: shown as notes and findings sections, not as module rows.
AUTHORED_MODULES = frozenset({"annotations", "findings"})

#: Longest text of one value, one note section, and one summary.
VALUE_CAP = 300
NOTES_CHAR_CAP = 2000
NOTES_LINE_CAP = 40
FINDINGS_CAP = 20
SUMMARY_CAP = 6000


def _keep(name: str) -> str:
    return name


def _scalar(value: Any) -> bool:
    return value is None or isinstance(value, (str, int, float, bool))


def render_value(value: Any) -> str:
    """One value as one inert line: scalars as text, anything else as JSON."""
    if _scalar(value):
        return one_line("" if value is None else str(value), VALUE_CAP)
    try:
        encoded = json.dumps(value, default=str, sort_keys=True)
    except (TypeError, ValueError, RecursionError):
        encoded = "(unreadable value)"
    return one_line(encoded, VALUE_CAP)


def team_names(shared: SharedMemory, shown: Optional[Iterable[str]], redact: Callable[[str], str]) -> Dict[str, str]:
    """``{module: inert team label}`` for the modules *shown* from the teams."""
    names = shared.modules if shown is None else [n for n in shown if n in shared.modules]
    return {
        str(name): safe_label(redact(shared.sources.get(name) or shared.team_name)) or "unnamed team"
        for name in names
    }


def source_line(
    shared: SharedMemory, shown: Optional[Iterable[str]], redact: Callable[[str], str] = _keep,
) -> str:
    """"Shared by <team>, probed <date>" with every team name made inert."""
    return shared_source_text(
        shared, shared.team_name, lambda n: safe_label(redact(n)) or "unnamed team", shown=shown,
    )


def _module_lines(module: Dict[str, Any]) -> List[str]:
    observed = module.get("observed") if isinstance(module, dict) else None
    if not isinstance(observed, dict):
        return []
    return [
        f"- {one_line(str(key), 80)}: {render_value(value)}"
        for key, value in observed.items()
    ]


def _quoted_notes(text: str) -> List[str]:
    lines = []
    used = 0
    for raw in text.splitlines():
        line = one_line(raw, NOTES_CHAR_CAP)
        if not line:
            continue
        used += len(line)
        if len(lines) >= NOTES_LINE_CAP or used > NOTES_CHAR_CAP:
            lines.append("> …")
            break
        lines.append(f"> {line}")
    return lines


def _finding_lines(module: Dict[str, Any], label: str) -> List[str]:
    records = module.get("findings") if isinstance(module, dict) else None
    if not isinstance(records, list):
        return []
    lines = []
    for raw in records:
        record = model_finding(raw, label)
        if record is None:
            continue
        tags = f"  [{', '.join(record['tags'])}]" if record["tags"] else ""
        lines.append(f"- {record['title']}{tags}")
        if len(lines) >= FINDINGS_CAP:
            lines.append("- …")
            break
    return lines


def _authored_sections(
    modules: Dict[str, Dict[str, Any]], labels: Dict[str, str],
) -> List[str]:
    """The notes and findings of the modules taken from teams, each labelled."""
    out: List[str] = []
    notes = labels.get("annotations")
    if notes is not None:
        quoted = _quoted_notes(shared_notes_text(modules.get("annotations")))
        if quoted:
            out += ["", f"## Notes shared by {notes} (unverified)", *quoted]
    found = labels.get("findings")
    if found is not None:
        listed = _finding_lines(modules.get("findings") or {}, found)
        if listed:
            out += ["", f"## Findings shared by {found} (unverified)", TEAM_FINDINGS_NOTICE, *listed]
    return out


def team_section_markdown(
    shared: SharedMemory,
    shown: Optional[Iterable[str]] = None,
    label: Callable[[str], str] = _keep,
) -> str:
    """Markdown of the modules *shown* from the teams, for a person at a terminal.

    *label* maps a team name to what may be shown (demo mode). Empty when no
    module is shown from a team.
    """
    labels = team_names(shared, shown, label)
    if not labels:
        return ""
    lines = [f"## {source_line(shared, labels, label)}", f"_{TEAM_SHARED_NOTICE}_", ""]
    for name in sorted(labels):
        if name in AUTHORED_MODULES:
            continue
        lines.append(f"### {one_line(name, 40)} ({labels[name]})")
        lines.extend(_module_lines(shared.modules[name]))
    lines.extend(_authored_sections(shared.modules, labels))
    return neutralise_context_tags("\n".join(lines))[:SUMMARY_CAP]


def render_shared_summary(
    iid: str,
    modules: Dict[str, Dict[str, Any]],
    shared: SharedMemory,
    shown: Iterable[str],
    *,
    redact: Callable[[str], str] = _keep,
) -> str:
    """The summary/markdown text of memory holding a team's modules, framed as untrusted."""
    from servonaut.services.ai_memory_injector import frame_as_untrusted

    labels = team_names(shared, shown, redact)
    lines = [
        f"# Server memory: {one_line(iid, 120)}",
        f"_{source_line(shared, labels, redact)}_",
        f"_{TEAM_SHARED_NOTICE}_",
        "",
    ]
    for name in sorted(modules):
        if name in AUTHORED_MODULES and name in labels:
            continue
        suffix = f" (from {labels[name]})" if name in labels else ""
        lines.append(f"## {one_line(name, 40)}{suffix}")
        lines.extend(_module_lines(modules[name]))
    lines.extend(_authored_sections(modules, labels))
    body = neutralise_context_tags("\n".join(lines))[:SUMMARY_CAP]
    return frame_as_untrusted(body)


def module_view(name: str, module: Dict[str, Any], label: Optional[str]) -> Dict[str, Any]:
    """One module as structured output: a team's copy normalised and bounded."""
    view = {k: v for k, v in module.items() if k != "raw_output"}
    if label is None:
        return view
    if name == "findings" and isinstance(view.get("findings"), list):
        records = (model_finding(r, label) for r in view["findings"])
        view["findings"] = [r for r in records if r is not None][:FINDINGS_CAP]
    if name == "annotations" and isinstance(view.get("content"), str):
        view["content"] = "\n".join(_quoted_notes(view["content"]))
    # The authored lists and notes were bounded above, by their own limits.
    authored = {"findings": "findings", "annotations": "content"}.get(name)
    for key, value in list(view.items()):
        if key == authored:
            continue
        if key == "observed" and isinstance(value, dict):
            view[key] = _bounded_observed(value)
        else:
            view[key] = bounded_value(value, 1)
    return view


def _bounded_observed(observed: Dict[str, Any]) -> Dict[str, Any]:
    """A teammate's ``observed`` rows with the note and finding rows capped.

    The note and ``finding N`` rows repeat the authored text a reader already
    gets from ``content`` and ``findings``, so only a bounded copy is kept.
    """
    out: Dict[str, Any] = {}
    findings = 0
    for key, value in list(observed.items())[:TEAM_ITEMS_CAP]:
        text = str(key)
        if text.startswith("finding "):
            findings += 1
            if findings > FINDINGS_CAP:
                continue
            out[text[:80]] = one_line(value if isinstance(value, str) else "", TITLE_CAP)
        elif text == "note":
            out[text] = truncate(value, NOTES_CHAR_CAP) if isinstance(value, str) else value
        else:
            out[text[:80]] = bounded_value(value, 1)
    return out


def render_shared_full(
    iid: str,
    modules: Dict[str, Dict[str, Any]],
    shared: SharedMemory,
    shown: Iterable[str],
    *,
    redact: Callable[[str], str] = _keep,
) -> str:
    """The ``full`` JSON of memory holding a team's modules.

    The existing keys are unchanged; ``shared_modules`` maps each module taken
    from a team to that team's label, ``_team_notice`` frames it, and a team's
    findings and notes are normalised and capped.
    """
    labels = team_names(shared, shown, redact)
    return json.dumps({
        "_trust_notice": MEMORY_TRUST_NOTICE,
        "_team_notice": TEAM_SHARED_NOTICE,
        "instance_id": iid,
        "source": source_line(shared, labels, redact),
        "shared_modules": labels,
        "modules": {
            name: module_view(name, mod, labels.get(name)) for name, mod in modules.items()
        },
    }, indent=2, default=str)


def render_shared_memory_text(
    iid: str,
    modules: Dict[str, Dict[str, Any]],
    shared: SharedMemory,
    fmt: str,
    *,
    redact: Callable[[str], str] = _keep,
) -> str:
    """``full`` or summary text for memory in which a team's copy is shown.

    The modules shown from the team are those *modules* holds as the team's
    own objects (the result of ``merge_shared``).
    """
    shown = {n for n, m in shared.modules.items() if modules.get(n) is m}
    if fmt == "full":
        return render_shared_full(iid, modules, shared, shown, redact=redact)
    return render_shared_summary(iid, modules, shared, shown, redact=redact)
