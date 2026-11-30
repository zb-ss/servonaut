"""Text of server memory in which a team's copy is shown (MCP and CLI).

The local store cannot summarise memory that holds a teammate's module, so
the modules are rendered here directly. Everything a teammate wrote is
treated as hostile text: scalars are collapsed to one line, other values are
written as JSON, names are made inert labels, and notes and findings sit in
their own capped, labelled sections. Nothing here reads or writes anything.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from servonaut.services.memory.shared_authored import (
    BODY_CAP,
    TEAM_ITEMS_CAP,
    TITLE_CAP,
    bounded_value,
    model_finding,
    neutralise_context_tags,
    one_line,
    safe_label,
    truncate,
)
from servonaut.services.memory.shared_view import (
    AUTHORED_MODULES,
    SharedMemory,
    TeamMerge,
    authored_copies,
    shared_source_text,
    team_finding_items,
    team_notes,
    unreadable_notices,
)
from servonaut.services.memory.trust_notices import (
    FINDINGS_PROVENANCE_NOTICE,
    MEMORY_TRUST_NOTICE,
    TEAM_FINDINGS_NOTICE,
    TEAM_SHARED_NOTICE,
)

__all__ = ["AUTHORED_MODULES", "OwnAuthored"]

#: The fields of the user's own findings in structured output.
OWN_FINDING_FIELDS = ("id", "title", "body", "tags", "confidence", "source", "created_at")
#: Most of the user's own findings listed in structured output.
OWN_FINDINGS_CAP = 50

#: Longest text of one value, one note section, and one summary.
VALUE_CAP = 300
NOTES_CHAR_CAP = 2000
NOTES_LINE_CAP = 40
FINDINGS_CAP = 20
SUMMARY_CAP = 6000
#: Most characters of one teammate's notes in the markdown and full formats.
FULL_NOTES_CHAR_CAP = 50_000


def _keep(name: str) -> str:
    return name


def redaction_on(config_memory: Any) -> bool:
    """``memory.redaction_enabled``: only an explicit ``False`` turns it off."""
    return getattr(config_memory, "redaction_enabled", True) is not False


#: How deep :func:`scrub_output` goes. Past it a value is replaced by an
#: ellipsis, as bounding does (at a smaller depth), so redaction never depends
#: on the interpreter's recursion limit and never passes anything through.
SCRUB_DEPTH_CAP = 32


def scrub_output(value: Any, enabled: bool = True, _depth: int = 0) -> Any:
    """*value* (text, or JSON-like data) with secrets redacted in every string.

    Memory a team shares was redacted, if at all, on the sharer's computer
    under their settings; output that holds it is redacted again here when
    the reader's ``memory.redaction_enabled`` is on. Mapping keys are kept.
    Run it on whole texts and values, before they are quoted, cut or split
    into lines, so a secret spread over lines (a key block) is matched whole.
    """
    if not enabled:
        return value
    from servonaut.services.memory.redaction import default_redactor

    if isinstance(value, str):
        return default_redactor(value)
    if isinstance(value, (list, dict)) and _depth >= SCRUB_DEPTH_CAP:
        return "…"
    if isinstance(value, list):
        return [scrub_output(item, True, _depth + 1) for item in value]
    if isinstance(value, dict):
        return {key: scrub_output(item, True, _depth + 1) for key, item in value.items()}
    return value


@dataclass(frozen=True)
class OwnAuthored:
    """The user's own notes and findings for one server, shown before any team's.

    Attributes:
        notes: The notes file as stored (comments are removed when shown).
        findings: The user's findings, as the store lists them.
        finding_ids: Every id the user holds (superseded ones too), so a
            team's copy of one is not listed again.
    """

    notes: str = ""
    findings: Sequence[Dict[str, Any]] = ()
    finding_ids: frozenset = field(default_factory=frozenset)

    def finding_rows(self) -> List[Dict[str, Any]]:
        """The user's own findings as structured output (the fields recall gives).

        At most :data:`OWN_FINDINGS_CAP` of them, newest first as stored, each
        body cut to :data:`BODY_CAP`; :meth:`findings_left_out` says how many
        more there are (``recall_server_findings`` lists them all).
        """
        rows = []
        for f in [f for f in self.findings if isinstance(f, dict)][:OWN_FINDINGS_CAP]:
            row = {k: f.get(k) for k in OWN_FINDING_FIELDS}
            if isinstance(row.get("body"), str):
                row["body"] = truncate(row["body"], BODY_CAP)
            rows.append(row)
        return rows

    def findings_left_out(self) -> int:
        """How many own findings :meth:`finding_rows` leaves out."""
        return max(sum(1 for f in self.findings if isinstance(f, dict)) - OWN_FINDINGS_CAP, 0)

    def finding_fields(self, key: str = "findings") -> Dict[str, Any]:
        """``{key: rows}``, plus ``{key}_left_out`` when some were left out."""
        out: Dict[str, Any] = {key: self.finding_rows()}
        if self.findings_left_out():
            out[f"{key}_left_out"] = self.findings_left_out()
        return out

    @property
    def ids(self) -> frozenset:
        listed = {str(f.get("id")) for f in self.findings if isinstance(f, dict) and f.get("id")}
        return frozenset(listed | set(self.finding_ids))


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
    names = [n for n in names if n not in AUTHORED_MODULES]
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


def _module_lines(module: Dict[str, Any], cap: Optional[int] = None) -> List[str]:
    """One line per observed value; past *cap* values, one line says how many more."""
    observed = module.get("observed") if isinstance(module, dict) else None
    if not isinstance(observed, dict):
        return []
    items = list(observed.items())
    lines = [
        f"- {one_line(str(key), 80)}: {render_value(value)}"
        for key, value in (items if cap is None else items[:cap])
    ]
    if cap is not None and len(items) > cap:
        lines.append(f"- … ({len(items) - cap} more values; the full format has them all)")
    return lines


def _quoted_notes(text: str, *, full: bool = False) -> List[str]:
    """*text* as quoted lines, capped with a line saying so.

    The summary keeps :data:`NOTES_LINE_CAP` lines and :data:`NOTES_CHAR_CAP`
    characters; *full* (markdown) keeps far more, but a teammate's notes still
    stop at :data:`FULL_NOTES_CHAR_CAP` characters, so one copy cannot grow an
    answer without bound.
    """
    char_cap = FULL_NOTES_CHAR_CAP if full else NOTES_CHAR_CAP
    raw_lines = [one_line(raw, char_cap) for raw in text.splitlines()]
    raw_lines = [line for line in raw_lines if line]
    lines = []
    used = 0
    for index, line in enumerate(raw_lines):
        used += len(line)
        if (not full and len(lines) >= NOTES_LINE_CAP) or used > char_cap:
            left = len(raw_lines) - index
            where = "they are cut here" if full else "the markdown format has them all"
            lines.append(f"> … ({left} more line{'s' if left != 1 else ''}; {where})")
            break
        lines.append(f"> {line}")
    return lines


def _inert_labels(labels: Iterable[str], redact: Callable[[str], str]) -> str:
    shown = [safe_label(redact(label)) or "unnamed team" for label in labels]
    return "; ".join(dict.fromkeys(shown)) or "unnamed team"


def _team_finding_groups(
    shared: SharedMemory,
    own_ids: Iterable[str],
    redact: Callable[[str], str],
    threshold: Optional[float] = None,
    scrub: bool = False,
) -> List[Tuple[str, List[Dict[str, Any]]]]:
    """``[(inert label, normalised findings)]`` of every team copy, de-duplicated.

    Superseded findings are left out, as the user's own are; with a
    *threshold*, so are those below it (the titles index hides the user's
    own the same way).
    """
    groups: Dict[str, List[Dict[str, Any]]] = {}
    for label, raw in team_finding_items(shared, own_ids):
        shown = safe_label(redact(label)) or "unnamed team"
        record = model_finding(raw, shown, scrub)
        if record is None or record["superseded_by"]:
            continue
        if threshold is not None and (record["confidence"] or 0.0) < threshold:
            continue
        groups.setdefault(shown, []).append(record)
    return list(groups.items())


def _finding_title_lines(records: Sequence[Dict[str, Any]]) -> List[str]:
    lines = []
    for index, record in enumerate(records):
        if index >= FINDINGS_CAP:
            left = len(records) - index
            lines.append(f"- … ({left} more; recall_server_findings lists them all)")
            break
        tags = f"  [{', '.join(record['tags'])}]" if record["tags"] else ""
        lines.append(f"- {record['title']}{tags}")
    return lines


def team_authored_lines(
    shared: Optional[SharedMemory],
    own: Optional[OwnAuthored] = None,
    redact: Callable[[str], str] = _keep,
    *,
    threshold: Optional[float] = None,
    full: bool = False,
    scrub: bool = False,
) -> List[str]:
    """Every team's notes and findings, one labelled section per copy.

    *scrub* redacts secrets in them (``memory.redaction_enabled``).

    Notes already in the user's own text and findings the user holds (by
    id) are left out, and so are superseded findings and, with a
    *threshold*, those below it. Notes are quoted and, unless *full*,
    capped with a line saying so; findings are one-line titles under the
    team findings notice.
    """
    if shared is None:
        return []
    own = own or OwnAuthored()
    out: List[str] = []
    for notes in team_notes(shared, own.notes):
        # Redacted as one text before quoting, cutting or splitting: a secret
        # spread over lines (a key block) must be matched whole.
        quoted = _quoted_notes(scrub_output(notes.text, scrub), full=full)
        if quoted:
            label = _inert_labels(notes.labels, redact)
            out += ["", f"## Notes shared by {label} (unverified)", *quoted]
    for label, records in _team_finding_groups(shared, own.ids, redact, threshold, scrub):
        listed = _finding_title_lines(records)
        if listed:
            out += ["", f"## Findings shared by {label} (unverified)", TEAM_FINDINGS_NOTICE, *listed]
    shown_notices = shared.notices if out else unreadable_notices(shared.notices)
    if shown_notices:
        # This client's own notes about the copies (never a teammate's text).
        out = ["", *(f"Note: {n}" for n in shown_notices), *out]
    return scrub_output(out, scrub)


def _own_authored_lines(
    own: Optional[OwnAuthored], threshold: float, char_cap: int, *, full: bool = False,
) -> List[str]:
    """The user's own notes and findings index, as the own summary shows them.

    Unless *full*, notes longer than :data:`NOTES_CHAR_CAP` are cut with a
    line saying so.
    """
    from servonaut.services.memory.notes import notes_for_display

    if own is None:
        return []
    out: List[str] = []
    notes = notes_for_display(own.notes if isinstance(own.notes, str) else "")
    if notes:
        out += ["", "## Annotations"]
        if full or len(notes) <= NOTES_CHAR_CAP:
            out.append(notes)
        else:
            out += [truncate(notes, NOTES_CHAR_CAP),
                    "_(notes cut to fit the summary; the markdown format has them all)_"]
    from servonaut.services.ai_memory_injector import render_findings_index

    index = render_findings_index(list(own.findings), threshold, char_cap)
    if index:
        out += ["", "## Findings", FINDINGS_PROVENANCE_NOTICE, index]
    return out


def _pinned_lines(pins: Optional[Dict[str, Any]]) -> List[str]:
    """The user's own pinned values on a team's module, said to be the user's."""
    lines = []
    for key, entry in (pins or {}).items():
        value = entry.get("value") if isinstance(entry, dict) else entry
        lines.append(f"- {one_line(str(key), 80)} (pinned by you): {render_value(value)}")
    return lines


def _header_line(
    shared: SharedMemory, labels: Dict[str, str], redact: Callable[[str], str],
) -> str:
    """Where the teams' part comes from: the probed modules, else the authors."""
    line = source_line(shared, labels, redact) if labels else ""
    if line:
        return line
    names = [c.label for name in sorted(AUTHORED_MODULES) for c in authored_copies(shared, name)]
    return f"Shared by {_inert_labels(names, redact)}" if names else ""


def _merge_of(modules: Dict[str, Dict[str, Any]], shared: SharedMemory) -> TeamMerge:
    """A :class:`TeamMerge` for *modules* that hold a team's module objects as such."""
    from_team = {
        n: shared.sources.get(n) or shared.team_name
        for n, m in shared.modules.items()
        if n not in AUTHORED_MODULES and modules.get(n) is m
    }
    return TeamMerge(modules, from_team)


def _fit_modules(
    sections: List[Tuple[str, List[str]]], room: Optional[int],
) -> Tuple[List[str], List[str]]:
    """``(lines, omitted module names)``: whole module sections while they fit *room*.

    ``None`` means no limit. A module that does not fit is named, never cut.
    """
    lines: List[str] = []
    omitted: List[str] = []
    used = 0
    for name, section in sections:
        size = sum(len(line) + 1 for line in section)
        if room is not None and used + size > room:
            omitted.append(name)
            continue
        lines.extend(section)
        used += size
    return lines, omitted


def _omitted_line(names: List[str]) -> List[str]:
    if not names:
        return []
    shown = ", ".join(one_line(n, 40) for n in names)
    return ["", f"_(omitted to fit the summary: {shown}; the markdown and full formats have them)_"]


def _assemble(
    head: List[str], module_sections: List[Tuple[str, List[str]]], tail: List[str], full: bool,
) -> str:
    """*head*, the modules that fit, then *tail* (notes and findings, always kept).

    The summary keeps every notes and findings section (each has its own
    cap) and gives the modules what is left of :data:`SUMMARY_CAP`, naming
    any module it leaves out. ``full`` (the markdown format) keeps all.
    """
    reserved = sum(len(line) + 1 for line in head + tail) + 200
    room = None if full else max(SUMMARY_CAP - reserved, 0)
    modules, omitted = _fit_modules(module_sections, room)
    return neutralise_context_tags("\n".join(head + modules + _omitted_line(omitted) + tail))


def team_section_markdown(
    shared: SharedMemory,
    shown: Optional[Iterable[str]] = None,
    label: Callable[[str], str] = _keep,
    *,
    pinned: Optional[Dict[str, Dict[str, Any]]] = None,
    own: Optional[OwnAuthored] = None,
    threshold: Optional[float] = None,
    full: bool = False,
    scrub: bool = False,
) -> str:
    """Markdown of what the teams add, for a person at a terminal.

    The probed modules *shown* from the teams (default: all), then every
    team's notes and findings (those the user does not hold already, see
    *own*). *label* maps a team name to what may be shown (demo mode).
    *pinned* holds the user's own pinned values on a team's module, which
    are marked as the user's. Notes and findings are never cut to fit:
    modules are left out first, by name. *full* (markdown) keeps it all.
    Empty when the teams add nothing.
    """
    labels = team_names(shared, shown, label)
    authored = team_authored_lines(shared, own, label, threshold=threshold, full=full, scrub=scrub)
    if not labels and not authored:
        return ""
    head = [f"## {_header_line(shared, labels, label)}", f"_{TEAM_SHARED_NOTICE}_", ""]
    sections = [
        (name, [f"### {one_line(name, 40)} ({labels[name]})",
                *_module_lines(scrub_output(shared.modules[name], scrub), TEAM_ITEMS_CAP),
                *_pinned_lines((pinned or {}).get(name))])
        for name in sorted(labels)
    ]
    return _assemble(head, sections, authored, full)


def render_shared_summary(
    iid: str,
    modules: Dict[str, Dict[str, Any]],
    shared: SharedMemory,
    shown: Iterable[str],
    *,
    redact: Callable[[str], str] = _keep,
    pinned: Optional[Dict[str, Dict[str, Any]]] = None,
    own: Optional[OwnAuthored] = None,
    threshold: float = 0.6,
    char_cap: int = 1200,
    full: bool = False,
    scrub: bool = False,
) -> str:
    """The summary/markdown text of memory holding a team's part, framed as untrusted.

    The modules (each team one labelled, the user's pins marked as the
    user's), then the user's own notes and findings (*own*), then every
    team's notes and findings. The summary gives modules what is left of
    :data:`SUMMARY_CAP` after the notes and findings and names any module it
    leaves out; *full* (markdown) keeps everything, notes uncut.
    """
    from servonaut.services.ai_memory_injector import frame_as_untrusted

    labels = team_names(shared, shown, redact)
    head = [
        f"# Server memory: {one_line(iid, 120)}",
        f"_{_header_line(shared, labels, redact)}_",
        f"_{TEAM_SHARED_NOTICE}_",
        "",
    ]
    sections: List[Tuple[str, List[str]]] = []
    for name in sorted(modules):
        if name in AUTHORED_MODULES:
            continue
        suffix = f" (from {labels[name]})" if name in labels else ""
        section = [f"## {one_line(name, 40)}{suffix}"]
        if name in labels:
            section += _module_lines(scrub_output(shared.modules[name], scrub), TEAM_ITEMS_CAP)
            section += _pinned_lines((pinned or {}).get(name))
        else:
            section += _module_lines(modules[name])
        sections.append((name, section))
    tail = [
        *_own_authored_lines(own, threshold, char_cap, full=full),
        *team_authored_lines(shared, own, redact, threshold=threshold, full=full, scrub=scrub),
    ]
    return frame_as_untrusted(_assemble(head, sections, tail, full))


def team_authored_fields(
    shared: Optional[SharedMemory],
    own: Optional[OwnAuthored] = None,
    redact: Callable[[str], str] = _keep,
    scrub: bool = False,
) -> Dict[str, Any]:
    """The JSON keys of every team's notes and findings (``{}`` when none).

    ``team_annotations``: ``[{"shared_by", "content"}]`` with the notes
    quoted and capped; ``team_findings``: normalised, capped findings, each
    with its ``shared_by``. Both leave out what the user holds already.
    """
    if shared is None:
        return {}
    own = own or OwnAuthored()
    notes = [
        {"shared_by": _inert_labels(n.labels, redact),
         # Redacted whole before quoting and cutting (see team_authored_lines).
         "content": "\n".join(_quoted_notes(scrub_output(n.text, scrub)))}
        for n in team_notes(shared, own.notes)
    ]
    findings = [
        record
        for _label, records in _team_finding_groups(shared, own.ids, redact, None, scrub)
        for record in scrub_output(records[:FINDINGS_CAP], scrub)
    ]
    out: Dict[str, Any] = {}
    if notes:
        out["team_annotations"] = notes
    if findings:
        out["team_findings"] = findings
    out = scrub_output(out, scrub)
    shown_notices = shared.notices if out else unreadable_notices(shared.notices)
    if shown_notices:
        out["team_notices"] = list(shown_notices)
    if out:
        out["_team_notice"] = TEAM_SHARED_NOTICE
    return out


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
    pinned: Optional[Dict[str, Dict[str, Any]]] = None,
    own: Optional[OwnAuthored] = None,
    scrub: bool = False,
) -> str:
    """The ``full`` JSON of memory holding a team's part.

    *scrub* redacts secrets in what the teams supplied (never in the user's
    own modules, notes or findings).

    The existing keys are unchanged; ``shared_modules`` maps each probed
    module taken from a team to that team's label, ``pinned_by_you`` lists
    the user's own pinned keys kept on such a module, ``annotations`` holds
    the user's own notes, and ``team_annotations`` / ``team_findings`` every
    team's (see :func:`team_authored_fields`), under ``_team_notice``.
    """
    from servonaut.services.memory.notes import strip_comments

    labels = team_names(shared, shown, redact)
    notes = own.notes if own is not None and isinstance(own.notes, str) else ""
    out: Dict[str, Any] = {
        "_trust_notice": MEMORY_TRUST_NOTICE,
        "_team_notice": TEAM_SHARED_NOTICE,
        "instance_id": iid,
        "source": _header_line(shared, labels, redact),
        "shared_modules": labels,
        "modules": {
            name: (
                module_view(name, scrub_output(mod, scrub), labels[name]) if name in labels
                else module_view(name, mod, None)
            )
            for name, mod in modules.items() if name not in AUTHORED_MODULES
        },
    }
    pins = {n: sorted(str(k) for k in p) for n, p in (pinned or {}).items() if n in labels and p}
    if pins:
        out["pinned_by_you"] = pins
    if own is not None:
        out["annotations"] = strip_comments(notes) if notes.strip() else ""
        out.update(own.finding_fields())
    out.update(team_authored_fields(shared, own, redact, scrub))
    return json.dumps(out, indent=2, default=str)


def render_shared_memory_text(
    iid: str,
    modules: Dict[str, Dict[str, Any]],
    shared: SharedMemory,
    fmt: str,
    *,
    redact: Callable[[str], str] = _keep,
    merge: Optional[TeamMerge] = None,
    own: Optional[OwnAuthored] = None,
    threshold: float = 0.6,
    char_cap: int = 1200,
    scrub: bool = False,
) -> str:
    """``full`` or summary text for memory in which a team's part is shown.

    *merge* (from ``merge_team``) says which probed modules come from a team
    and which of the user's pins were kept on them; without it, the modules
    *modules* holds as the team's own objects are the team's.
    """
    merge = merge if merge is not None else _merge_of(modules, shared)
    shown = set(merge.from_team)
    if fmt == "full":
        return render_shared_full(
            iid, merge.modules, shared, shown, redact=redact, pinned=merge.pinned, own=own,
            scrub=scrub,
        )
    return render_shared_summary(
        iid, merge.modules, shared, shown, redact=redact, pinned=merge.pinned, own=own,
        threshold=threshold, char_cap=char_cap, full=fmt == "markdown", scrub=scrub,
    )
