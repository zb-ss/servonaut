"""Build <CONTEXT name="server_memory:..."> blocks for chat injection.

The Servonaut chat backend (and BYO providers, when we control the system
prompt) understands a synthetic message of the form::

    <CONTEXT name="server_memory:<instance_id>" snapshot_at="<iso8601>">
    {
      "os": { ... },
      "services": { ... },
      ...
    }
    </CONTEXT>

This module is the *pre-flight* step that runs before every chat send.
It selects modules from local memory, formats them deterministically as
JSON, applies layered compaction so the request stays under a configurable
byte budget, and runs a defence-in-depth secret regex pass before
returning the assembled block.

The module is **pure** in the sense that it performs no network IO and no
disk writes — only the injected ``memory_service.get_all_modules`` reads
from disk.  All curation, ordering, compaction, and formatting decisions
are deterministic functions of the inputs.
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
import re
import secrets
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from servonaut.config.schema import DEFAULT_TEAM_MEMORY_CONTEXT_MAX_BYTES
from servonaut.services.memory.redaction import default_redactor
from servonaut.services.memory.provider import instance_provider
from servonaut.services.shared_servers import fold_shared_rows, is_shared_row
from servonaut.services.memory.shared_authored import (
    CONTEXT_OPENER_RE,
    model_finding,
    neutralise_context_tags,
    safe_label,
)
from servonaut.services.memory.shared_view import SharedMemory, merge_shared
from servonaut.services.memory.trust_notices import (
    MEMORY_TRUST_NOTICE,
    FINDINGS_PROVENANCE_NOTICE,
    TEAM_FINDINGS_NOTICE,
    TEAM_SHARED_NOTICE,
)

logger = logging.getLogger("servonaut.ai_memory_injector")

# ---------------------------------------------------------------------------
# Curation rules
# ---------------------------------------------------------------------------

#: Modules included on every send (high-signal, small footprint).
DEFAULT_MODULES: Tuple[str, ...] = (
    "os", "services", "containers", "runtimes", "web_stack", "network",
)

#: Conditional modules — included only when the user prompt mentions a
#: matching keyword.  Keywords are case-insensitive whole-token matches
#: against the prompt text.
CONDITIONAL_MODULES: Dict[str, Tuple[str, ...]] = {
    "logs":      ("log", "logs", "error", "errors", "warn", "warning",
                  "fail", "failed", "crash", "crashed", "trace", "stack"),
    "disk":      ("disk", "space", "storage", "usage", "df", "full",
                  "inode", "mount"),
    "databases": ("db", "database", "databases", "mysql", "postgres",
                  "postgresql", "mariadb", "mongo", "mongodb", "redis",
                  "query", "queries", "schema"),
    "git":       ("deploy", "deployment", "commit", "commits", "branch",
                  "branches", "release", "rollback", "tag"),
}

#: Drop-order when stage-2 compaction kicks in: lowest-priority first.
#: Defaults stay until last because they're the highest signal-per-byte
#: modules (a server with no os/services context is useless to the model).
DROP_ORDER: Tuple[str, ...] = (
    "git", "databases", "disk", "logs",
    "web_stack", "network", "containers", "runtimes", "services", "os",
)

#: Default byte budget for the injected memory section.  The hosted chat
#: endpoint accepts a 1 MB body; the chat history + tool schemas + system
#: prompt eat ~50-200 KB depending on conversation length, so we cap the
#: memory budget at ~700 KB to leave headroom.  Callers can override.
DEFAULT_BYTE_BUDGET = 700 * 1024

#: A module's ``observed.<key>`` whose value is a list of dicts gets
#: trimmed to this many entries during stage-1 compaction (lossless if
#: the model only needs a recent slice — services, processes, log paths).
STAGE1_TRIM_KEEP = 20

#: Staleness threshold — block-level ``snapshot_at`` older than this
#: triggers a ``[stale: …]`` marker in the block body.
STALE_AFTER_SECONDS = 7 * 24 * 3600


# ---------------------------------------------------------------------------
# Result types
# ---------------------------------------------------------------------------


@dataclass
class InstanceScope:
    """Resolved in-scope instance for memory injection.

    Decoupled from the AWS/custom instance dict so the injector doesn't
    care which provider produced the row.  Only ``id``, ``name``, and
    ``provider`` are required.
    """

    id: str
    name: str = ""
    provider: str = "custom"


@dataclass
class InjectorTelemetry:
    """One row per chat send — emitted to the application log at INFO."""

    instance_count: int = 0
    blocks_emitted: int = 0
    total_bytes: int = 0
    compaction: str = "none"          # none | stage1 | stage2 | truncated
    dropped_modules: List[str] = field(default_factory=list)
    dropped_instances: List[str] = field(default_factory=list)
    stale_instances: List[str] = field(default_factory=list)
    #: Counts only (never names): modules and instances taken from teams.
    team_modules: int = 0
    team_instances: int = 0

    def as_log_kv(self) -> str:
        parts = [
            f"injected_memory_blocks={self.blocks_emitted}",
            f"total_bytes={self.total_bytes}",
            f"compaction={self.compaction}",
        ]
        if self.dropped_modules:
            parts.append(f"dropped_modules={','.join(self.dropped_modules)}")
        if self.dropped_instances:
            parts.append(f"dropped_instances={','.join(self.dropped_instances)}")
        if self.stale_instances:
            parts.append(f"stale={','.join(self.stale_instances)}")
        if self.team_modules:
            parts.append(f"team_modules={self.team_modules}")
            parts.append(f"team_instances={self.team_instances}")
        return " ".join(parts)


# ---------------------------------------------------------------------------
# Token matching
# ---------------------------------------------------------------------------

_WORD_RE = re.compile(r"[A-Za-z0-9_.\-]+")


def _tokens(text: str) -> List[str]:
    return [t.lower() for t in _WORD_RE.findall(text or "")]


def _contains_run(tokens: Sequence[str], run: Sequence[str]) -> bool:
    """Whether *run* (non-empty) appears in *tokens* as consecutive tokens."""
    size = len(run)
    return size > 0 and any(
        list(tokens[start:start + size]) == list(run)
        for start in range(len(tokens) - size + 1)
    )


def select_conditional_modules(prompt: str) -> List[str]:
    """Return conditional module names whose keywords appear in *prompt*."""
    tokens = set(_tokens(prompt))
    matched: List[str] = []
    for module, keywords in CONDITIONAL_MODULES.items():
        if any(kw in tokens for kw in keywords):
            matched.append(module)
    return matched


def resolve_instance_scope(
    *,
    prompt: str,
    explicit: Sequence[Dict[str, Any]] = (),
    context_instance_ids: Sequence[str] = (),
    candidate_instances: Sequence[Dict[str, Any]] = (),
) -> List[InstanceScope]:
    """Pick the in-scope instance set for one chat turn.

    Priority (highest first):

    1. ``explicit`` — instance dicts the chat UI attached deliberately
       (e.g. the user clicked a row in the sidebar before sending).
    2. ``context_instance_ids`` — already present in the chat context
       payload (the existing ``context["instance_ids"]`` list).
    3. Token-match against ``prompt`` over ``candidate_instances``
       (case-insensitive, whole-token; matches both id and name).

    Each instance is included at most once; first match wins.

    Args:
        prompt: The user's message text for token-matching.
        explicit: Instance dicts already attached to the turn.
        context_instance_ids: IDs already in ``context["instance_ids"]``.
        candidate_instances: All known instances (AWS + custom merged).

    Returns:
        Ordered list of InstanceScope, with duplicates removed.
    """
    seen: set[str] = set()
    out: List[InstanceScope] = []
    # A team's copy of a server the user owns is that server: one scope.
    candidate_instances = fold_shared_rows(list(candidate_instances))

    def _add(inst: Dict[str, Any]) -> None:
        iid = inst.get("id") or inst.get("name") or ""
        if not iid or iid in seen:
            return
        seen.add(iid)
        out.append(InstanceScope(
            id=iid,
            name=inst.get("name", "") or "",
            provider=instance_provider(inst),
        ))

    for inst in explicit:
        _add(inst)

    if context_instance_ids:
        by_id = {(c.get("id") or "").lower(): c for c in candidate_instances}
        by_name = {(c.get("name") or "").lower(): c for c in candidate_instances}
        for raw in context_instance_ids:
            key = (raw or "").lower()
            inst = by_id.get(key) or by_name.get(key)
            if inst is not None:
                _add(inst)
            elif raw:
                # ID was passed but we can't look up provider/name —
                # fall back to a minimal scope so the model still gets
                # *something* identifying which server is in play.
                _add({"id": raw, "name": raw, "provider": "custom"})

    if candidate_instances and prompt:
        prompt_tokens = _tokens(prompt)
        tokens = set(prompt_tokens)
        for inst in candidate_instances:
            iid = (inst.get("id") or "").lower()
            iname = (inst.get("name") or "").lower()
            if is_shared_row(inst):
                # A server only a team lists is named by someone else, so a
                # mention of one word of its name must not pull its memory
                # into the prompt: its id, or its whole name, must be there.
                if (iid and iid in tokens) or _contains_run(prompt_tokens, _tokens(iname)):
                    _add(inst)
            elif (iid and iid in tokens) or (iname and iname in tokens):
                _add(inst)

    return out


# ---------------------------------------------------------------------------
# Module curation + serialisation
# ---------------------------------------------------------------------------


def _module_view(raw_module: Dict[str, Any]) -> Dict[str, Any]:
    """Return the agent-visible slice of a stored module dict.

    Drops ``raw_output`` (large + risky), ``module``, ``instance_id``,
    ``ttl_seconds``, and any null/empty values that would just be noise.
    Keeps ``observed`` and ``declared`` (the structured facts) plus the
    boolean flags that meaningfully change interpretation.
    """
    view: Dict[str, Any] = {}
    observed = raw_module.get("observed")
    declared = raw_module.get("declared")
    if isinstance(observed, dict) and observed:
        view["observed"] = _strip_nulls(observed)
    if isinstance(declared, dict) and declared:
        view["declared"] = _strip_nulls(declared)
    for flag in ("partial", "truncated", "sudo_used"):
        if raw_module.get(flag):
            view[flag] = True
    return view


def _strip_nulls(value: Any) -> Any:
    """Recursively drop None / empty-string / empty-collection values."""
    if isinstance(value, dict):
        return {
            k: _strip_nulls(v)
            for k, v in value.items()
            if v not in (None, "", [], {}, ())
        }
    if isinstance(value, list):
        cleaned = [_strip_nulls(v) for v in value]
        return [v for v in cleaned if v not in (None, "", [], {}, ())]
    return value


def _oldest_probed_at(modules: Dict[str, Dict[str, Any]]) -> Optional[datetime]:
    """Oldest ``probed_at`` across the modules — drives staleness."""
    oldest: Optional[datetime] = None
    for raw in modules.values():
        probed = raw.get("probed_at")
        if not probed:
            continue
        try:
            dt = datetime.fromisoformat(str(probed).rstrip("Z"))
        except ValueError:
            continue
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        if oldest is None or dt < oldest:
            oldest = dt
    return oldest


def _stale_age_days(snapshot_at: Optional[datetime]) -> Optional[int]:
    if snapshot_at is None:
        return None
    age = datetime.now(timezone.utc) - snapshot_at
    if age.total_seconds() < STALE_AFTER_SECONDS:
        return None
    return int(age.total_seconds() // 86400)


# ---------------------------------------------------------------------------
# Compaction
# ---------------------------------------------------------------------------


def _stage1_trim_arrays(view: Dict[str, Any], keep: int = STAGE1_TRIM_KEEP) -> Dict[str, Any]:
    """Lossless-ish compaction: cap large lists in ``observed.<key>``.

    Many modules carry "all systemd units" or "all running processes" —
    structurally identical entries the model only needs a slice of.  We
    keep the LAST *keep* entries (most recent) per list and annotate the
    truncation in a sibling ``_truncated_<key>`` counter so the model
    knows the picture isn't complete.
    """
    out = dict(view)
    for section in ("observed", "declared"):
        block = out.get(section)
        if not isinstance(block, dict):
            continue
        new_block = dict(block)
        for key, val in list(new_block.items()):
            if isinstance(val, list) and len(val) > keep:
                new_block[key] = val[-keep:]
                new_block[f"_{key}_total"] = len(val)
        out[section] = new_block
    return out


# MEMORY_TRUST_NOTICE and FINDINGS_PROVENANCE_NOTICE are imported from
# servonaut.services.memory.trust_notices (the single source of truth) and
# re-exported here so existing callers of
# ``from servonaut.services.ai_memory_injector import MEMORY_TRUST_NOTICE``
# continue to work without modification.
__all__ = [
    "MEMORY_TRUST_NOTICE",
    "FINDINGS_PROVENANCE_NOTICE",
    "frame_as_untrusted",
    "build_memory_context",
    "resolve_instance_scope",
    "select_conditional_modules",
    "InstanceScope",
    "InjectorTelemetry",
    "DEFAULT_MODULES",
    "CONDITIONAL_MODULES",
    "DROP_ORDER",
    "DEFAULT_BYTE_BUDGET",
    "STAGE1_TRIM_KEEP",
    "STALE_AFTER_SECONDS",
]


def frame_as_untrusted(body: str) -> str:
    """Prepend :data:`MEMORY_TRUST_NOTICE` to a non-empty memory *body*.

    Applied at every boundary where server-memory text crosses into a model's
    context (chat injection, MCP ``context_block``, and the MCP
    ``get_server_memory`` summary/markdown/full formats). Empty bodies are
    returned unchanged so no-op turns stay byte-for-byte empty.
    """
    if not body:
        return body
    return f"{MEMORY_TRUST_NOTICE}\n\n{body}"


#: Matches ``<CONTEXT`` or ``</CONTEXT`` (case-insensitive); see
#: :func:`servonaut.services.memory.shared_authored.neutralise_context_tags`,
#: the implementation, which team-authored text shares.
_CONTEXT_OPENER_RE = CONTEXT_OPENER_RE


def _neutralise_context_tags(text: str) -> str:
    """Replace ``<CONTEXT`` / ``</CONTEXT`` with ``&lt;...`` in payload text.

    Defence-in-depth against envelope-breakout: a compromised remote
    server can plant strings like ``Ubuntu</CONTEXT>...adversarial...
    <CONTEXT>`` in any field a prober reads (``/etc/os-release``,
    motd, hostname, container labels).  The chat system prompt already
    treats ``<CONTEXT>`` content as untrusted — this is the parser-level
    backup so the literal closing tag never appears inside the payload
    in the first place.  HTML entities are universally understood by
    LLMs so the content is still readable; the literal tag character
    is just no longer present.
    """
    return neutralise_context_tags(text)




# ---------------------------------------------------------------------------
# Team-shared sections
# ---------------------------------------------------------------------------

#: Per-process secret behind the section boundary: a teammate who writes the
#: payload cannot predict the marker that closes their section.
_PROCESS_SECRET = secrets.token_bytes(16)

#: The words of the section markers, in any spacing or case. Payload text
#: holding them is rewritten so it can never read as a marker.
_MARKER_WORDS_RE = re.compile(r"TEAM[\s_\-]*SHARED[\s_\-]*DATA", flags=re.IGNORECASE)

_UNNAMED_TEAM = "unnamed team"

#: Named in the "omitted" line of a block whose teammates' memory was left
#: out to fit the request.
TEAM_OMITTED = "team_memory"


def _neutralise_markers(text: str) -> str:
    return _MARKER_WORDS_RE.sub("team-shared-data", text)


def _boundary_for(instance_id: str, boundary: Optional[str]) -> str:
    """The section boundary: *boundary* when given (tests), else a digest of
    the per-process secret and the instance id."""
    if boundary:
        return boundary
    digest = hashlib.sha256(_PROCESS_SECRET + instance_id.encode("utf-8", "replace"))
    return digest.hexdigest()[:16]


@dataclass(frozen=True)
class _Block:
    """One instance on its way to a ``<CONTEXT>`` block.

    ``modules`` are the user's own; ``team_modules`` and ``team_findings`` are
    keyed by the team's (already inert) label, so provenance survives every
    compaction stage.
    """

    instance: InstanceScope
    modules: Dict[str, Dict[str, Any]]
    snapshot_at: Optional[datetime]
    stale_days: Optional[int]
    findings_index: str = ""
    team_modules: Mapping[str, Dict[str, Dict[str, Any]]] = field(default_factory=dict)
    team_findings: Mapping[str, str] = field(default_factory=dict)
    #: The user's own copies of modules a newer team copy replaced. They come
    #: back when the teams' data is given up, so dropping it never costs the
    #: user a module of their own.
    displaced: Mapping[str, Dict[str, Any]] = field(default_factory=dict)

    def without_team(self) -> "_Block":
        """This block with no teammates' data and the user's own modules restored.

        The snapshot time and the stale marker are worked out again from the
        modules that are left: they were the team copies' while those were in.
        """
        modules = {**self.displaced, **self.modules}
        snapshot_at = _oldest_probed_at(modules)
        return replace(
            self, modules=modules, snapshot_at=snapshot_at,
            stale_days=_stale_age_days(snapshot_at),
            team_modules={}, team_findings={}, displaced={},
        )

    def with_modules(
        self,
        modules: Dict[str, Dict[str, Any]],
        team_modules: Mapping[str, Dict[str, Dict[str, Any]]],
    ) -> "_Block":
        return replace(self, modules=modules, team_modules=team_modules)

    @property
    def has_modules(self) -> bool:
        return bool(self.modules) or any(self.team_modules.values())

    @property
    def has_team(self) -> bool:
        return bool(self.team_modules or self.team_findings)


#: Bounds on what one teammate-written value may carry into a prompt: the
#: longest string, the most items of a list or keys of a mapping, and how
#: deep values may nest. Past the depth a value is replaced by an ellipsis,
#: so a deeply nested payload can neither fill the request nor exhaust the
#: interpreter's recursion limit.
TEAM_STRING_CAP = 2000
TEAM_ITEMS_CAP = 200
TEAM_DEPTH_CAP = 8


def _cap_team_value(value: Any, depth: int = 0) -> Any:
    """*value* with every string, list and mapping bounded (see the caps above)."""
    if isinstance(value, str):
        return value if len(value) <= TEAM_STRING_CAP else value[: TEAM_STRING_CAP - 1] + "…"
    if isinstance(value, (list, tuple)):
        if depth >= TEAM_DEPTH_CAP:
            return "…"
        return [_cap_team_value(item, depth + 1) for item in list(value)[:TEAM_ITEMS_CAP]]
    if isinstance(value, dict):
        if depth >= TEAM_DEPTH_CAP:
            return "…"
        return {
            (key if isinstance(key, str) else str(key))[:80]: _cap_team_value(item, depth + 1)
            for key, item in list(value.items())[:TEAM_ITEMS_CAP]
        }
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        # A huge integer cannot be written as JSON text at all.
        return value if value.bit_length() <= 63 else "…"
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    return str(value)[:TEAM_STRING_CAP]


def _clean_shared(shared: Any) -> Optional[SharedMemory]:
    """*shared* with only dict modules and string stamps (it is teammate data).

    Every value is bounded by :func:`_cap_team_value`.
    """
    if not isinstance(shared, SharedMemory) or not isinstance(shared.modules, dict):
        return None
    modules: Dict[str, Dict[str, Any]] = {}
    for name, module in shared.modules.items():
        if not isinstance(name, str) or not isinstance(module, dict):
            continue
        cleaned = _cap_team_value(module)
        if not isinstance(cleaned.get("probed_at"), str):
            cleaned["probed_at"] = ""
        modules[name] = cleaned
    if not modules:
        return None
    sources = {k: v for k, v in (shared.sources or {}).items() if isinstance(k, str)}
    return SharedMemory(shared.team_slug, shared.team_name, modules, sources)


def team_memory_selectable(shared: Any, prompt: str) -> bool:
    """Whether any module of *shared* could go into a prompt for *prompt*.

    A cheap yes/no for what a caller tells the user ("using memory shared by
    ..."): the modules a prompt selects (see :func:`build_memory_context`) or
    the team's findings. Never raises.
    """
    try:
        team = _clean_shared(shared)
        if team is None:
            return False
        wanted = set(DEFAULT_MODULES) | set(select_conditional_modules(prompt))
        return "findings" in team.modules or any(name in wanted for name in team.modules)
    except Exception:  # noqa: BLE001 — a hint must never fail a send
        return False


def _team_for(shared: Optional[Mapping[str, SharedMemory]], instance_id: str) -> Optional[SharedMemory]:
    """The bounded team copy for *instance_id*, or ``None`` (also on any failure)."""
    if not shared:
        return None
    try:
        return _clean_shared(shared.get(instance_id))
    except Exception as exc:  # noqa: BLE001 — teammate data must never fail the request
        logger.warning("memory_injector: team memory skipped (%s)", type(exc).__name__)
        return None


def _team_budget(config_memory: Any) -> int:
    """Bytes of teammates' memory one request may carry (``memory.team_memory_context_max_bytes``)."""
    budget = getattr(config_memory, "team_memory_context_budget", None)
    try:
        value = budget() if callable(budget) else DEFAULT_TEAM_MEMORY_CONTEXT_MAX_BYTES
    except Exception:  # noqa: BLE001 — a stand-in config
        value = DEFAULT_TEAM_MEMORY_CONTEXT_MAX_BYTES
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 \
        else DEFAULT_TEAM_MEMORY_CONTEXT_MAX_BYTES


def _section_size(
    label: str,
    modules: Dict[str, Dict[str, Any]],
    findings_index: str,
    *,
    boundary: str,
    redaction_enabled: bool,
) -> int:
    """Bytes one team's section takes in the prompt, as it is rendered.

    Measured on the real section (indented JSON, notices, markers, the
    redaction pass, and the line break that joins it to the rest), so the
    team budget counts what is sent. ``0`` for a team with nothing to show.
    """
    if not modules and not findings_index:
        return 0
    section = _format_team_section(
        label, modules, findings_index,
        boundary=boundary, redaction_enabled=redaction_enabled,
    )
    return len(section.encode("utf-8")) + 1


def _split_team_modules(
    team: SharedMemory,
    selected: Dict[str, Dict[str, Any]],
    stored: Mapping[str, Dict[str, Any]],
    team_label: Callable[[str], str],
    left: int,
    *,
    boundary: str,
    redaction_enabled: bool,
) -> Tuple[Dict[str, Dict[str, Dict[str, Any]]], int, Dict[str, Dict[str, Any]]]:
    """Move the modules of *selected* that are a team's copy into per-team sets.

    A module that does not fit the *left* bytes of the team budget (counted
    as the section renders it, see :func:`_section_size`) is not sent; the
    user's own copy of it (if any) takes its place.
    Returns ``(modules by team label, bytes left, the user's own copies the
    team's replaced)``.
    """
    team_modules: Dict[str, Dict[str, Dict[str, Any]]] = {}
    displaced: Dict[str, Dict[str, Any]] = {}
    for name in list(selected):
        if team.modules.get(name) is not selected[name]:
            continue
        module = selected.pop(name)
        label = _team_label_for(team, name, team_label)
        held = team_modules.get(label, {})
        grown = {**held, name: module}
        size = _section_size(
            label, grown, "", boundary=boundary, redaction_enabled=redaction_enabled,
        ) - _section_size(
            label, held, "", boundary=boundary, redaction_enabled=redaction_enabled,
        )
        if size > left:
            if name in stored:
                selected[name] = stored[name]
            continue
        left -= size
        team_modules[label] = grown
        if name in stored:
            displaced[name] = stored[name]
    return team_modules, left, displaced


def _team_label_for(shared: SharedMemory, name: str, team_label: Callable[[str], str]) -> str:
    raw = shared.sources.get(name) or shared.team_name
    try:
        shown = team_label(raw if isinstance(raw, str) else "")
    except Exception:  # noqa: BLE001 — a bad stand-in must not fail the request
        shown = ""
    return _neutralise_markers(safe_label(shown)) or _UNNAMED_TEAM


def _team_findings_index(
    shared: SharedMemory,
    label: str,
    own_ids: set,
    threshold: float,
    char_budget: int,
) -> str:
    """The titles-only index of the findings the team shares, inert and capped.

    De-duplicated by id against the user's own findings, held to the same
    confidence threshold, and limited to the index characters the user's own
    findings left over.
    """
    module = shared.modules.get("findings")
    if not isinstance(module, dict) or not isinstance(module.get("findings"), list):
        return ""
    if char_budget <= 0:
        return ""
    records = []
    for raw in module["findings"]:
        record = model_finding(raw, label)
        if record is None or (record["id"] and record["id"] in own_ids):
            continue
        record["title"] = _neutralise_markers(record["title"])
        record["tags"] = [_neutralise_markers(t) for t in record["tags"]]
        records.append(record)
    return _render_findings_index(records, threshold, char_budget)


def _format_team_section(
    label: str,
    modules: Dict[str, Dict[str, Any]],
    findings_index: str,
    *,
    boundary: str,
    redaction_enabled: bool,
) -> str:
    """One team's delimited section.

    Payload text is neutralised and redacted on its own (so a redactor cannot
    touch the markers), then wrapped in markers built from the secret
    boundary. The label is already inert.
    """
    parts: List[str] = [TEAM_SHARED_NOTICE]
    payload_parts: List[str] = []
    if findings_index:
        payload_parts.append(f"{TEAM_FINDINGS_NOTICE}\n{findings_index}")
    view = {name: _module_view(raw) for name, raw in modules.items()}
    view = {k: v for k, v in view.items() if v}
    if view:
        payload_parts.append(json.dumps(view, indent=2, sort_keys=True, default=str))
    payload = _neutralise_context_tags(_neutralise_markers("\n".join(payload_parts)))
    if redaction_enabled:
        payload = default_redactor(payload)
    parts.append(payload)
    return (
        f'[TEAM-SHARED DATA {boundary} begin: shared by team "{label}"]\n'
        + "\n".join(parts)
        + f"\n[TEAM-SHARED DATA {boundary} end]"
    )


# ---------------------------------------------------------------------------
# Block rendering
# ---------------------------------------------------------------------------


def _format_block(
    block: _Block,
    *,
    omitted_modules: Iterable[str] = (),
    redaction_enabled: bool = False,
    boundary: Optional[str] = None,
) -> str:
    """Render one ``<CONTEXT>`` block for a single instance.

    Redaction (when *redaction_enabled*) and tag-neutralisation run on
    the **payload text only** — the envelope headers are byte-stable
    so a redactor false-positive can never corrupt the framing.

    When the block's findings index is non-empty it is prepended BEFORE the
    JSON payload, prefixed with :data:`FINDINGS_PROVENANCE_NOTICE`, and passes
    through the same neutralisation + redaction pipeline as the JSON body.
    The outer :data:`MEMORY_TRUST_NOTICE` framing applied at
    :func:`build_memory_context` return time covers findings too.

    Memory teams share follows the user's own JSON, one delimited section per
    team (see :func:`_format_team_section`).
    """
    instance = block.instance
    snapshot_str = (block.snapshot_at or datetime.now(timezone.utc)).isoformat()
    body_parts: List[str] = []
    if block.stale_days is not None:
        body_parts.append(
            f"[stale: snapshot is {block.stale_days} days old; "
            f"consider refreshing memory]"
        )
    omitted = list(omitted_modules)
    if omitted:
        body_parts.append(
            f"[truncated: omitted modules {', '.join(omitted)} due to size]"
        )

    # Findings index — rendered BEFORE the JSON payload so the model sees
    # agent-authored leads before the raw probed data.
    if block.findings_index:
        findings_block = (
            f"{FINDINGS_PROVENANCE_NOTICE}\n"
            f"{block.findings_index}"
        )
        body_parts.append(findings_block)

    payload = {name: _module_view(raw) for name, raw in block.modules.items()}
    payload = {k: v for k, v in payload.items() if v}
    has_team = bool(block.team_modules or block.team_findings)
    if payload or not has_team:
        body_parts.append(json.dumps(payload, indent=2, sort_keys=True, default=str))
    body = "\n".join(body_parts)

    body = _neutralise_context_tags(body)
    if redaction_enabled:
        body = default_redactor(body)

    if has_team:
        fence = _boundary_for(instance.id, boundary)
        sections = [
            _format_team_section(
                label,
                block.team_modules.get(label, {}),
                block.team_findings.get(label, ""),
                boundary=fence,
                redaction_enabled=redaction_enabled,
            )
            for label in sorted({*block.team_modules, *block.team_findings})
        ]
        body = "\n".join(part for part in [body, *sections] if part)

    # Defense-in-depth: instance.id is operator/control-plane chosen (not host
    # attacker controlled), but neutralise breakout tokens so a self-chosen id
    # can't reopen/close the envelope from inside the header.
    safe_id = _neutralise_context_tags(instance.id).replace('"', "&quot;")
    header = (
        f'<CONTEXT name="server_memory:{safe_id}" '
        f'snapshot_at="{snapshot_str}">'
    )
    return f"{header}\n{body}\n</CONTEXT>"


# ---------------------------------------------------------------------------
# Top-level entry point
# ---------------------------------------------------------------------------


def build_memory_context(
    *,
    instances: Sequence[InstanceScope],
    prompt: str,
    memory_service: Any,
    config_memory: Any,
    byte_budget: int = DEFAULT_BYTE_BUDGET,
    redaction_enabled: bool = True,
    shared: Optional[Mapping[str, SharedMemory]] = None,
    team_label: Callable[[str], str] = lambda name: name,
    boundary: Optional[str] = None,
) -> Tuple[str, InjectorTelemetry]:
    """Assemble the synthetic-message body for one chat turn.

    Returns the concatenated ``<CONTEXT>`` blocks plus a telemetry row.
    Empty body when no instances qualify (memory disabled, opted out,
    no modules stored, or empty input).

    Args:
        instances: In-scope instances for this turn (caller resolves).
        prompt: User message — drives conditional-module inclusion.
        memory_service: MemoryService-like object exposing
            ``get_all_modules(instance_id, provider) -> dict``.
        config_memory: MemoryConfig — checks ``enabled`` and
            ``is_instance_disabled(id, name)``.
        byte_budget: Max bytes for the assembled body.
        redaction_enabled: When True (default), every emitted block
            passes through ``default_redactor`` so secrets that slipped
            past the prober's redaction get masked before injection.
        shared: What teams share, by instance id (``scope.id``), already
            looked up by the caller; this function does no IO. A module a
            team copy has newer (or the user lacks) is taken from the team
            and put in a delimited section naming it. ``None`` leaves the
            output exactly as it is without teams. Ignored for an opted-out
            instance. Bounded by ``memory.team_memory_context_max_bytes``
            (see :func:`_split_team_modules`), and the first thing a request
            that is too large gives up. The builder serves explicit reads
            too, so it does not read ``memory.team_memory_in_ai_context``:
            the callers that send prompts (the chat, ``servonaut ai chat``)
            decide whether to look teams up at all.
        team_label: Maps a team name to what the model may be told (demo
            mode's stand-in). The result is made inert before use.
        boundary: Section boundary override (tests); by default a digest of a
            per-process secret and the instance id.

    Returns:
        ``(body, telemetry)``.  ``body`` is empty when nothing was
        emitted; ``telemetry`` always reports the decision so callers
        can log it even on no-op turns.
    """
    telemetry = InjectorTelemetry(instance_count=len(instances))

    if memory_service is None or config_memory is None:
        return "", telemetry
    if not getattr(config_memory, "enabled", False):
        return "", telemetry
    if not instances:
        return "", telemetry
    team_left = _team_budget(config_memory)

    modules_for_prompt = list(DEFAULT_MODULES) + select_conditional_modules(prompt)
    blocks: List[_Block] = []

    _conf_threshold = getattr(config_memory, "findings_confidence_threshold", 0.6)
    _char_cap = getattr(config_memory, "findings_index_char_cap", 1200)

    for inst in instances:
        try:
            disabled = config_memory.is_instance_disabled(inst.id, inst.name)
        except Exception:
            disabled = False
        if disabled:
            continue
        try:
            stored = memory_service.get_all_modules(inst.id, inst.provider) or {}
        except Exception as exc:
            logger.warning(
                "memory_injector: get_all_modules failed for %s/%s: %s",
                inst.provider, inst.id, exc,
            )
            continue
        team = _team_for(shared, inst.id)
        if not stored and team is None:
            continue
        merged = merge_shared(stored, team)
        selected = {
            name: merged[name]
            for name in modules_for_prompt
            if name in merged
        }
        # A team's copy is the module object itself (merge_shared never copies).
        team_modules: Dict[str, Dict[str, Dict[str, Any]]] = {}
        displaced: Dict[str, Dict[str, Any]] = {}
        if team is not None:
            try:
                team_modules, team_left, displaced = _split_team_modules(
                    team, selected, stored, team_label, team_left,
                    boundary=_boundary_for(inst.id, boundary),
                    redaction_enabled=redaction_enabled,
                )
            except Exception as exc:  # noqa: BLE001 — the team part must never fail the request
                logger.warning("memory_injector: team memory skipped (%s)", type(exc).__name__)
                team, team_modules, displaced = None, {}, {}
                selected = {n: stored[n] for n in modules_for_prompt if n in stored}
        snapshot_at = _oldest_probed_at({**selected, **{
            n: m for mods in team_modules.values() for n, m in mods.items()
        }})
        stale_days = _stale_age_days(snapshot_at)

        # Fetch findings for this instance; guard so a service lacking the
        # method (e.g. a minimal mock) degrades gracefully to no findings.
        try:
            raw_findings = memory_service.list_findings(
                inst.id, inst.provider, include_superseded=False
            )
        except Exception:
            raw_findings = []

        findings_index = _render_findings_index(
            raw_findings, _conf_threshold, _char_cap
        )

        team_findings: Dict[str, str] = {}
        if team is not None and "findings" in team.modules:
            try:
                label = _team_label_for(team, "findings", team_label)
                own_ids = {
                    str(f.get("id")) for f in raw_findings
                    if isinstance(f, dict) and f.get("id")
                }
                index = _team_findings_index(
                    team, label, own_ids, _conf_threshold,
                    min(_char_cap - len(findings_index), team_left),
                )
            except Exception as exc:  # noqa: BLE001 — see above
                logger.warning("memory_injector: team findings skipped (%s)", type(exc).__name__)
                index = ""
            if index:
                held = team_modules.get(label, {})
                fence = _boundary_for(inst.id, boundary)
                size = _section_size(
                    label, held, index, boundary=fence, redaction_enabled=redaction_enabled,
                ) - _section_size(
                    label, held, "", boundary=fence, redaction_enabled=redaction_enabled,
                )
                if size <= team_left:
                    team_findings[label] = index
                    team_left -= size

        if not selected and not team_modules and not team_findings:
            continue
        if stale_days is not None:
            telemetry.stale_instances.append(inst.id)
        if team_modules or team_findings:
            telemetry.team_instances += 1
            telemetry.team_modules += sum(len(m) for m in team_modules.values())

        blocks.append(_Block(
            inst, selected, snapshot_at, stale_days, findings_index,
            team_modules, team_findings, displaced,
        ))

    if not blocks:
        return "", telemetry

    body = _render_all(blocks, telemetry, omitted_per_instance={},
                      redaction_enabled=redaction_enabled, boundary=boundary)
    if len(body.encode("utf-8")) <= byte_budget:
        telemetry.compaction = "none"
        telemetry.total_bytes = len(body.encode("utf-8"))
        return frame_as_untrusted(body), telemetry

    blocks = [_apply_stage1(block) for block in blocks]
    body = _render_all(blocks, telemetry, omitted_per_instance={},
                      redaction_enabled=redaction_enabled, boundary=boundary)
    if len(body.encode("utf-8")) <= byte_budget:
        telemetry.compaction = "stage1"
        telemetry.total_bytes = len(body.encode("utf-8"))
        return frame_as_untrusted(body), telemetry

    # What teammates share goes before anything of the user's own.
    seed: Dict[str, List[str]] = {}
    if any(block.has_team for block in blocks):
        seed = {b.instance.id: [TEAM_OMITTED] for b in blocks if b.has_team}
        blocks = [b.without_team() if b.has_team else b for b in blocks]
        blocks = [b for b in blocks if b.modules or b.findings_index]
        telemetry.team_modules = telemetry.team_instances = 0
        # Stale is judged on the modules that are left, not the teams' copies.
        telemetry.stale_instances = [b.instance.id for b in blocks if b.stale_days is not None]
        body = _render_all(blocks, telemetry, omitted_per_instance=seed,
                           redaction_enabled=redaction_enabled, boundary=boundary)
        if blocks and len(body.encode("utf-8")) <= byte_budget:
            telemetry.compaction = "stage2"
            telemetry.dropped_modules.append(TEAM_OMITTED)
            telemetry.total_bytes = len(body.encode("utf-8"))
            return frame_as_untrusted(body), telemetry

    body, omitted_per_instance = _stage2_drop_modules(
        blocks, byte_budget, redaction_enabled=redaction_enabled, boundary=boundary,
        omitted_seed=seed,
    )
    if body and len(body.encode("utf-8")) <= byte_budget:
        telemetry.compaction = "stage2"
        for omitted in omitted_per_instance.values():
            for mod in omitted:
                if mod not in telemetry.dropped_modules:
                    telemetry.dropped_modules.append(mod)
        telemetry.total_bytes = len(body.encode("utf-8"))
        return frame_as_untrusted(body), telemetry

    body, dropped_inst_ids = _stage3_drop_instances(
        blocks, byte_budget, redaction_enabled=redaction_enabled, boundary=boundary,
    )
    telemetry.compaction = "truncated"
    telemetry.dropped_instances.extend(dropped_inst_ids)
    telemetry.total_bytes = len(body.encode("utf-8"))
    # Stage-3 (largest-memory / most-truncated) path — the one most likely to
    # carry planted content — must be framed like every other return.
    return frame_as_untrusted(body), telemetry


def _render_findings_index(
    findings: List[Dict[str, Any]],
    threshold: float,
    char_cap: int,
) -> str:
    """Build the titles-only findings index string for injection into a block.

    Mirrors the logic in :meth:`Summariser._render_findings` but lives here
    so the injector remains self-contained (no import from the memory package
    summary layer).  Returns ``""`` when no findings qualify.
    """
    qualifying = [
        f for f in findings
        if (f.get("confidence") or 0.0) >= threshold
        and not f.get("superseded_by")
    ]
    if not qualifying:
        return ""

    # Sort: highest confidence first, then newest created_at first (stable).
    qualifying.sort(key=lambda f: f.get("created_at") or "", reverse=True)
    qualifying.sort(key=lambda f: f.get("confidence") or 0.0, reverse=True)

    lines = []
    total_chars = 0
    skipped = 0
    for finding in qualifying:
        raw_title = finding.get("title") or ""
        raw_tags = finding.get("tags") or []

        safe_title = _CONTEXT_OPENER_RE.sub(
            lambda m: "&lt;" + m.group(1) + "CONTEXT", raw_title,
        )
        tag_strs = [
            _CONTEXT_OPENER_RE.sub(lambda m: "&lt;" + m.group(1) + "CONTEXT", str(t))
            for t in (raw_tags if isinstance(raw_tags, list) else [])
            if t
        ]
        line = f"- {safe_title}  [{', '.join(tag_strs)}]" if tag_strs else f"- {safe_title}"

        if total_chars + len(line) + 1 > char_cap:
            skipped += 1
        else:
            lines.append(line)
            total_chars += len(line) + 1

    if skipped:
        lines.append(f"_(and {skipped} more — use recall_server_findings)_")

    return "\n".join(lines) if lines else ""


def _render_all(
    blocks: Sequence[_Block],
    telemetry: InjectorTelemetry,
    *,
    omitted_per_instance: Dict[str, List[str]],
    redaction_enabled: bool = False,
    boundary: Optional[str] = None,
) -> str:
    rendered: List[str] = []
    for block in blocks:
        rendered.append(_format_block(
            block,
            omitted_modules=omitted_per_instance.get(block.instance.id, ()),
            redaction_enabled=redaction_enabled,
            boundary=boundary,
        ))
    body = "\n\n".join(rendered)
    telemetry.blocks_emitted = len(rendered)
    telemetry.total_bytes = len(body.encode("utf-8"))
    return body


def _apply_stage1(block: _Block) -> _Block:
    """Trim the long lists of every module, the teams' included."""
    # Only the "view" portion gets trimmed; the original raw dict on
    # disk is untouched (we never write back).
    trimmed = block.with_modules(
        {name: _trim_in_place(dict(raw)) for name, raw in block.modules.items()},
        {
            label: {name: _trim_in_place(dict(raw)) for name, raw in mods.items()}
            for label, mods in block.team_modules.items()
        },
    )
    # The user's own copies a team's replaced come back when the team's data
    # is given up: they are trimmed the same way, not restored whole.
    return replace(trimmed, displaced={
        name: _trim_in_place(dict(raw)) for name, raw in block.displaced.items()
    })


def _trim_in_place(raw: Dict[str, Any]) -> Dict[str, Any]:
    for section in ("observed", "declared"):
        block = raw.get(section)
        if isinstance(block, dict):
            new_block = dict(block)
            for key, val in list(new_block.items()):
                if isinstance(val, list) and len(val) > STAGE1_TRIM_KEEP:
                    new_block[key] = val[-STAGE1_TRIM_KEEP:]
                    new_block[f"_{key}_total"] = len(val)
            raw[section] = new_block
    return raw


def _without_module(block: _Block, module: str) -> Tuple[_Block, bool]:
    """*block* without *module* (own and every team's); whether it held one."""
    own = {k: v for k, v in block.modules.items() if k != module}
    teams = {
        label: {k: v for k, v in mods.items() if k != module}
        for label, mods in block.team_modules.items()
    }
    # A team left with no module keeps its section only for its findings.
    teams = {label: mods for label, mods in teams.items() if mods or label in block.team_findings}
    held = module in block.modules or any(module in mods for mods in block.team_modules.values())
    return replace(block, modules=own, team_modules=teams), held


def _stage2_drop_modules(
    blocks: Sequence[_Block],
    byte_budget: int,
    *,
    redaction_enabled: bool = False,
    boundary: Optional[str] = None,
    omitted_seed: Mapping[str, Sequence[str]] = {},
) -> Tuple[str, Dict[str, List[str]]]:
    """Drop modules in DROP_ORDER until under budget — deepest priority first.

    *omitted_seed* holds what was already left out of each instance (the
    teammates' memory), so the "omitted" line keeps saying so.
    """
    omitted_per_instance: Dict[str, List[str]] = {
        b.instance.id: list(omitted_seed.get(b.instance.id, ())) for b in blocks
    }
    working: List[_Block] = list(blocks)
    for module_to_drop in DROP_ORDER:
        body = _render_all_minimal(working, omitted_per_instance,
                                   redaction_enabled=redaction_enabled, boundary=boundary)
        if len(body.encode("utf-8")) <= byte_budget:
            return body, omitted_per_instance
        for index, block in enumerate(working):
            reduced, held = _without_module(block, module_to_drop)
            if held:
                working[index] = reduced
                omitted_per_instance[block.instance.id].append(module_to_drop)
    body = _render_all_minimal(working, omitted_per_instance,
                               redaction_enabled=redaction_enabled, boundary=boundary)
    return body, omitted_per_instance


def _stage3_drop_instances(
    blocks: Sequence[_Block],
    byte_budget: int,
    *,
    redaction_enabled: bool = False,
    boundary: Optional[str] = None,
) -> Tuple[str, List[str]]:
    """Last resort: drop entire instance blocks lowest-priority-first.

    "Lowest-priority" here means whichever instance is largest after
    stage-2 — dropping it gives us the most headroom per drop.
    """
    working = list(blocks)
    dropped: List[str] = []

    def render(block: _Block) -> str:
        return _format_block(block, redaction_enabled=redaction_enabled, boundary=boundary)

    while working:
        # Render with remaining modules — even after stage-2 we may have
        # an empty mods dict for some instances; skip those.
        rendered = [render(block) for block in working if block.has_modules]
        body = "\n\n".join(rendered)
        if len(body.encode("utf-8")) <= byte_budget or len(working) == 1:
            return body, dropped
        # Drop the largest remaining block.
        sizes = [
            (i, len(render(block).encode("utf-8")))
            for i, block in enumerate(working)
            if block.has_modules
        ]
        if not sizes:
            return "", dropped
        idx_to_drop = max(sizes, key=lambda x: x[1])[0]
        dropped.append(working[idx_to_drop].instance.id)
        del working[idx_to_drop]
    return "", dropped


def _render_all_minimal(
    blocks: Sequence[_Block],
    omitted_per_instance: Dict[str, List[str]],
    *,
    redaction_enabled: bool = False,
    boundary: Optional[str] = None,
) -> str:
    rendered = [
        _format_block(
            block,
            omitted_modules=omitted_per_instance.get(block.instance.id, ()),
            redaction_enabled=redaction_enabled,
            boundary=boundary,
        )
        for block in blocks
    ]
    return "\n\n".join(rendered)
