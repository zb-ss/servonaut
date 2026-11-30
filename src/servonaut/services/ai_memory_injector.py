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
import re
import secrets
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from servonaut.config.schema import (
    DEFAULT_NOTES_CONTEXT_MAX_BYTES,
    DEFAULT_TEAM_MEMORY_CONTEXT_MAX_BYTES,
)
from servonaut.services.memory.redaction import default_redactor
from servonaut.services.memory.provider import instance_provider
from servonaut.services.shared_servers import fold_shared_rows, is_shared_row
from servonaut.services.memory.shared_authored import (
    COMBINING_MARKS,
    CONTEXT_OPENER_RE,
    inert_note_lines,
    strip_invisible,
    bounded_value,
    model_finding,
    neutralise_context_tags,
    safe_label,
)
from servonaut.services.memory.shared_view import (
    AUTHORED_MODULES,
    AuthoredCopy,
    SharedMemory,
    authored_copies,
    has_team_authored,
    merge_team,
    team_finding_items,
    team_notes,
    unreadable_notices,
)
from servonaut.services.memory.trust_notices import (
    MEMORY_TRUST_NOTICE,
    FINDINGS_PROVENANCE_NOTICE,
    NOTES_PROVENANCE_NOTICE,
    TEAM_FINDINGS_NOTICE,
    TEAM_NOTES_NOTICE,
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
    #: How many teams' notes went in (counts only).
    team_notes: int = 0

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
        if self.team_instances:
            parts.append(f"team_modules={self.team_modules}")
            parts.append(f"team_instances={self.team_instances}")
        if self.team_notes:
            parts.append(f"team_notes={self.team_notes}")
        return " ".join(parts)


# ---------------------------------------------------------------------------
# Token matching
# ---------------------------------------------------------------------------

_WORD_RE = re.compile(r"[A-Za-z0-9_.\-]+")


def _tokens(text: str) -> List[str]:
    return [t.lower() for t in _WORD_RE.findall(text or "")]


def _names_it(prompt: str, name: str, team_slug: str = "") -> bool:
    """Whether *prompt* names a team's server called *name*.

    A teammate's server name is someone else's word, so it counts only when
    it cannot be an ordinary part of a question:

    * written with its team, ``<team>/<name>`` (any name); or
    * written as it is, when it is one word holding a letter, a digit and a
      ``-``, ``_`` or ``.`` (``web-1``, ``db_prod.2``).

    Plain or common names (``nginx``, ``php-fpm``, ``k8s``, ``443``, ``how
    do``) never match by themselves: the server's id, its team-qualified
    name, or selecting the server always works.
    """
    text = (prompt or "").lower()
    name = (name or "").strip().lower()
    if not text or not name:
        return False
    edge_l, edge_r = r"(?<![A-Za-z0-9_.\-/])", r"(?![A-Za-z0-9_\-]|\.[A-Za-z0-9])"
    slug = (team_slug or "").strip().lower()
    if slug and re.search(edge_l + re.escape(f"{slug}/{name}") + edge_r, text):
        return True
    distinctive = (
        _WORD_RE.fullmatch(name) is not None
        and re.search(r"[a-z]", name) is not None
        and re.search(r"[0-9]", name) is not None
        and re.search(r"[_.\-]", name) is not None
    )
    return distinctive and re.search(edge_l + re.escape(name) + edge_r, text) is not None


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
        tokens = set(_tokens(prompt))
        for inst in candidate_instances:
            iid = (inst.get("id") or "").lower()
            iname = (inst.get("name") or "").lower()
            if is_shared_row(inst):
                # A server only a team lists is named by someone else, so an
                # ordinary word must not pull teammates' memory into the
                # prompt: its id, team-qualified or distinctive name only.
                if (iid and iid in tokens) or _names_it(prompt, iname, str(inst.get("team_slug") or "")):
                    _add(inst)
            elif (iid and iid in tokens) or (iname and iname in tokens):
                # The user's own server: its name as one word of the prompt.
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
_MARKER_WORDS_RE = re.compile(
    rf"TEAM[\W_{COMBINING_MARKS}]*SHARED[\W_{COMBINING_MARKS}]*DATA", flags=re.IGNORECASE,
)

_UNNAMED_TEAM = "unnamed team"

#: Named in the "omitted" line of a block whose teammates' memory was left
#: out to fit the request.
TEAM_OMITTED = "team_memory"


def _neutralise_markers(text: str) -> str:
    # Invisible characters cannot split the words apart unseen.
    return _MARKER_WORDS_RE.sub("team-shared-data", strip_invisible(text))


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
    #: The user's own notes (comments removed, capped).
    notes: str = ""
    #: Each team's notes, keyed by the (inert) label, like ``team_findings``.
    team_notes: Mapping[str, str] = field(default_factory=dict)
    #: The user's own pinned (``declared``) values on a module a team's copy
    #: supplied: shown in the user's part, never in the team's section.
    own_pins: Mapping[str, Dict[str, Any]] = field(default_factory=dict)
    #: This app's notes about the teammates' copies (never their text), shown
    #: after the teams' sections, outside every one of them.
    team_notices: Tuple[str, ...] = ()

    def without_team(self) -> "_Block":
        """This block with no teammates' data and the user's own modules restored.

        The snapshot time and the stale marker are worked out again from the
        modules that are left: they were the team copies' while those were in.
        The user's own notes and findings stay.
        """
        modules = {**self.displaced, **self.modules}
        snapshot_at = _oldest_probed_at(modules)
        return replace(
            self, modules=modules, snapshot_at=snapshot_at,
            stale_days=_stale_age_days(snapshot_at),
            team_modules={}, team_findings={}, team_notes={}, displaced={}, own_pins={},
            team_notices=(),
        )

    def with_modules(
        self,
        modules: Dict[str, Dict[str, Any]],
        team_modules: Mapping[str, Dict[str, Dict[str, Any]]],
    ) -> "_Block":
        return replace(self, modules=modules, team_modules=team_modules)

    @property
    def has_modules(self) -> bool:
        """Whether the block still has anything to send (modules or notes)."""
        return bool(self.modules) or any(self.team_modules.values()) or bool(self.notes)

    @property
    def has_team(self) -> bool:
        return bool(self.team_modules or self.team_findings or self.team_notes)


def _clean_shared(shared: Any, redaction_enabled: bool = False) -> Optional[SharedMemory]:
    """*shared* with only dict modules and string stamps (it is teammate data).

    Every value is bounded by :func:`shared_authored.bounded_value`.
    """
    if not isinstance(shared, SharedMemory) or not isinstance(shared.modules, dict):
        return None
    modules: Dict[str, Dict[str, Any]] = {}
    for name, module in shared.modules.items():
        if not isinstance(name, str) or not isinstance(module, dict) or name in AUTHORED_MODULES:
            continue
        # Redacted before it is bounded: a long secret is matched whole.
        cleaned = bounded_value(_redacted(module, redaction_enabled))
        if not isinstance(cleaned.get("probed_at"), str):
            cleaned["probed_at"] = ""
        modules[name] = cleaned
    authored = tuple(
        AuthoredCopy(copy.module, copy.label if isinstance(copy.label, str) else "",
                     bounded_value(_redacted(copy.data, redaction_enabled)), copy.sharer)
        for name in sorted(AUTHORED_MODULES)
        for copy in authored_copies(shared, name)
    )
    if not modules and not authored:
        return None
    sources = {k: v for k, v in (shared.sources or {}).items() if isinstance(k, str)}
    notices = tuple(n for n in shared.notices if isinstance(n, str))
    return SharedMemory(shared.team_slug, shared.team_name, modules, sources, authored, notices)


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
        return has_team_authored(team) or any(name in wanted for name in team.modules)
    except Exception:  # noqa: BLE001 — a hint must never fail a send
        return False


def _redacted(value: Any, enabled: bool) -> Any:
    """*value* with secrets redacted in every string (JSON-like data), when *enabled*."""
    from servonaut.services.memory.shared_render import scrub_output

    return scrub_output(value, enabled)


def _team_for(
    shared: Optional[Mapping[str, SharedMemory]], instance_id: str, redaction_enabled: bool = False,
) -> Optional[SharedMemory]:
    """The bounded team copy for *instance_id*, or ``None`` (also on any failure)."""
    if not shared:
        return None
    try:
        return _clean_shared(shared.get(instance_id), redaction_enabled)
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


def _notes_budget(config_memory: Any) -> int:
    """Bytes of one server's notes one request may carry (``memory.notes_context_max_bytes``)."""
    budget = getattr(config_memory, "notes_context_budget", None)
    try:
        value = budget() if callable(budget) else DEFAULT_NOTES_CONTEXT_MAX_BYTES
    except Exception:  # noqa: BLE001 — a stand-in config
        value = DEFAULT_NOTES_CONTEXT_MAX_BYTES
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 \
        else DEFAULT_NOTES_CONTEXT_MAX_BYTES


#: Ends notes that were cut to fit the notes budget.
_NOTES_CUT = "\n…(notes cut to fit)"


def _cap_bytes(text: str, limit: int) -> str:
    """*text* cut to at most *limit* UTF-8 bytes, marked when it was cut."""
    raw = text.encode("utf-8")
    if len(raw) <= limit:
        return text
    room = max(limit - len(_NOTES_CUT.encode("utf-8")), 0)
    return raw[:room].decode("utf-8", "ignore").rstrip() + _NOTES_CUT


def _own_notes(
    memory_service: Any, inst: "InstanceScope", limit: int, redaction_enabled: bool = False,
) -> Tuple[str, str]:
    """``(raw notes, notes for the model)`` of *inst*: comments removed, capped.

    Redacted (when *redaction_enabled*) as one text before it is cut, so a
    secret spread over lines (a key block) is matched whole.
    """
    from servonaut.services.memory.notes import notes_for_display

    try:
        raw = memory_service.read_annotations(inst.id, inst.provider)
    except Exception as exc:  # noqa: BLE001 — notes are an extra; never fail the request
        logger.debug("memory_injector: notes not read (%s)", type(exc).__name__)
        return "", ""
    if not isinstance(raw, str):
        return "", ""
    text = notes_for_display(raw)
    if redaction_enabled:
        text = default_redactor(text)
    shown = inert_note_lines(text)
    return raw, (_cap_bytes(shown, limit) if shown else "")


def _section_size(
    label: str,
    modules: Dict[str, Dict[str, Any]],
    findings_index: str,
    *,
    boundary: str,
    redaction_enabled: bool,
    notes: str = "",
) -> int:
    """Bytes one team's section takes in the prompt, as it is rendered.

    Measured on the real section (indented JSON, notices, markers, the
    redaction pass, and the line break that joins it to the rest), so the
    team budget counts what is sent. ``0`` for a team with nothing to show.
    """
    if not modules and not findings_index and not notes:
        return 0
    section = _format_team_section(
        label, modules, findings_index,
        boundary=boundary, redaction_enabled=redaction_enabled, notes=notes,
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
    from_team: Iterable[str] = (),
    pins: Optional[Mapping[str, Dict[str, Any]]] = None,
) -> Tuple[Dict[str, Dict[str, Dict[str, Any]]], int, Dict[str, Dict[str, Any]]]:
    """Move the modules of *selected* that are a team's copy into per-team sets.

    *from_team* names the modules a team's copy supplied (see
    ``merge_team``). The team's section gets the team's own copy, without
    the user's pinned values (*pins*): those stay in the user's part. A
    module that does not fit the *left* bytes of the team budget (counted
    as the section renders it, see :func:`_section_size`) is not sent; the
    user's own copy of it (if any) takes its place.
    Returns ``(modules by team label, bytes left, the user's own copies the
    team's replaced)``.
    """
    team_modules: Dict[str, Dict[str, Dict[str, Any]]] = {}
    displaced: Dict[str, Dict[str, Any]] = {}
    supplied = set(from_team)
    for name in list(selected):
        if name not in supplied or not isinstance(team.modules.get(name), dict):
            continue
        selected.pop(name)
        module = _without_pins(team.modules[name], (pins or {}).get(name))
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


def _without_pins(module: Dict[str, Any], pins: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """*module* without the ``declared`` keys the user pinned (they are the user's)."""
    if not pins or not isinstance(module.get("declared"), dict):
        return module
    declared = {k: v for k, v in module["declared"].items() if k not in pins}
    return {**module, "declared": declared}


def _label_text(raw: Any, team_label: Callable[[str], str]) -> str:
    try:
        shown = team_label(raw if isinstance(raw, str) else "")
    except Exception:  # noqa: BLE001 — a bad stand-in must not fail the request
        shown = ""
    return _neutralise_markers(safe_label(shown)) or _UNNAMED_TEAM


def _team_label_for(shared: SharedMemory, name: str, team_label: Callable[[str], str]) -> str:
    return _label_text(shared.sources.get(name) or shared.team_name, team_label)


def _team_finding_records(
    shared: SharedMemory,
    own_ids: set,
    team_label: Callable[[str], str],
) -> Dict[str, List[Dict[str, Any]]]:
    """``{inert label: findings}`` of every team copy, de-duplicated by id.

    Findings the user holds, and second copies of one already listed, are
    left out (see ``shared_view.team_finding_items``).
    """
    grouped: Dict[str, List[Dict[str, Any]]] = {}
    for raw_label, raw in team_finding_items(shared, own_ids):
        label = _label_text(raw_label, team_label)
        record = model_finding(raw, label)
        if record is None:
            continue
        record["title"] = _neutralise_markers(record["title"])
        record["tags"] = [_neutralise_markers(t) for t in record["tags"]]
        grouped.setdefault(label, []).append(record)
    return grouped


def _format_team_section(
    label: str,
    modules: Dict[str, Dict[str, Any]],
    findings_index: str,
    *,
    boundary: str,
    redaction_enabled: bool,
    notes: str = "",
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
    if notes:
        payload_parts.append(f"{TEAM_NOTES_NOTICE}\n{notes}")
    view = {name: _module_view(raw) for name, raw in modules.items()}
    view = {k: v for k, v in view.items() if v}
    if view:
        payload_parts.append(json.dumps(view, indent=2, sort_keys=True, default=str))
    payload = _neutralise_context_tags(_neutralise_markers("\n".join(payload_parts)))
    if redaction_enabled:
        payload = default_redactor(payload)
    parts.append(payload)
    return (
        f'[TEAM-SHARED DATA {boundary} begin: shared by "{label}"]\n'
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
    if block.notes:
        body_parts.append(f"{NOTES_PROVENANCE_NOTICE}\n{block.notes}")

    payload = {name: _module_view(raw) for name, raw in block.modules.items()}
    for name, pins in block.own_pins.items():
        if pins:
            # The user's own pinned values on a module a team's copy supplied.
            payload.setdefault(name, {})["declared"] = _strip_nulls(dict(pins))
    payload = {k: v for k, v in payload.items() if v}
    has_team = block.has_team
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
                notes=block.team_notes.get(label, ""),
            )
            for label in dict.fromkeys([*block.team_notes, *block.team_findings, *block.team_modules])
        ]
        body = "\n".join(part for part in [body, *sections, notices_text(block.team_notices)] if part)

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
    include_notes: bool = True,
) -> Tuple[str, InjectorTelemetry]:
    """Assemble the synthetic-message body for one chat turn.

    Returns the concatenated ``<CONTEXT>`` blocks plus a telemetry row.
    Empty body when no instances qualify (memory disabled, opted out,
    no modules or notes stored, or empty input). The user's own notes go
    in every block (comments removed, capped by
    ``memory.notes_context_max_bytes``), after the findings index; when the
    request is too large they are given up last, after teammates' memory
    and every probed module.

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
            looked up by the caller; this function does no IO. A probed
            module a team copy has newer (or the user lacks) is taken from
            the team and put in a delimited section naming it; the user's
            own pinned values on it stay in the user's part. Every team's
            notes and findings go in that team's section too (never in
            place of the user's own: copies of the user's notes and findings
            the user holds are left out). ``None`` leaves the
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
        include_notes: ``False`` leaves the user's own notes out (a user who
            agreed only to the first consent wording, see
            ``memory_consent``); probed modules and findings stay.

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
    notes_limit = _notes_budget(config_memory)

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
        team = _team_for(shared, inst.id, redaction_enabled)
        raw_notes, notes = (
            _own_notes(memory_service, inst, notes_limit, redaction_enabled) if include_notes
            else ("", "")
        )
        if not stored and team is None and not notes:
            continue
        merge = merge_team(stored, team)
        selected = {
            name: merge.modules[name]
            for name in modules_for_prompt
            if name in merge.modules
        }
        team_modules: Dict[str, Dict[str, Dict[str, Any]]] = {}
        displaced: Dict[str, Dict[str, Any]] = {}
        own_pins: Dict[str, Dict[str, Any]] = {}
        fence = _boundary_for(inst.id, boundary)
        if team is not None:
            try:
                team_modules, team_left, displaced = _split_team_modules(
                    team, selected, stored, team_label, team_left,
                    boundary=fence,
                    redaction_enabled=redaction_enabled,
                    from_team=merge.from_team, pins=merge.pinned,
                )
                sent = {n for mods in team_modules.values() for n in mods}
                own_pins = {n: p for n, p in merge.pinned.items() if n in sent}
            except Exception as exc:  # noqa: BLE001 — the team part must never fail the request
                logger.warning("memory_injector: team memory skipped (%s)", type(exc).__name__)
                team, team_modules, displaced, own_pins = None, {}, {}, {}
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
        team_note_texts: Dict[str, str] = {}
        notices: Tuple[str, ...] = ()
        if team is not None:
            # The notices' bytes come out of the team budget before anything
            # of the teams' is fitted, so the section never outgrows it.
            notices = tuple(team.notices)
            team_left -= len(notices_text(notices).encode("utf-8")) + (1 if notices else 0)
            try:
                own_ids = _own_finding_ids(memory_service, inst, raw_findings)
                team_findings, team_left = _fit_team_findings(
                    team, team_modules, own_ids, team_label,
                    _conf_threshold, _char_cap - len(findings_index), team_left,
                    boundary=fence, redaction_enabled=redaction_enabled,
                )
            except Exception as exc:  # noqa: BLE001 — see above
                logger.warning("memory_injector: team findings skipped (%s)", type(exc).__name__)
                team_findings = {}
            try:
                team_note_texts, team_left = _fit_team_notes(
                    team, raw_notes, team_modules, team_findings, team_label,
                    notes_limit, team_left,
                    boundary=fence, redaction_enabled=redaction_enabled,
                )
            except Exception as exc:  # noqa: BLE001 — see above
                logger.warning("memory_injector: team notes skipped (%s)", type(exc).__name__)
                team_note_texts = {}
            if not (team_findings or team_note_texts):
                # Nothing of the teams' notes or findings: only what holds anyway.
                notices = unreadable_notices(notices)

        if not selected and not notes and not team_modules and not team_findings \
                and not team_note_texts:
            continue
        if stale_days is not None:
            telemetry.stale_instances.append(inst.id)
        if team_modules or team_findings or team_note_texts:
            telemetry.team_instances += 1
            telemetry.team_modules += sum(len(m) for m in team_modules.values())
            telemetry.team_notes += len(team_note_texts)

        blocks.append(_Block(
            inst, selected, snapshot_at, stale_days, findings_index,
            team_modules, team_findings, displaced, notes, team_note_texts, own_pins, notices,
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
        blocks = [b for b in blocks if b.modules or b.findings_index or b.notes]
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


def _own_finding_ids(memory_service: Any, inst: "InstanceScope", listed: Any) -> set:
    """Every id the user holds for *inst* (superseded ones too), for de-duplication."""
    ids = {str(f.get("id")) for f in listed or [] if isinstance(f, dict) and f.get("id")}
    try:
        everything = memory_service.list_findings(inst.id, inst.provider, include_superseded=True)
    except Exception:  # noqa: BLE001 — duplicates are then judged on what was listed
        return ids
    if isinstance(everything, list):
        ids |= {str(f.get("id")) for f in everything if isinstance(f, dict) and f.get("id")}
    return ids


def _grown_size(
    label: str,
    modules: Dict[str, Dict[str, Any]],
    before: Tuple[str, str],
    after: Tuple[str, str],
    *,
    boundary: str,
    redaction_enabled: bool,
) -> int:
    """Extra bytes of a team's section when its ``(findings, notes)`` go from *before* to *after*."""
    def size(parts: Tuple[str, str]) -> int:
        return _section_size(
            label, modules, parts[0], notes=parts[1],
            boundary=boundary, redaction_enabled=redaction_enabled,
        )
    return size(after) - size(before)


def _fit_team_findings(
    team: SharedMemory,
    team_modules: Mapping[str, Dict[str, Dict[str, Any]]],
    own_ids: set,
    team_label: Callable[[str], str],
    threshold: float,
    char_budget: int,
    left: int,
    *,
    boundary: str,
    redaction_enabled: bool,
) -> Tuple[Dict[str, str], int]:
    """``({label: findings index}, bytes left)`` of every team copy that fits.

    Each label's titles-only index is held to the confidence threshold, to
    the index characters the user's own findings left over (shared by all
    teams), and to the *left* bytes of the team budget.
    """
    found: Dict[str, str] = {}
    for label, records in _team_finding_records(team, own_ids, team_label).items():
        if char_budget <= 0:
            break
        index = _render_findings_index(records, threshold, min(char_budget, left))
        if not index:
            continue
        size = _grown_size(
            label, team_modules.get(label, {}), ("", ""), (index, ""),
            boundary=boundary, redaction_enabled=redaction_enabled,
        )
        if size > left:
            continue
        found[label] = index
        left -= size
        char_budget -= len(index)
    return found, left


def notices_text(notices: Iterable[str]) -> str:
    """This app's notices about teammates' copies, one marked line each (``""`` when none)."""
    return "\n".join(
        f"[Servonaut note: {_neutralise_context_tags(_neutralise_markers(n))}]" for n in notices
    )


def _fit_team_notes(
    team: SharedMemory,
    own_raw_notes: str,
    team_modules: Mapping[str, Dict[str, Dict[str, Any]]],
    team_findings: Mapping[str, str],
    team_label: Callable[[str], str],
    notes_limit: int,
    left: int,
    *,
    boundary: str,
    redaction_enabled: bool,
) -> Tuple[Dict[str, str], int]:
    """``({label: notes}, bytes left)`` of every team's notes that fit.

    Notes already in the user's own text are left out; each copy is cut to
    *notes_limit* bytes and must fit the *left* bytes of the team budget.
    """
    found: Dict[str, str] = {}
    for shared_notes in team_notes(team, own_raw_notes):
        label = "; ".join(dict.fromkeys(
            _label_text(raw, team_label) for raw in shared_notes.labels
        )) or _UNNAMED_TEAM
        # Redacted whole before it is cut (see _own_notes).
        raw = default_redactor(shared_notes.text) if redaction_enabled else shared_notes.text
        text = _cap_bytes(inert_note_lines(raw), notes_limit)
        if not text:
            continue
        held = found.get(label, "")
        grown = f"{held}\n\n{text}" if held else text
        size = _grown_size(
            label, team_modules.get(label, {}),
            (team_findings.get(label, ""), held), (team_findings.get(label, ""), grown),
            boundary=boundary, redaction_enabled=redaction_enabled,
        )
        if size > left:
            continue
        found[label] = grown
        left -= size
    return found, left


def render_findings_index(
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
    # A team left with no module keeps its section only for its findings and notes.
    teams = {
        label: mods for label, mods in teams.items()
        if mods or label in block.team_findings or label in block.team_notes
    }
    held = module in block.modules or any(module in mods for mods in block.team_modules.values())
    pins = {k: v for k, v in block.own_pins.items() if k != module}
    return replace(block, modules=own, team_modules=teams, own_pins=pins), held


#: Named in the "omitted" line of a block whose own notes were left out.
NOTES_OMITTED = "notes"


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
    if len(body.encode("utf-8")) <= byte_budget:
        return body, omitted_per_instance
    # The user's own notes are worth more than any probed module: they go last.
    for index, block in enumerate(working):
        if block.notes:
            working[index] = replace(block, notes="")
            omitted_per_instance[block.instance.id].append(NOTES_OMITTED)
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


#: The name the injector used before the helper was shared with other renderers.
_render_findings_index = render_findings_index
