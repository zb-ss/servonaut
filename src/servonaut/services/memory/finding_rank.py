"""Filtering, ranking and body budgeting of finding records (pure).

Shared by the local ``recall_findings`` and the lookup of findings a team
shares, so both rank alike. The records are plain dicts; nothing is read or
written here.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Sequence, Tuple

_WORD_RE = re.compile(r"[a-z0-9_]+")

#: Most findings one call returns, and the default total of body characters.
MAX_LIMIT = 50
DEFAULT_BODY_BUDGET = 12000


def rank_findings(
    records: Sequence[Dict[str, Any]],
    *,
    query: str = "",
    tags: Optional[Sequence[str]] = None,
    limit: int = 10,
    include_superseded: bool = True,
    body_budget: int = DEFAULT_BODY_BUDGET,
) -> Tuple[List[Dict[str, Any]], int]:
    """The findings to return, and how many body characters they used.

    Args:
        records: Finding dicts, in the order the caller wants without a query
            (the stores list newest first).
        query: Free-text search. Tokens are matched against the title
            (weight 3), tags (weight 2) and body (weight 1); only matches are
            kept, best first, newest first among equals.
        tags: AND-filter: only findings holding every requested tag.
        limit: Findings returned, clamped to ``[1, 50]``.
        include_superseded: When false, findings with ``superseded_by`` are
            dropped. (The local store applies this itself and passes true.)
        body_budget: Body characters that may still be returned. Once spent,
            later findings come back with an empty body and
            ``_body_truncated=True``.

    Returns:
        ``(ranked copies, body characters used)``. Pass the remainder
        (``body_budget - used``) to the next call to share one budget.
    """
    found = list(records)
    if not include_superseded:
        found = [r for r in found if not r.get("superseded_by")]

    if tags:
        required = {str(t).strip().lower() for t in tags}
        found = [r for r in found if required.issubset(set(r.get("tags") or []))]

    if query:
        q_tokens = set(_WORD_RE.findall(query.lower()))
        if q_tokens:
            scored = [(r, _score(r, q_tokens)) for r in found]
            scored = [(r, s) for r, s in scored if s > 0]
            # ISO-8601 stamps sort lexicographically; the sorts are stable.
            # Newest first, then best first: equal scores keep newest first.
            scored.sort(key=lambda x: str(x[0].get("created_at") or ""), reverse=True)
            scored.sort(key=lambda x: x[1], reverse=True)
            found = [r for r, _s in scored]

    found = found[: max(1, min(MAX_LIMIT, limit))]

    used = 0
    result: List[Dict[str, Any]] = []
    for record in found:
        out = dict(record)
        body = out.get("body") or ""
        if used >= body_budget:
            out["body"] = ""
            out["_body_truncated"] = True
        else:
            used += len(body)
            if used > body_budget:
                out["body"] = ""
                out["_body_truncated"] = True
        result.append(out)
    return result, used


def _score(record: Dict[str, Any], q_tokens: set) -> int:
    title_tokens = set(_WORD_RE.findall((record.get("title") or "").lower()))
    tag_tokens = set(record.get("tags") or [])
    body_tokens = set(_WORD_RE.findall((record.get("body") or "").lower()))
    return (
        len(q_tokens & title_tokens) * 3
        + len(q_tokens & tag_tokens) * 2
        + len(q_tokens & body_tokens)
    )
