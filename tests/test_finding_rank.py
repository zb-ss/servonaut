"""Pure ranking of finding records: filters, scoring, body budget carry-over."""
from __future__ import annotations

from servonaut.services.memory.finding_rank import rank_findings


def _f(id_, title="t", body="", tags=(), created="2026-01-01T00:00:00Z", **extra):
    return {"id": id_, "title": title, "body": body, "tags": list(tags), "created_at": created, **extra}


def test_input_is_not_mutated_and_order_kept_without_query():
    records = [_f("a", body="x"), _f("b")]
    ranked, used = rank_findings(records, limit=10)
    assert [r["id"] for r in ranked] == ["a", "b"]
    assert used == 1
    ranked[0]["title"] = "changed"
    assert records[0]["title"] == "t"


def test_superseded_dropped_unless_included():
    records = [_f("a", superseded_by="b"), _f("b")]
    assert [r["id"] for r in rank_findings(records, include_superseded=False)[0]] == ["b"]
    assert len(rank_findings(records, include_superseded=True)[0]) == 2


def test_tags_must_all_match():
    records = [_f("a", tags=["web", "db"]), _f("b", tags=["web"])]
    assert [r["id"] for r in rank_findings(records, tags=["WEB", "db"])[0]] == ["a"]


def test_query_scores_title_over_tags_over_body_and_drops_misses():
    records = [
        _f("body", body="nginx here"),
        _f("tag", tags=["nginx"]),
        _f("title", title="nginx down"),
        _f("none", title="other"),
    ]
    ranked, _ = rank_findings(records, query="nginx")
    assert [r["id"] for r in ranked] == ["title", "tag", "body"]


def test_equal_scores_order_by_created_at():
    records = [_f("old", title="x", created="2026-01-01"), _f("new", title="x", created="2026-02-01")]
    ranked, _ = rank_findings(records, query="x")
    # Behaviour kept from the original extraction: ascending created_at among equals.
    assert [r["id"] for r in ranked] == ["old", "new"]


def test_limit_is_clamped():
    records = [_f(str(i)) for i in range(80)]
    assert len(rank_findings(records, limit=500)[0]) == 50
    assert len(rank_findings(records, limit=0)[0]) == 1


def test_body_budget_blanks_bodies_once_spent():
    records = [_f("a", body="x" * 6), _f("b", body="y" * 6), _f("c", body="z")]
    ranked, used = rank_findings(records, body_budget=10)
    assert ranked[0]["body"] == "x" * 6
    assert ranked[1]["body"] == "" and ranked[1]["_body_truncated"] is True
    assert ranked[2]["body"] == "" and ranked[2]["_body_truncated"] is True
    assert used == 12


def test_budget_carries_over_between_calls():
    own, used = rank_findings([_f("a", body="x" * 8)], body_budget=10)
    assert own[0]["body"] == "x" * 8 and used == 8
    team, team_used = rank_findings([_f("t", body="y" * 5)], body_budget=10 - used)
    assert team[0]["body"] == "" and team[0]["_body_truncated"] is True
    assert team_used == 5


def test_exhausted_budget_blanks_everything():
    ranked, used = rank_findings([_f("a", body="x")], body_budget=0)
    assert ranked[0]["body"] == "" and used == 0
