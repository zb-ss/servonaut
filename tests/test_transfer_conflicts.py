"""Planning a copy onto existing names."""
from servonaut.services.transfer_conflicts import (
    ConflictAnswer, DestStat, SourceEntry, apply_answer, plan_copy,
)

NEW = SourceEntry("new.txt", "/a/new.txt", False, 10, 100.0)
NEWER = SourceEntry("newer.txt", "/a/newer.txt", False, 10, 200.0)
OLDER = SourceEntry("older.txt", "/a/older.txt", False, 10, 50.0)
SAME = SourceEntry("same.txt", "/a/same.txt", False, 10, 100.0)
FOLDER = SourceEntry("dir", "/a/dir", True, 0, 10.0)
SOURCES = [NEW, NEWER, OLDER, SAME, FOLDER]
EXISTING = {
    "newer.txt": DestStat(5, 100.0),
    "older.txt": DestStat(5, 100.0),
    "same.txt": DestStat(10, 100.0),
    "dir": DestStat(0, 500.0, True),
}


def plan():
    return plan_copy(SOURCES, EXISTING)


def test_plan_splits_new_from_conflicts():
    p = plan()
    assert p.new == [NEW]
    assert [c.name for c in p.conflicts] == ["newer.txt", "older.txt", "same.txt", "dir"]


def test_newer_marker():
    marks = {c.name: c.newer for c in plan().conflicts}
    assert marks == {"newer.txt": "source", "older.txt": "destination", "same.txt": "same", "dir": "destination"}


def test_unknown_dates_count_as_same():
    p = plan_copy([SourceEntry("x", "/x", False, 1, None)], {"x": DestStat(1, 5.0)})
    assert p.conflicts[0].newer == "same"


def test_conflict_row_carries_both_sides():
    row = plan().conflicts[0]
    assert (row.source_size, row.dest_size, row.source_mtime, row.dest_mtime) == (10, 5, 200.0, 100.0)


def test_cancel_transfers_nothing():
    assert apply_answer(SOURCES, plan(), ConflictAnswer.CANCEL) == []


def test_skip_existing_keeps_only_new():
    assert apply_answer(SOURCES, plan(), ConflictAnswer.SKIP_EXISTING) == [NEW]


def test_overwrite_all_keeps_everything_in_order():
    assert apply_answer(SOURCES, plan(), ConflictAnswer.OVERWRITE_ALL) == SOURCES


def test_overwrite_if_newer_keeps_new_and_newer_files_but_never_overwrites_a_folder():
    got = apply_answer(SOURCES, plan(), ConflictAnswer.OVERWRITE_IF_NEWER)
    assert got == [NEW, NEWER]


def test_no_conflicts_means_everything_for_any_non_cancel_answer():
    p = plan_copy([NEW], {})
    for answer in (ConflictAnswer.SKIP_EXISTING, ConflictAnswer.OVERWRITE_ALL, ConflictAnswer.OVERWRITE_IF_NEWER):
        assert apply_answer([NEW], p, answer) == [NEW]
