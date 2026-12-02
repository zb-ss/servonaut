"""Tests for the Console output filter."""
from servonaut.utils.output_filter import MatchCursor, OutputFilter

LINES = ['GET /index 200', 'error: boom', 'Error again', 'ok']


def test_inactive_filter_matches_nothing_and_shows_all():
    flt = OutputFilter('')
    assert not flt.active
    assert not flt.matches('anything')
    assert flt.visible(LINES, only_matching=True) == LINES
    assert flt.hidden_text(LINES) == ''


def test_case_insensitive_match_and_spans():
    flt = OutputFilter('error')
    assert [flt.matches(line) for line in LINES] == [False, True, True, False]
    assert flt.spans('Error: error') == [(0, 5), (7, 12)]
    assert flt.spans('none') == []


def test_visible_with_and_without_only_matching():
    flt = OutputFilter('error')
    assert flt.visible(LINES, only_matching=False) == LINES
    assert flt.visible(LINES, only_matching=True) == ['error: boom', 'Error again']


def test_counts_and_texts():
    flt = OutputFilter('error')
    assert flt.counts(LINES) == (2, 4)
    assert flt.count_text(LINES) == '2 of 4'
    assert flt.hidden_text(LINES) == '2 lines hidden by the filter'
    many = ['x'] * 1197 + ['hit'] * 7
    assert OutputFilter('hit').count_text(many) == '7 of 1,204'
    assert OutputFilter('hit').hidden_text(many) == '1,197 lines hidden by the filter'
    assert OutputFilter('hit').hidden_text(['x', 'hit']) == '1 line hidden by the filter'


def test_query_is_literal_not_regex():
    flt = OutputFilter('a.c')
    assert flt.matches('xa.cx')
    assert not flt.matches('abc')
    assert OutputFilter('(').matches('f(x)')
    assert OutputFilter('[').spans('a[b[') == [(1, 2), (3, 4)]


def test_cursor_wraps_both_ways():
    cursor = MatchCursor()
    idx = [2, 5, 9]
    assert [cursor.next(idx) for _ in range(4)] == [2, 5, 9, 2]
    assert [cursor.previous(idx) for _ in range(2)] == [9, 5]


def test_cursor_previous_first_and_empty():
    cursor = MatchCursor()
    assert cursor.previous([2, 5]) == 5
    assert cursor.next([]) is None
    assert cursor.current is None
