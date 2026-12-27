"""Names somebody else chose: what of them is shown, and who reads like whom."""
from __future__ import annotations

import unicodedata

import pytest

from servonaut.services.vault import display, name_marks
from servonaut.services.vault.display import compared, quoted_person, shown_text

JOINERS = {0x200C, 0x200D}


def test_no_code_point_without_a_visible_form_is_shown() -> None:
    for low, high in display._IGNORABLE:
        for point in range(low, high + 1):
            if point not in JOINERS:
                assert shown_text(f"a{chr(point)}b") == "ab", hex(point)
    assert shown_text("a\u2800b") == "a b"
    assert shown_text("a\u0600b") == "ab"  # a format character outside the table
    assert shown_text("a\u200cb") == "a\u200cb" and compared(shown_text("a\u200cb")) == "ab"


@pytest.mark.parametrize("name, email, shown", [
    ("Alice Example", "alice@example.com", '"Alice Example <alice@example.com>"'),
    ("", "alice@example.com", '"<alice@example.com>"'),
    ("alice@example.com", "alice@example.com", '"<alice@example.com>"'),
    ("Alice", "", '"Alice"'),
    ("", "", ""),
], ids=["both", "address", "name-is-address", "name", "neither"])
def test_a_person_stands_inside_quotation_marks(name: str, email: str, shown: str) -> None:
    assert quoted_person(name, email) == shown


def test_no_mark_inside_can_close_the_quotation() -> None:
    marks = [chr(point) for point in range(0x110000) if unicodedata.category(chr(point)) in ("Pi", "Pf")]
    marks += list('"\u02ba\u2033\u3003\uff02\u275d\u275e\u201c\u201d\u201e\u201f')

    assert all(quoted_person(f"a{mark}b", "") == '"a\'b"' for mark in marks)


@pytest.mark.parametrize("label, parts", [
    ("Grace Example <grace@example.com>", ("Grace Example", "grace@example.com")),
    ("Grace Example <grace@example.com>", None),
    ("Grace Example", None),
    ("grace@example.com", None),
], ids=["apart", "one-line", "name", "address"])
def test_somebody_known_before_is_recognised(label: str, parts: tuple[str, str] | None) -> None:
    name, email = ("Grace Example", "other@example.com") if "Grace" in label else ("Robert", "grace@example.com")
    known = [(7, found) for found in name_marks.noted_forms(label, parts)]

    said = name_marks.alike(9, name_marks.forms(name, email), known)

    assert said == [f"same {'name' if 'Grace' in label else 'e-mail address'} as user 7"]


def test_a_person_is_not_like_themselves() -> None:
    person = name_marks.forms("Grace", "grace@example.com")

    assert name_marks.alike(7, person, [(7, person)]) == []


def test_long_names_that_are_shown_alike_count_as_the_same() -> None:
    one, other = (name_marks.forms("N" * 45 + end, "") for end in ("one", "two"))

    assert name_marks.alike(9, one, [(7, other)]) == ["same name as user 7"]


@pytest.mark.parametrize("text, shown", [
    ("a''b", "a'b"), ("a\u2018\u2019b", "a'b"), ("a`\u00b4b", "a'b"), ("a\u02eeb", "a'b"), ("a\u2057b", "a'b"),
    ("a\u05f4\u2e42b", "a'b"), ("a'b'c", "a'b'c"),
], ids=["apostrophes", "curly-singles", "grave-acute", "double-apostrophe", "quadruple", "hebrew", "apart"])
def test_marks_that_could_pass_for_a_quotation_mark_become_one_apostrophe(text: str, shown: str) -> None:
    assert display.unquoted(text) == shown


def test_text_outside_our_quotation_marks_keeps_its_marks() -> None:
    assert shown_text("l\u2019\u00e9t\u00e9 ''x''") == "l\u2019\u00e9t\u00e9 ''x''"
