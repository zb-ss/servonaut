"""A title may say that nobody checked the connector, and nothing more."""

from __future__ import annotations

import pytest

from servonaut.connectors.titles import title_problem

CLAIM = "claims a review or an origin"


@pytest.mark.parametrize("title", [
    "Unofficial Acme", "Acme (unofficial)", "Acme UNREVIEWED", "Unverified Acme",
    "Acme, uncertified",
])
def test_saying_that_nobody_checked_it_is_allowed(title):
    assert title_problem(title) is None


@pytest.mark.parametrize("title", [
    "Un official Acme", "Un-official Acme", "Un\u200bofficial Acme",
    "\uff35nofficial Acme", "\u00danofficial Acme", "Unofficially Acme", "Sunofficial Acme", "Unofficial Official",
    "Official Acme", "Unservonaut", "Acme Unofficia\u0301l",
])
def test_every_other_claim_stays_refused(title):
    assert CLAIM in title_problem(title)


@pytest.mark.parametrize("title", [
    "\u041efficial Acme",  # Cyrillic O
    "Acme Cl\u043eud",  # Cyrillic o
    "Acm\u03b5",  # Greek epsilon
    "Acme\u0585",  # Armenian o
    "\u13aacme",  # Cherokee A
])
def test_a_word_of_two_alphabets_is_refused(title):
    assert title_problem(title) == (
        f"The title {title!r} mixes letters of different alphabets in one word."
    )


@pytest.mark.parametrize("title", [
    "\u041e\u0431\u043b\u0430\u043a\u043e",  # a Cyrillic word
    "\u0395\u03bb\u03bb\u03ac\u03c2 Cloud",  # Greek beside Latin
    "Acme \u041e\u0431\u043b\u0430\u043a\u043e",
    "Acme-\u041e\u0431\u043b\u0430\u043a\u043e",
    "\u4e1c\u4eac Cloud", "\u4e1c\u4eacCloud", "Cloud\u30b5\u30fc\u30d0", "\ud074\ub77cCloud",
    "Z\u00fcrich Cloud",
])
def test_a_provider_can_use_its_own_name(title):
    assert title_problem(title) is None
