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
