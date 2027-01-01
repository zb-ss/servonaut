"""Every check, in the order they run."""

from __future__ import annotations

from typing import Tuple

from servonaut.connectors.suite.checks import (
    errors, ids, limits, listing, package, power, process, secrets, start, states,
)
from servonaut.connectors.suite.checks.base import Check

#: Rises when a check is added or tightened.
SUITE = 2
CHECKS: Tuple[Check, ...] = (
    *package.CHECKS, *start.CHECKS, *listing.CHECKS, *ids.CHECKS, *states.CHECKS,
    *power.CHECKS, *errors.CHECKS, *limits.CHECKS, *secrets.CHECKS, *process.CHECKS,
)
