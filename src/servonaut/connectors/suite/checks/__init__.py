"""Every check, in the order they run."""

from __future__ import annotations

from typing import Tuple

from servonaut.connectors.suite.checks import package, process, start
from servonaut.connectors.suite.checks.base import Check

#: Rises when a check is added or tightened.
SUITE = 1
CHECKS: Tuple[Check, ...] = (*package.CHECKS, *start.CHECKS, *process.CHECKS)
