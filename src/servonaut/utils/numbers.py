"""Numbers from a hand-editable config file: an unusable one gives the default."""

from __future__ import annotations

import math
from typing import Any, Optional


def positive_float(value: Any, default: float) -> float:
    """*value* when it is a finite number above zero, else *default*."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return default
    try:
        usable = math.isfinite(value) and value > 0
    except OverflowError:  # an integer too large for a float
        return default
    return float(value) if usable else default


def positive_int(value: Any, default: int, *, maximum: Optional[int] = None) -> int:
    """*value* when it is a whole number above zero, else *default*.

    Neither a float nor a boolean counts. *maximum* caps the result.
    """
    number = value if type(value) is int and value > 0 else default
    return number if maximum is None else min(number, maximum)
