"""When a running packaged desktop app next checks for an update."""

from __future__ import annotations

import random
from dataclasses import dataclass
from typing import Callable

from servonaut.services.update_service import UpdateCheckResult

_INCOMPLETE_RESULTS = frozenset({
    UpdateCheckResult.OFFLINE,
    UpdateCheckResult.INVALID_MANIFEST,
    UpdateCheckResult.VERIFICATION_FAILED,
    UpdateCheckResult.VERSION_UNCOMPARABLE,
})


def check_incomplete(result: object) -> bool:
    """True when the check could not reach a verdict and should be retried sooner."""
    return result in _INCOMPLETE_RESULTS


@dataclass(frozen=True)
class RecheckSchedule:
    interval_seconds: float
    retry_base_seconds: float
    retry_max_seconds: float
    jitter_fraction: float

    @classmethod
    def from_preferences(cls, preferences: object) -> "RecheckSchedule":
        return cls(
            interval_seconds=preferences.check_interval_seconds,  # type: ignore[attr-defined]
            retry_base_seconds=preferences.retry_base_seconds,  # type: ignore[attr-defined]
            retry_max_seconds=preferences.check_retry_max_seconds,  # type: ignore[attr-defined]
            jitter_fraction=preferences.check_jitter_fraction,  # type: ignore[attr-defined]
        )

    def next_delay(
        self,
        failures: int,
        *,
        uniform: Callable[[float, float], float] | None = None,
    ) -> float:
        if failures <= 0:
            delay = self.interval_seconds
        else:
            delay = self.retry_base_seconds
            for _ in range(failures - 1):
                if delay >= self.retry_max_seconds:
                    break
                delay *= 2
            delay = min(delay, self.retry_max_seconds)
        draw = uniform or random.uniform
        return delay + draw(0.0, delay * self.jitter_fraction)
