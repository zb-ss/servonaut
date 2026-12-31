"""When a connector that failed may be started again.

A restart only serves a later call; nothing is ever sent a second time here.
"""

from __future__ import annotations

import math
from collections import deque
from dataclasses import dataclass, field
from typing import Callable, Deque, Dict, Mapping, Tuple

from servonaut.connectors.limits import HostLimits
from servonaut.providers.contract import ErrorCode, ProviderError

Key = Tuple[str, str]  # family, account


@dataclass
class _Record:
    """What is known about one account's process, for one fingerprint."""

    fingerprint: str
    failures: Deque[float] = field(default_factory=deque)
    blocked_until: float = 0.0
    refused: str = ""


class RestartPolicy:
    """Back-off, suspension and refusal, by account.

    Everything known about an account is forgotten when its fingerprint
    changes: the settings, the version or a secret are no longer the same.
    """

    def __init__(self, limits: HostLimits, clock: Callable[[], float]) -> None:
        self.limits = limits
        self._clock = clock
        self._records: Dict[Key, _Record] = {}

    def _record(self, key: Key, fingerprint: str) -> _Record:
        record = self._records.get(key)
        if record is None or record.fingerprint != fingerprint:
            record = self._records[key] = _Record(fingerprint)
        return record

    def check(self, key: Key, fingerprint: str, title: str, *, asked: bool = False) -> None:
        """Raises ProviderError while the account's process must not start.

        Args:
            asked: The user asked for this, so a wait does not hold it back: the
                connector may have been repaired. A refusal stays.
        """
        record = self._record(key, fingerprint)
        if record.refused:
            raise ProviderError(ErrorCode.INVALID_SETTINGS, record.refused)
        rest = record.blocked_until - self._clock()
        if rest > 0 and not asked:
            raise ProviderError(
                ErrorCode.PROVIDER_UNAVAILABLE,
                f"{title} failed and is not started again for {math.ceil(rest)} seconds.",
                retry_after_seconds=rest,
            )

    def failed(self, key: Key, fingerprint: str) -> bool:
        """Note a failure; True when it was one too many and starts are suspended."""
        record = self._record(key, fingerprint)
        now = self._clock()
        failures = record.failures
        failures.append(now)
        while failures and now - failures[0] > self.limits.restart_window_seconds:
            failures.popleft()
        if len(failures) >= self.limits.restart_limit:
            failures.clear()
            record.blocked_until = now + self.limits.restart_suspend_seconds
            return True
        wait = self.limits.restart_backoff_seconds * 2 ** (len(failures) - 1)
        wait = min(wait, self.limits.restart_backoff_max_seconds)
        # A try the user asked for must not shorten a suspension that runs.
        record.blocked_until = max(record.blocked_until, now + wait)
        return False

    def refuse(self, key: Key, fingerprint: str, why: str) -> None:
        self._record(key, fingerprint).refused = why

    def forget(self, key: Key) -> None:
        self._records.pop(key, None)

    def keep(self, live: Mapping[Key, str]) -> None:
        """Forget what no longer belongs to an account as it is now."""
        for key, record in list(self._records.items()):
            if live.get(key) != record.fingerprint:
                del self._records[key]
