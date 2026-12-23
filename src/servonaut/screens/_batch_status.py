"""Keep batch failure notifications readable without losing the total."""
from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from servonaut.config.schema import AppConfig
from servonaut.i18n import trn


def failure_details(app: Any, failures: Sequence[str]) -> list[str]:
    manager = getattr(app, "config_manager", None)
    config = manager.get() if manager is not None else AppConfig()
    limit = getattr(config, "batch_failure_detail_limit", None)
    if type(limit) is not int or limit < 0:
        limit = AppConfig().batch_failure_detail_limit
    messages = list(failures[:limit])
    if len(failures) > limit:
        messages.append(trn(
            "And {count} more failure; see the log for details.",
            "And {count} more failures; see the log for details.",
            count=len(failures) - limit,
        ))
    return messages
