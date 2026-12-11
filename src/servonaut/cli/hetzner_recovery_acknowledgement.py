"""Prompt locally before acknowledging an unresolved Hetzner Cloud receipt."""

from __future__ import annotations

import json
import sys
from collections.abc import Awaitable, Callable
from typing import TYPE_CHECKING, Any

from servonaut.cli.prompting import ctrl_c_interrupts
from servonaut.utils.markup import single_line_text

if TYPE_CHECKING:
    from servonaut.services.hetzner_service import HetznerService


def acknowledge_locally(
    service: HetznerService, operation: str, target: int | str, marker: str | None,
) -> dict[str, Any] | None:
    if not marker:
        raise ValueError("Use --marker from the original unresolved receipt.")
    return acknowledge_from_terminal(
        lambda: service.prepare_cloud_recovery_acknowledgement(operation, target, marker=marker),
        lambda review, confirmation: service.acknowledge_cloud_recovery(
            operation, target, marker=marker, review=review, confirmation=confirmation, surface="cli",
        ),
    )


def acknowledge_from_terminal(
    prepare: Callable[[], Awaitable[dict[str, Any]]],
    acknowledge: Callable[[dict[str, Any], str], Awaitable[dict[str, Any]]],
) -> dict[str, Any] | None:
    from servonaut.cli.hetzner import _run_async, _stdin_is_terminal

    if not _stdin_is_terminal():
        raise ValueError("Acknowledgement requires a local interactive terminal.")
    review = _run_async(prepare())
    phrase = review["confirmation_target"]
    if overview := review.get("overview"):
        print(json.dumps(overview, indent=2, sort_keys=True, allow_nan=False), file=sys.stderr)
    if impact := review.get("impact"):
        print(single_line_text(impact), file=sys.stderr)
    if observed_ids := (review.get("evidence") or {}).get("observed_ids"):
        print("Observed provider IDs:", ", ".join(map(str, observed_ids)), file=sys.stderr)
    print(
        f"Provider status: {review['provider_status'].upper()}. The original request may already have taken effect.\n"
        "Submitting again could duplicate the change or incur additional charges.\n"
        "This records your acknowledgement and releases the local submission hold. "
        "Any later submission needs a fresh review.\n"
        f"Type {phrase!r} to acknowledge: ",
        end="", file=sys.stderr, flush=True,
    )
    try:
        with ctrl_c_interrupts():
            confirmation = input()
    except (EOFError, KeyboardInterrupt):
        print(file=sys.stderr)
        return None
    if confirmation != phrase:
        print("Acknowledgement cancelled. The unresolved receipt remains on hold.", file=sys.stderr)
        return None
    return _run_async(acknowledge(review, confirmation))
