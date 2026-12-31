"""The journeys' own start script switches the newer vault format on; the app's start does not."""
from __future__ import annotations

import sys
from typing import Any

import pytest

from e2e.harness.processes import released_app_on_purpose, run_cli
from tests.format2_position import only_on

pytestmark = [pytest.mark.e2e_pr]

# The command that exists only with the newer format on.
_NEWER_COMMAND = ("vault", "upgrade", "--help")


@pytest.mark.parametrize(("start", "offered"), [
    ([sys.executable, "-m", "servonaut.main"], False),
    (None, True),
], ids=["released_start", "journey_start"])
def test_only_the_journey_start_offers_the_newer_format(
    journey: Any, account_home: Any, format2_cmd: list[str], start: list[str] | None, offered: bool,
) -> None:
    home = account_home("format2-start")

    with released_app_on_purpose():
        result = run_cli(
            start or format2_cmd, *_NEWER_COMMAND, env=journey.child_env(home), cwd=home.base,
            armed_log=journey.armed_log, log=journey.children,
        )

    assert (result.returncode == 0) is offered, result.text


@only_on("only there would a released child go unnoticed")
def test_a_released_child_is_refused_when_the_run_is_switched_on(journey: Any, account_home: Any) -> None:
    home = account_home("format2-start")

    with pytest.raises(AssertionError, match="newer vault format off"):
        run_cli(
            [sys.executable, "-m", "servonaut.main"], "--help", env=journey.child_env(home), cwd=home.base,
            armed_log=journey.armed_log, log=journey.children,
        )
