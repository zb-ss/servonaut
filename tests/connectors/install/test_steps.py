"""The step runner's own promises."""

from __future__ import annotations

import os
import sys

import pytest

from servonaut.connectors.install import steps


def _runner(tmp_path) -> steps.StepRunner:
    return steps.StepRunner(
        cwd=tmp_path, env=dict(os.environ), limits=steps.StepLimits(30, 30, 60),
    )


@pytest.mark.skipif(not hasattr(os, "waitid"), reason="asks with waitid")
def test_the_group_is_killed_before_the_command_is_collected(tmp_path, monkeypatch):
    """Collected first, its number could belong to another program by then."""
    real, uncollected = os.killpg, []

    def _killpg(group, number):
        os.waitid(os.P_PID, group, os.WEXITED | os.WNOWAIT)  # fails once collected
        uncollected.append(group)
        real(group, number)

    monkeypatch.setattr(steps.os, "killpg", _killpg)

    assert _runner(tmp_path)([sys.executable, "-c", "print(1)"], {}).strip() == "1"
    assert len(uncollected) == 1


@pytest.mark.skipif(os.name != "posix", reason="ends itself with a signal")
def test_an_end_by_signal_says_nothing_about_what_was_asked(tmp_path):
    ends = {"signal": "import os, signal; os.kill(os.getpid(), signal.SIGKILL)",
            "status": "raise SystemExit(3)"}
    ran = {}
    for name, script in ends.items():
        with pytest.raises(steps.StepError) as caught:
            _runner(tmp_path)([sys.executable, "-c", script], {})
        ran[name] = caught.value.ran

    assert ran == {"signal": False, "status": True}
