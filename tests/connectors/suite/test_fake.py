"""Ending the processes of a run."""

from __future__ import annotations

import os
import signal
from types import SimpleNamespace

import pytest

from servonaut.connectors.suite.fake import end_group

pytestmark = pytest.mark.skipif(os.name != "posix", reason="process groups")


@pytest.mark.parametrize("returncode, alive, sent", [
    (None, True, [signal.SIGKILL]),
    (0, True, [0, signal.SIGKILL]),
    (0, False, [0]),
])
def test_an_empty_group_of_an_ended_process_gets_no_signal(
    monkeypatch, returncode, alive, sent,
):
    signals = []

    def killpg(group, number):
        signals.append(number)
        if not alive:
            raise ProcessLookupError

    monkeypatch.setattr(os, "killpg", killpg)
    end_group(SimpleNamespace(pid=4242, returncode=returncode))
    assert signals == sent
