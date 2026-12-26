"""The processes of a run: what the stand-in gets, and how it is ended."""

from __future__ import annotations

import asyncio
import os
import signal
import sys
from types import SimpleNamespace

import pytest

from servonaut.connectors.suite.fake import end_group, started_fake


@pytest.mark.skipif(os.name != "posix", reason="process groups")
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


_SEEN = (
    "import json, os, sys\n"
    "print(json.dumps({'url': 'http://127.0.0.1:1',\n"
    "    'accounts': [{'SEEN': ','.join(os.environ), 'HOME': os.environ['HOME']}]}))\n"
    "sys.stdout.flush()\n"
    "sys.stdin.read()\n"
)


@pytest.mark.skipif(os.name == "nt", reason="Windows passes a few more")
def test_the_stand_in_gets_no_variable_of_the_user(tmp_path, monkeypatch):
    monkeypatch.setenv("MADE_UP_CLOUD_TOKEN", "not-for-the-stand-in")
    script = tmp_path / "fake_api.py"
    script.write_text(_SEEN, encoding="utf-8")

    async def seen() -> dict:
        async with started_fake(sys.executable, script, tmp_path, 30) as fake:
            return fake.accounts[0]

    account = asyncio.run(seen())
    # LC_CTYPE is set by Python itself when no locale is set.
    assert set(account["SEEN"].split(",")) <= {"PATH", "HOME", "USERPROFILE", "LC_CTYPE"}
    assert account["HOME"] == str(tmp_path)
