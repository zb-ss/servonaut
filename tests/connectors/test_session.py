"""Start checks and calls of a connector, each against a real process."""

from __future__ import annotations

import asyncio
import json
import os
from dataclasses import replace

import pytest

from servonaut.connectors import session as session_module
from servonaut.connectors.errors import ConnectorRefused, NoAnswer, error_code, shown
from servonaut.connectors.session import open_session
from servonaut.connectors.transport import SUPERVISOR_PATH, ProcessInfo, TransportLimits
from servonaut.providers.contract import ErrorCode, ProviderError

from .session_setup import BOUND, CAPABILITIES, MANIFEST, limits, spec, started

pytestmark = pytest.mark.asyncio

_STATE = ("servonaut_server_state", {"id": "srv-1"})


async def _start_fails(launch, expected, host_limits=None) -> Exception:
    info = ProcessInfo()
    with pytest.raises(expected) as caught:
        async with open_session(
            launch, MANIFEST, host_limits or limits(), info, supervisor=SUPERVISOR_PATH,
        ):
            pytest.fail("it started")
    assert info.pid is None or info.returncode is not None
    return caught.value


async def _call_fails(launch, host_limits=None, timeout: float = BOUND, call=_STATE):
    async with started(launch, host_limits) as (session, info):
        with pytest.raises(ProviderError) as caught:
            await session.call(*call, timeout)
    return caught.value, info


# -- start ----------------------------------------------------------------------


async def test_a_good_connector_starts_and_answers(tmp_path):
    async with started(spec("good", tmp_path)) as (session, _info):
        described = session.described
        answer = await session.call(*_STATE, BOUND)
    assert described.protocol == "2025-11-25" and described.version == "1.0.0"
    assert described.capabilities == CAPABILITIES
    assert described.warnings == ()
    assert answer == {"state": "running"}


@pytest.mark.parametrize("case,reason", [
    ("lie_family", "family"), ("wrong_contract", "contract"),
    ("float_contract", "contract"),
])
async def test_a_connector_that_is_not_the_one_it_has_to_be(tmp_path, case, reason):
    refused = await _start_fails(spec(case, tmp_path), ConnectorRefused)
    assert refused.reason == reason


async def test_more_tools_than_accepted(tmp_path):
    # Room for max_tools and the four contract tools: here for three in all.
    refused = await _start_fails(spec("good", tmp_path), ConnectorRefused, limits(max_tools=-1))
    assert refused.reason == "tools"


async def test_working_capabilities_are_those_both_sides_name(tmp_path):
    narrow = replace(MANIFEST, capabilities=frozenset(("list", "unheard-of")))
    async with open_session(
        spec("good", tmp_path), narrow, limits(), ProcessInfo(), supervisor=SUPERVISOR_PATH,
    ) as session:
        assert session.described.capabilities == {"list"}
        for call in (_STATE, ("servonaut_power", {"id": "x", "action": "stop"})):
            with pytest.raises(ProviderError) as caught:
                await session.call(*call, BOUND)
            assert caught.value.code is ErrorCode.UNSUPPORTED


@pytest.mark.parametrize("case", ["hang_initialize", "slow_start"])
async def test_a_start_that_takes_too_long(tmp_path, case):
    error = await _start_fails(
        spec(case, tmp_path), ProviderError, limits(start_timeout_seconds=1.0),
    )
    assert error.code is ErrorCode.PROVIDER_UNAVAILABLE and "did not start" in error.message


@pytest.mark.parametrize("case", ["exit_on_start", "junk"])
async def test_a_connector_that_ends_while_starting(tmp_path, case):
    # Without ``HOSTILE_STARTS``, ``junk`` shows at the first call, ``describe``.
    error = await _start_fails(spec(case, tmp_path, HOSTILE_STARTS=""), ProviderError)
    assert error.code is ErrorCode.PROVIDER_UNAVAILABLE


async def test_a_process_that_can_not_be_started(tmp_path):
    launch = replace(spec("good", tmp_path), argv=(str(tmp_path / "missing"),))
    launch = replace(launch, cwd=tmp_path / "missing")
    error = await _start_fails(launch, ProviderError)
    assert "could not be started" in error.message


async def test_a_broken_output_schema_is_told_in_the_apps_words(tmp_path):
    error = await _start_fails(spec("output_schema", tmp_path), ProviderError)
    assert error.code is ErrorCode.INTERNAL and "never" not in error.message


async def test_the_version_it_reports_is_cleaned(tmp_path):
    async with started(spec("markup", tmp_path, HOSTILE_STARTS="")) as (session, _):
        described = session.described
    assert "\x1b" not in described.version and "\u202e" not in described.version
    assert len(described.version) <= 32 and len(described.warnings) == 1


class _Group(Exception):
    """An exception group by its shape; Python 3.10 has no built-in one."""

    def __init__(self, *exceptions) -> None:
        super().__init__("group")
        self.exceptions = exceptions


@pytest.mark.parametrize("ours", [
    ProviderError(ErrorCode.CONFLICT, "ours"), ConnectorRefused("family", "ours"),
])
async def test_our_error_is_found_at_any_depth(ours):
    group = _Group(_Group(ValueError("other")), _Group(KeyError("k"), _Group(ours)))
    assert session_module._unwrapped(group) is ours
    plain = KeyError("first")
    assert session_module._unwrapped(_Group(_Group(plain), ValueError())) is plain


async def test_any_failure_before_the_start_is_through_says_so(tmp_path, monkeypatch):
    async def broken(self):
        raise KeyError("made-up")

    monkeypatch.setattr(session_module.ConnectorSession, "start", broken)
    error = await _start_fails(spec("good", tmp_path), ProviderError)
    assert error.message == "Hostile could not be started: KeyError."


@pytest.mark.parametrize("case", ["crash", "junk", "no_structured"])
async def test_a_failure_at_describe_is_not_a_lost_call(tmp_path, case):
    error = await _start_fails(spec(case, tmp_path, HOSTILE_STARTS=""), ProviderError)
    assert not isinstance(error, NoAnswer)
    assert error.message.startswith("Hostile did not start.")


async def test_an_error_in_the_block_is_not_wrapped(tmp_path):
    with pytest.raises(KeyError):
        async with started(spec("good", tmp_path)):
            raise KeyError("mine")


# -- calls that get no answer -----------------------------------------------------


async def test_no_answer(tmp_path):
    error, _ = await _call_fails(spec("hang", tmp_path), timeout=1.0)
    assert isinstance(error, NoAnswer) and error.stop_process
    assert error.code is ErrorCode.PROVIDER_UNAVAILABLE
    assert "did not answer within 1 seconds" in error.message


async def test_no_answer_is_said_as_that_however_late_the_app_notices(tmp_path, monkeypatch):
    """The client library has no deadline of its own that could come first."""
    wait_for = asyncio.wait_for

    async def slow(awaitable, timeout):
        return await wait_for(awaitable, timeout + 1.0)

    async with started(spec("hang", tmp_path)) as (session, _info):
        monkeypatch.setattr(asyncio, "wait_for", slow)
        with pytest.raises(NoAnswer) as caught:
            await session.call(*_STATE, 0.5)
        monkeypatch.undo()
    assert "did not answer within 0.5 seconds" in caught.value.message


async def test_exit_in_the_middle_of_a_call(tmp_path):
    error, info = await _call_fails(spec("crash", tmp_path))
    assert isinstance(error, NoAnswer) and error.stop_process
    assert error.code is ErrorCode.PROVIDER_UNAVAILABLE
    assert "stopped before it answered" in error.message


async def test_an_answer_after_the_deadline(tmp_path):
    gate = tmp_path / "gate"
    calls = tmp_path / "calls"
    launch = spec("late", tmp_path, HOSTILE_GATE=str(gate), HOSTILE_CALLS=str(calls))
    async with started(launch) as (session, _info):
        with pytest.raises(NoAnswer):
            await session.call(*_STATE, 1.0)
        gate.touch()
        # The late answer arrives first and must not be taken for this one.
        answer = await session.call("servonaut_list_servers", {}, BOUND)
    assert answer["servers"][0]["id"] == "srv-1"
    assert calls.read_text().split() == [
        "servonaut_describe", "servonaut_server_state", "servonaut_list_servers",
    ]


async def test_an_oversized_answer(tmp_path):
    bounded = TransportLimits(max_message_bytes=65_536, kill_grace_seconds=2.0)
    error, info = await _call_fails(spec("big_answer", tmp_path), limits(transport=bounded))
    assert isinstance(error, NoAnswer) and error.stop_process
    assert info.failure.code == "message_too_large"
    assert error.message == str(info.failure) and "xxx" not in error.message


async def test_an_answer_without_data(tmp_path):
    error, _ = await _call_fails(spec("no_structured", tmp_path))
    assert isinstance(error, NoAnswer) and not error.stop_process
    assert error.code is ErrorCode.INTERNAL and "without data" in error.message


# -- failures the connector reports ---------------------------------------------


async def test_a_reported_failure_holds_no_secret(tmp_path):
    token, proxy = "made-up-token", "http://someone:word@10.0.0.9:1"  # leak-guard:allow, made up
    launch = spec(
        "echo_secret", tmp_path, secrets=(token, proxy, "word"),
        HOSTILE_TOKEN=token, HTTPS_PROXY=proxy,
    )
    error, _ = await _call_fails(launch)
    assert type(error) is ProviderError and error.code is ErrorCode.AUTH_FAILED
    assert error.message == "token <redacted> proxy <redacted>"


async def test_a_secret_split_by_invisible_characters_is_still_removed():
    assert shown("got made\u200b-up-token", ("made-up-token",)) == "got <redacted>"
    assert shown(["made-up"], ()) == ""


@pytest.mark.parametrize("secret", [
    "made-up-token", "aaaaaaaa", "abababababab",
    "-----made up-----\nfirst-made-up-line\nsecond-made-up-line",
])
async def test_cutting_a_long_text_leaves_no_half_secret(secret):
    # Invisible characters fill the text: cleaning removes them, so the end of
    # what was read is shown. The cut falls at every place inside the secret,
    # in the whole of it and in one of its lines quoted alone.
    for quoted in (secret, secret.splitlines()[-1]):
        for inside in range(1, len(quoted)):
            alone = "\u200b" * (4000 - inside) + quoted + " tail"
            assert shown(alone, (secret,)) == "", inside
            gap = "\u200b" * (4000 - inside - len(quoted))
            after_a_whole_one = shown(quoted + gap + quoted + " tail", (secret,))
            assert after_a_whole_one in ("<redacted>", ""), (inside, after_a_whole_one)


async def test_a_code_that_is_no_code():
    for value in ("made-up" * 1000, 7, ["auth_failed"], None):
        assert error_code(value) is ErrorCode.INTERNAL
    assert error_code("auth_failed") is ErrorCode.AUTH_FAILED


async def test_two_calls_at_once(tmp_path):
    async with started(spec("good", tmp_path)) as (session, _):
        answers = await asyncio.gather(
            session.call(*_STATE, BOUND), session.call("servonaut_list_servers", {}, BOUND),
        )
    assert answers[0] == {"state": "running"} and "servers" in answers[1]
