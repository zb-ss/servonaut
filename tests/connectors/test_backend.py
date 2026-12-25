"""The provider backend over a connector: rules, and a real process."""

from __future__ import annotations

import json
from dataclasses import replace

import pytest

from servonaut.connectors import backend as backend_module
from servonaut.connectors import errors
from servonaut.connectors.backend import ConnectorBackend, LaunchRefused
from servonaut.connectors.errors import NoAnswer
from servonaut.connectors.launch import LaunchError
from servonaut.connectors.store import StoreError
from servonaut.connectors.text import outside_text
from servonaut.providers.contract import (
    check_listing,
    ErrorCode,
    PowerAction,
    ProviderError,
    validate_listing,
)

from .session_setup import CAPABILITIES, SessionCaller, limits, spec, started

pytestmark = pytest.mark.asyncio


class _Caller:
    """Answers from a list; an exception in it is raised."""

    def __init__(self, *answers) -> None:
        self._answers = list(answers)
        self.calls: list = []

    async def call(self, launch, tool, arguments, timeout):
        self.calls.append((tool, arguments, timeout))
        answer = self._answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer


def _backend(caller, tmp_path, *, launch=None, capabilities=CAPABILITIES, **changes):
    launch = launch or spec("good", tmp_path)
    return ConnectorBackend("Hostile", lambda: launch, capabilities, limits(**changes), caller)


def _page(*servers, **changes) -> dict:
    return {"servers": list(servers), "complete": True, "problems": [], **changes}


def _server(number: int = 1, **changes) -> dict:
    return {"id": f"srv-{number}", "name": f"web-{number}", "state": "running", **changes}


async def _listed(tmp_path, *answers, **options):
    return await _backend(_Caller(*answers), tmp_path, **options).list_servers()


async def _fails(awaitable) -> ProviderError:
    with pytest.raises(ProviderError) as caught:
        await awaitable
    return caught.value


# -- listing ------------------------------------------------------------------


async def test_pages_are_put_together(tmp_path):
    caller = _Caller(_page(_server(1), next_cursor="two"), _page(_server(2)))
    listing = await _backend(caller, tmp_path).list_servers()
    assert [server.id for server in listing.servers] == ["srv-1", "srv-2"]
    assert listing.complete and listing.problems == ()
    assert [arguments for _, arguments, _ in caller.calls] == [{}, {"cursor": "two"}]


@pytest.mark.parametrize("complete", [False, None, 1, "true"])
async def test_one_page_that_is_not_complete_makes_the_listing_so(tmp_path, complete):
    listing = await _listed(
        tmp_path, _page(next_cursor="two"), _page(complete=complete),
    )
    assert listing.complete is False


@pytest.mark.parametrize("before", [[], [_page(_server(), next_cursor="two")]])
async def test_an_error_on_any_page_fails_the_listing(tmp_path, before):
    failure = ProviderError(ErrorCode.AUTH_FAILED, "Sign-in failed.", retry_after_seconds=5)
    error = await _fails(_listed(tmp_path, *before, failure))
    assert (error.code, error.message, error.retry_after_seconds) == (
        ErrorCode.AUTH_FAILED, "Sign-in failed.", 5,
    )


async def test_the_time_for_all_pages_together(tmp_path):
    caller = _Caller(_page())
    backend = _backend(caller, tmp_path, listing_timeout_seconds=0.0)
    error = await _fails(backend.list_servers())
    assert "took too long" in error.message and caller.calls == []


async def test_a_bad_record_is_left_out_and_the_listing_stays_complete(tmp_path):
    bad = [
        {"name": "no id", "state": "running"}, "text", _server(3, public_ip="nowhere"),
        _server(4, ssh_port=10**9), _server(5, name=["x"]), _server(6, tags={"a": 1}),
        _server(7, hostname="h" * 100_000), _server(8, id="i" * 100_000),
    ]
    listing = validate_listing("hostile", await _listed(tmp_path, _page(_server(), *bad)))
    assert [server.id for server in listing.servers] == ["srv-1"]
    assert listing.complete and len(listing.problems) == len(bad)
    for problem in listing.problems:
        assert "no id" not in problem.message and "srv-" not in problem.message


async def test_record_fields_are_cut_and_cleaned(tmp_path):
    tags = {f"k{number}": "v" for number in range(500)}
    raw = _server(
        1, name="n\u202e\x1b" + "a" * 1000, region="r" * 1000, state="on fire",
        tags=tags, unknown="x" * 100_000, ssh_port=22,
    )
    (record,) = (await _listed(tmp_path, _page(raw))).servers
    assert record.name == "n" + "a" * 254 and len(record.region) == 128
    assert record.state == "unknown" and len(record.tags) == 100
    assert validate_listing("hostile", await _listed(tmp_path, _page(raw))).servers


async def test_problems_are_cleaned_scrubbed_and_bounded(tmp_path):
    problems = [{"scope": "s\x1b", "code": "made-up", "message": "key made-up-token"}]
    launch = spec("good", tmp_path, secrets=("made-up-token",))
    listing = await _listed(
        tmp_path, _page(problems=problems * 20 + [5]), launch=launch, max_listing_problems=3,
    )
    assert len(listing.problems) == 3
    first = listing.problems[0]
    assert (first.scope, first.code, first.message) == (
        "s", ErrorCode.INTERNAL, "key <redacted>",
    )


@pytest.mark.parametrize("pages,changes", [
    ([{"complete": True}], {}),
    ([_page(_server(1), _server(2))], {"max_page_servers": 1}),
    ([_page(_server(1), next_cursor="b"), _page(_server(2))], {"max_listing_servers": 1}),
    ([_page(next_cursor="b"), _page(next_cursor="c")], {"max_listing_pages": 2}),
    ([_page(next_cursor="b"), _page(next_cursor="b")], {}),
    ([_page(next_cursor="c" * 1025)], {}),
    ([_page(next_cursor="")], {}),
    ([_page(next_cursor=7)], {}),
])
async def test_a_listing_outside_the_limits_fails(tmp_path, pages, changes):
    error = await _fails(_listed(tmp_path, *pages, **changes))
    assert error.code is ErrorCode.INTERNAL


@pytest.mark.parametrize("later", ["changed", "removed"])
async def test_an_account_that_changes_between_pages_fails_the_listing(tmp_path, later):
    first = spec("good", tmp_path)
    specs = [first, first]

    def factory():
        if specs:
            return specs.pop()
        if later == "removed":
            raise StoreError("This account is gone.")
        return replace(first, fingerprint="another")

    caller = _Caller(*[_page(_server(n), next_cursor=str(n)) for n in (1, 2, 3)])
    backend = ConnectorBackend("Hostile", factory, CAPABILITIES, limits(), caller)
    error = await _fails(backend.list_servers())
    # The second page had the same settings; the third must not be asked for.
    assert len(caller.calls) == 2
    if later == "changed":
        assert error.message == (
            "The account's settings changed while its servers were listed. "
            "Refresh the list."
        )
    else:
        assert error.message == "This account is gone."


# -- state and power ------------------------------------------------------------


@pytest.mark.parametrize("answer,expected", [("stopped", "stopped"), ("gone", "unknown")])
async def test_a_state(tmp_path, answer, expected):
    backend = _backend(_Caller({"state": answer}), tmp_path)
    assert await backend.server_state("srv-1") == expected


async def test_a_state_that_is_no_text(tmp_path):
    error = await _fails(_backend(_Caller({}), tmp_path).server_state("srv-1"))
    assert error.code is ErrorCode.INTERNAL


@pytest.mark.parametrize("answer", [
    NoAnswer(ErrorCode.PROVIDER_UNAVAILABLE, "gone"),
    NoAnswer(ErrorCode.INTERNAL, "unreadable"),
    {"accepted": False}, {"accepted": 1}, {},
])
async def test_a_power_call_without_an_answer_is_unknown_and_not_repeated(tmp_path, answer):
    caller = _Caller(answer)
    error = await _fails(_backend(caller, tmp_path).power("srv-1", PowerAction.STOP))
    assert error.message == (
        "Hostile did not answer, so it is not known whether the stop worked. "
        "Refresh the list and look at the server's state before you do anything else."
    )
    assert len(caller.calls) == 1


async def test_a_refused_power_call_keeps_its_reason(tmp_path):
    caller = _Caller(ProviderError(ErrorCode.CONFLICT, "Already stopped."))
    error = await _fails(_backend(caller, tmp_path).power("srv-1", PowerAction.STOP))
    assert error.message == "Already stopped."


async def test_an_accepted_power_call(tmp_path):
    caller = _Caller({"accepted": True})
    await _backend(caller, tmp_path).power("srv-1", PowerAction.REBOOT)
    ((tool, arguments, timeout),) = caller.calls
    assert (tool, arguments) == ("servonaut_power", {"id": "srv-1", "action": "reboot"})
    assert timeout == limits().power_timeout_seconds


async def test_a_capability_that_is_not_declared_never_reaches_the_process(tmp_path):
    caller = _Caller()
    backend = _backend(caller, tmp_path, capabilities=frozenset(("list",)))
    for call in (backend.server_state("x"), backend.power("x", PowerAction.START)):
        assert (await _fails(call)).code is ErrorCode.UNSUPPORTED
    assert caller.calls == []


# -- what the start says ----------------------------------------------------------


@pytest.mark.parametrize("error", [
    LaunchError("interpreter_missing", "The Python is missing."),
    StoreError("The folder is a link."),
])
async def test_why_it_can_not_be_started_reaches_the_caller(tmp_path, error):
    def factory():
        raise error

    backend = ConnectorBackend("Hostile", factory, CAPABILITIES, limits(), _Caller())
    failure = await _fails(backend.list_servers())
    assert failure.code is ErrorCode.INVALID_SETTINGS and failure.message == str(error)
    if isinstance(error, LaunchError):
        assert isinstance(failure, LaunchRefused)
        assert failure.launch_code == "interpreter_missing"


async def test_notices_reach_the_caller(tmp_path):
    launch = spec("good", tmp_path, notices=("HTTPS_PROXY was left out.",))
    listing = await _listed(tmp_path, _page(), launch=launch)
    assert listing.complete
    assert [p.message for p in listing.problems] == ["HTTPS_PROXY was left out."]
    failure = ProviderError(ErrorCode.PROVIDER_UNAVAILABLE, "No route.")
    for call in ("list_servers", "server_state"):
        backend = _backend(_Caller(failure), tmp_path, launch=launch)
        arguments = () if call == "list_servers" else ("srv-1",)
        error = await _fails(getattr(backend, call)(*arguments))
        assert error.message == "No route. HTTPS_PROXY was left out."


# -- with a real process ------------------------------------------------------------


async def _through(case: str, tmp_path, use, **env):
    launch = spec(case, tmp_path, **env)
    async with started(launch) as (session, _info):
        backend = _backend(SessionCaller(session), tmp_path, launch=launch)
        return await use(backend)


async def _listing(backend):
    return validate_listing("hostile", await backend.list_servers())


async def test_a_real_listing_of_two_pages(tmp_path):
    listing = await _through("paged", tmp_path, _listing)
    assert [server.id for server in listing.servers] == ["srv-1", "srv-2"]
    assert listing.complete


async def test_a_real_second_page_that_fails(tmp_path):
    error = await _fails(_through("page_fails", tmp_path, _listing))
    assert error.code is ErrorCode.RATE_LIMITED


class _StartingCaller:
    """Starts the connector for the call, as the host does for the first one."""

    async def call(self, launch, tool, arguments, timeout):
        async with started(launch) as (session, _info):
            return await session.call(tool, arguments, timeout)


async def test_a_connector_that_exits_while_starting_has_sent_no_power_call(tmp_path):
    calls = tmp_path / "calls"
    # ``HOSTILE_STARTS`` empty: it exits at ``servonaut_describe``.
    launch = spec("crash", tmp_path, HOSTILE_STARTS="", HOSTILE_CALLS=str(calls))
    backend = _backend(_StartingCaller(), tmp_path, launch=launch)
    error = await _fails(backend.power("srv-1", PowerAction.STOP))
    assert error.code is ErrorCode.PROVIDER_UNAVAILABLE
    assert error.message.startswith("Hostile did not start.")
    assert "not known" not in error.message
    assert calls.read_text().split() == ["servonaut_describe"]


# -- a huge answer costs no time ------------------------------------------------


@pytest.fixture
def cleaned(monkeypatch):
    """The length of every text that is cleaned."""
    lengths: list = []

    def counting(value, limit):
        lengths.append(len(value) if isinstance(value, str) else 0)
        return outside_text(value, limit)

    monkeypatch.setattr(backend_module, "outside_text", counting)
    monkeypatch.setattr(errors, "outside_text", counting)
    return lengths


async def test_only_the_problems_that_are_kept_are_read(tmp_path, cleaned):
    problems = [{"scope": "s", "message": "m"}] * 100_000
    listing = await _listed(
        tmp_path, _page(problems=problems, next_cursor="b"), _page(problems=problems),
        max_listing_problems=3,
    )
    assert len(listing.problems) == 3
    assert len(cleaned) <= 3 * 3


async def test_only_the_start_of_a_long_text_is_read(tmp_path, cleaned):
    huge = "a" * 1_000_000
    raw = _server(1, name=huge, type=huge, region=huge, hostname=huge)
    await _listed(tmp_path, _page(raw, problems=[{"scope": huge, "message": huge}]))
    assert max(cleaned) <= 4000


async def test_only_so_many_tags_are_read(tmp_path, cleaned):
    long_keys = {f"{number}" + "k" * 600: "v" for number in range(5000)}
    short = {f"k{number}": "v" for number in range(5000)}
    for tags, kept in ((long_keys, 0), (short, 100), ({"a": "v" * 100_000}, 0)):
        cleaned.clear()
        (record,) = (await _listed(tmp_path, _page(_server(tags=tags)))).servers
        assert len(record.tags) == kept
        assert len(cleaned) <= 201 and max(cleaned) <= 1024


@pytest.mark.parametrize("case", ["huge_page", "repeat_cursor", "long_cursor"])
async def test_a_real_listing_that_is_refused(tmp_path, case):
    error = await _fails(_through(case, tmp_path, _listing))
    assert error.code is ErrorCode.INTERNAL


async def test_a_real_listing_without_end(tmp_path):
    launch = spec("huge_listing", tmp_path)
    async with started(launch) as (session, _info):
        backend = _backend(SessionCaller(session), tmp_path, max_listing_pages=5)
        error = await _fails(backend.list_servers())
    assert "more pages" in error.message


async def test_a_real_bad_record(tmp_path):
    listing = await _through("bad_record", tmp_path, _listing)
    assert len(listing.servers) == 1 and listing.complete and len(listing.problems) == 1


async def test_real_markup_comes_out_inert(tmp_path):
    listing = await _through("markup", tmp_path, _listing)
    (server,) = listing.servers
    shown_texts = [server.name, server.region, server.type, *server.tags.values(),
                   listing.problems[0].message, listing.problems[0].scope]
    for text in shown_texts:
        assert text and not {"\x1b", "\x07", "\u202e", "\u200b"} & set(text)


@pytest.mark.parametrize("case", ["hang", "crash"])
async def test_a_real_power_call_that_is_lost_is_sent_once(tmp_path, case):
    calls = tmp_path / "calls"
    launch = spec(case, tmp_path, HOSTILE_CALLS=str(calls))
    async with started(launch) as (session, _info):
        backend = _backend(SessionCaller(session), tmp_path, power_timeout_seconds=1.0)
        error = await _fails(backend.power("srv-1", PowerAction.START))
    assert "not known whether the start worked" in error.message
    assert calls.read_text().split().count("servonaut_power") == 1


async def test_an_id_that_hides_characters_is_left_out(tmp_path):
    hidden = ("srv\u200b1", "srv\U000e00691", "srv\n1", "srv\u202e1")
    servers = [_server(number + 2, id=value) for number, value in enumerate(hidden)]
    listing = validate_listing("hostile", await _listed(tmp_path, _page(_server(1), *servers)))
    assert [server.id for server in listing.servers] == ["srv-1"]
    assert listing.complete and len(listing.problems) == len(hidden)


async def test_the_accounts_secret_is_not_in_a_server_field(tmp_path):
    token = "made-up-token-123456"
    server = _server(
        1, name=f"a {token} b", type=token, region=f"x{token[:6]}\u200b{token[6:]}",
        tags={f"k-{token}": "v", "key": f"v-{token}", "long": "y" * 900},
    )
    listing = await _listed(tmp_path, _page(server), launch=replace(spec("good", tmp_path), secrets=(token,)))
    (record,) = listing.servers
    shown = json.dumps([record.name, record.type, record.region, dict(record.tags)])
    assert token not in shown and "<redacted>" in record.name
    assert len(record.tags["long"]) == 900  # not cut to the length of a message


async def test_all_pages_together_have_a_size(tmp_path):
    pages = [_page(_server(number, name="n" * 200), next_cursor=str(number))
             for number in range(1, 4)]
    failure = await _fails(_listed(tmp_path, *pages, _page(), max_listing_bytes=700))
    assert failure.code is ErrorCode.INTERNAL and "more data" in failure.message
    assert len((await _listed(tmp_path, *pages, _page(), max_listing_bytes=4000)).servers) == 3


@pytest.mark.asyncio
@pytest.mark.parametrize("field", ["id", "hostname", "ssh_username"])
async def test_a_server_with_a_secret_in_a_field_used_as_it_is_is_left_out(tmp_path, field):
    token = "made-up-token"
    holding = [_server(number, **{field: f"a-{token}"}) for number in (1, 2)]
    launch = replace(spec("good", tmp_path), secrets=(token,))
    listing = await _listed(tmp_path, _page(*holding, _server(3)), launch=launch)
    checked, rejected = check_listing("hostile", listing)
    assert [server.id for server in checked.servers] == [_server(3)["id"]]
    assert checked.complete and len(rejected) == 2
    assert all(field in item.message or field == "id" for item in rejected)
    assert token not in repr(rejected) + repr(checked)
