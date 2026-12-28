"""CachedProvider: the cache, its failures and the power actions."""

from __future__ import annotations

import asyncio
import json
import os
import socket
import stat

import pytest

from servonaut.providers.cached import CachedProvider
from servonaut.providers.contract import (
    ErrorCode,
    ListingProblem,
    PowerAction,
    ProviderError,
)
from servonaut.utils.network_errors import is_no_answer

from .contract_fakes import (
    CAPABILITIES,
    FakeBackend,
    record,
    registered_fake,  # noqa: F401
)


def _run(coro):
    return asyncio.run(coro)


@pytest.fixture
def backend() -> FakeBackend:
    return FakeBackend([record("101", "web-1")])


@pytest.fixture
def make(tmp_path, backend):
    def build(**options) -> CachedProvider:
        return CachedProvider(
            "examplecloud", backend,
            cache_path=options.get("cache_path", tmp_path / "examplecloud_cache.json"),
            cache_ttl_seconds=3600,
            capabilities=options.get("capabilities", CAPABILITIES),
            secrets=options.get("secrets", ()),
        )

    return build


@pytest.fixture
def cache(tmp_path):
    return tmp_path / "examplecloud_cache.json"


def test_a_fresh_cache_is_returned_without_a_call(make, backend) -> None:
    provider = make()
    first = _run(provider.fetch_instances_cached())
    assert _run(provider.fetch_instances_cached()) == first
    assert backend.list_calls == 1
    _run(provider.fetch_instances_cached(force_refresh=True))
    assert backend.list_calls == 2


def test_a_complete_listing_is_saved_privately(make, cache) -> None:
    provider = make()
    assert not provider.has_cached_instances()
    rows = _run(provider.fetch_instances_cached())
    assert [r["id"] for r in rows] == ["examplecloud-101"]
    assert provider.get_cached_instances() == rows
    assert provider.has_cached_instances() and provider.is_cache_fresh()
    if os.name == "posix":
        assert stat.S_IMODE(cache.stat().st_mode) == 0o600


def test_a_failure_with_a_cache_returns_the_cached_rows(make, backend, cache) -> None:
    provider = make()
    rows = _run(provider.fetch_instances_cached())
    before = cache.read_bytes()
    backend.fail_with = ProviderError(ErrorCode.AUTH_FAILED, "Token refused.")
    assert _run(provider.fetch_instances_cached(force_refresh=True)) == rows
    assert provider.last_fetch_error == "Token refused."
    assert provider.last_fetch_exception.code == ErrorCode.AUTH_FAILED
    assert provider.last_fetch_partial is False
    assert cache.read_bytes() == before


def test_a_failure_without_a_cache_raises(make, backend) -> None:
    backend.fail_with = ProviderError(ErrorCode.AUTH_FAILED, "Token refused.")
    provider = make()
    with pytest.raises(ProviderError, match="Token refused."):
        _run(provider.fetch_instances_cached())
    assert not is_no_answer(provider.last_fetch_exception)


@pytest.mark.parametrize("failure", [
    ProviderError(ErrorCode.PROVIDER_UNAVAILABLE, "No answer."),
    TimeoutError("No answer."),
    ConnectionRefusedError("No answer."),
])
def test_an_unreachable_provider_reads_as_no_answer(make, backend, failure) -> None:
    backend.fail_with = failure
    with pytest.raises(ConnectionError, match="No answer.") as caught:
        _run(make().fetch_instances_cached())
    assert is_no_answer(caught.value)


def test_a_bug_in_a_backend_is_reported_not_raised_raw(make, backend) -> None:
    backend.fail_with = KeyError("servers")
    with pytest.raises(ProviderError) as caught:
        _run(make().fetch_instances_cached())
    assert caught.value.code == ErrorCode.INTERNAL


def test_cancellation_passes_through(make, backend) -> None:
    backend.fail_with = asyncio.CancelledError()
    with pytest.raises(asyncio.CancelledError):
        _run(make().fetch_instances_cached())


def test_an_incomplete_listing_is_shown_and_never_saved(
    make, backend, cache, registered_fake,  # noqa: F811
) -> None:
    provider = make()
    _run(provider.fetch_instances_cached())
    before = cache.read_bytes()
    backend.servers = [record("102", "web-2")]
    backend.complete = False
    backend.problems = [ListingProblem("eu", ErrorCode.RATE_LIMITED, "Too many requests.")]
    rows = _run(provider.fetch_instances_cached(force_refresh=True))
    assert [r["name"] for r in rows] == ["web-2"]
    assert provider.last_fetch_partial is True
    assert provider.last_fetch_error == "eu: Too many requests."
    assert provider.last_fetch_exception is None
    assert cache.read_bytes() == before

    backend.problems = []
    _run(provider.fetch_instances_cached(force_refresh=True))
    assert provider.last_fetch_error == "Not every ExampleCloud server could be listed."

    backend.complete = True
    _run(provider.fetch_instances_cached(force_refresh=True))
    assert (provider.last_fetch_error, provider.last_fetch_partial) == (None, False)
    assert cache.read_bytes() != before


def test_a_bad_record_is_reported_and_the_rest_is_saved(
    make, backend, caplog, registered_fake,  # noqa: F811
) -> None:
    backend.servers = [record("101", "web-1"), record("102", "web-2", ssh_port="x")]
    provider = make()
    rows = _run(provider.fetch_instances_cached())
    assert [r["name"] for r in rows] == ["web-1"]
    assert provider.get_cached_instances() == rows and provider.is_cache_fresh()
    assert provider.last_fetch_error == (
        "One ExampleCloud server was left out of the list. "
        "Not listed because its ssh_port is not valid."
    )
    assert provider.last_fetch_partial is True
    assert provider.last_fetch_exception is None
    assert provider.last_fetch_error in caplog.text

    backend.servers.append(record("103", "web-3", state="active"))
    _run(provider.fetch_instances_cached(force_refresh=True))
    assert provider.last_fetch_error == (
        "2 ExampleCloud servers were left out of the list. "
        "The first problem: Not listed because its ssh_port is not valid."
    )


def test_a_repeated_entry_leaves_no_server_out(make, backend) -> None:
    backend.servers = [record("101", "web-1"), record("101", "web-1")]
    provider = make()
    _run(provider.fetch_instances_cached())
    assert (provider.last_fetch_error, provider.last_fetch_partial) == (None, False)


@pytest.mark.parametrize("count", [1, 2])
@pytest.mark.parametrize("complete", [True, False])
def test_a_listing_with_every_entry_rejected_has_failed(
    make, backend, cache, count, complete, registered_fake,  # noqa: F811
) -> None:
    provider = make()
    rows = _run(provider.fetch_instances_cached())
    before = cache.read_bytes()
    backend.servers = [record(str(i), "web", state="active") for i in range(count)]
    backend.complete = complete
    assert _run(provider.fetch_instances_cached(force_refresh=True)) == rows
    assert cache.read_bytes() == before
    assert provider.last_fetch_error.startswith(
        "No ExampleCloud server could be listed, because "
    )
    assert "Not listed because its state is not valid." in provider.last_fetch_error
    assert provider.last_fetch_partial is False
    assert provider.last_fetch_exception.code == ErrorCode.INTERNAL

    cache.unlink()
    with pytest.raises(ProviderError, match="could be listed"):
        _run(provider.fetch_instances_cached(force_refresh=True))
    assert not cache.exists()


@pytest.mark.parametrize("row", [
    {"id": "othercloud-101", "native_id": "101", "provider": "othercloud"},
    {"id": "101", "native_id": "101"},
])
def test_another_providers_row_is_never_acted_on(make, backend, row) -> None:
    provider = make()
    for call in (provider.power(row, PowerAction.STOP), provider.server_state(row)):
        with pytest.raises(ProviderError, match="not a .* server"):
            _run(call)
    assert backend.power_calls == [] and backend.state_calls == []


_KEY = "-----BEGIN EXAMPLE KEY-----\nabcdefgh12345678\nijklmnop90123456\n-----END EXAMPLE KEY-----"
_JSON_KEY = '{"key_id": "k-1",\n "key": "qrstuvwx"}'


@pytest.mark.parametrize("secrets,message,shown", [
    (("tok-123\n",), "token tok-123 refused", "token <redacted> refused"),
    ((" tok-123 ",), "token=tok-123;", "token=<redacted>;"),
    (("tok\t123",), "token tok\t123 refused", "token <redacted> refused"),
    ((_KEY,), "bad key " + _KEY, "bad key <redacted>"),
    ((_KEY,), "line ijklmnop90123456 is bad", "line <redacted> is bad"),
    ((_JSON_KEY,), "bad " + _JSON_KEY.replace("\n", " "), "bad <redacted>"),
    (("tok-123", "a-tok-123-b"), "a-tok-123-b and tok-123", "<redacted> and <redacted>"),
    ((None, 5, "", "  ", "tok-123"), "tok-123 refused", "<redacted> refused"),
    (None, "refused", "refused"),
    ("tok-123", "tok-123 refused", "<redacted> refused"),
])
def test_a_secret_is_hidden_however_it_is_written(make, backend, secrets, message, shown) -> None:
    backend.fail_with = RuntimeError(message)
    with pytest.raises(ProviderError) as caught:
        _run(make(secrets=secrets).fetch_instances_cached())
    assert caught.value.message == shown


def test_a_message_is_cut_to_length(make, backend) -> None:
    provider = make(secrets=("tok-123",))
    backend.fail_with = RuntimeError("x" * 495 + "tok-123" + "y" * 500)
    with pytest.raises(ProviderError) as caught:
        _run(provider.fetch_instances_cached())
    assert caught.value.message == "x" * 495 + "<reda"

    backend.fail_with = None
    backend.complete = False
    backend.problems = [ListingProblem("eu", ErrorCode.INTERNAL, "z" * 400)] * 3
    _run(provider.fetch_instances_cached())
    assert len(provider.last_fetch_error) == 500


@pytest.mark.parametrize("content", [
    "not json", "[]", '{"instances": []}', '{"timestamp": "x", "instances": []}',
    '{"timestamp": "2026-01-01T00:00:00", "instances": [{"name": "web-1"}]}',
])
def test_an_unusable_cache_counts_as_none(make, cache, content) -> None:
    cache.write_text(content)
    provider = make()
    assert not provider.has_cached_instances()
    assert provider.get_cached_instances() == []


def test_secrets_never_reach_a_message_or_the_log(make, backend, caplog) -> None:
    secrets = ("tok-123", "tok-123-long")
    provider = make(secrets=secrets)
    _run(provider.fetch_instances_cached())
    backend.fail_with = RuntimeError("refused tok-123-long\nand tok-123")
    _run(provider.fetch_instances_cached(force_refresh=True))
    assert provider.last_fetch_error == "refused <redacted> and <redacted>"
    assert "tok-123" not in str(provider.last_fetch_exception) + caplog.text

    row = provider.get_cached_instances()[0]
    for call in (provider.power(row, PowerAction.STOP), provider.server_state(row)):
        with pytest.raises(ProviderError) as caught:
            _run(call)
        assert "tok-123" not in caught.value.message
        assert caught.value.__context__ is None and caught.value.__cause__ is None

    backend.fail_with = None
    backend.complete = False
    backend.problems = [ListingProblem("tok-123", ErrorCode.INTERNAL, "tok-123-long")]
    _run(provider.fetch_instances_cached(force_refresh=True))
    assert provider.last_fetch_error == "<redacted>: <redacted>"
    assert "tok-123" not in caplog.text


def test_power_uses_the_native_id_and_keeps_the_rows_as_stale(make, backend, cache) -> None:
    provider = make()
    rows = _run(provider.fetch_instances_cached())
    _run(provider.power(rows[0], PowerAction.REBOOT))
    assert backend.power_calls == [("101", PowerAction.REBOOT)]
    assert cache.exists() and not provider.is_cache_fresh()
    assert provider.get_cached_instances() == rows
    backend.fail_with = ProviderError(ErrorCode.PROVIDER_UNAVAILABLE, "No answer.")
    assert _run(provider.fetch_instances_cached()) == rows
    assert backend.list_calls == 2


def test_a_failed_power_call_leaves_the_cache_stale(make, backend) -> None:
    provider = make()
    rows = _run(provider.fetch_instances_cached())
    backend.fail_with = ProviderError(ErrorCode.CONFLICT, "Busy.")
    with pytest.raises(ProviderError, match="Busy."):
        _run(provider.power(rows[0], PowerAction.STOP))
    assert not provider.is_cache_fresh()
    assert provider.get_cached_instances() == rows


def test_server_state_reads_the_backend(make, backend) -> None:
    provider = make()
    row = _run(provider.fetch_instances_cached())[0]
    backend.states = ["pending", "rebooting"]
    assert _run(provider.server_state(row)) == "pending"
    assert _run(provider.server_state(row)) == "unknown"
    assert backend.state_calls == ["101", "101"]


def test_an_undeclared_capability_is_never_called(make, backend) -> None:
    provider = make(capabilities=frozenset(("list", "power.reboot")))
    row = _run(provider.fetch_instances_cached())[0]
    assert provider.has("power.reboot") and not provider.has("power.stop")
    for call in (provider.power(row, PowerAction.STOP), provider.server_state(row)):
        with pytest.raises(ProviderError) as caught:
            _run(call)
        assert caught.value.code == ErrorCode.UNSUPPORTED
    assert backend.power_calls == [] and backend.state_calls == []


def test_the_listing_record_sits_beside_the_cache(make, cache) -> None:
    record_ = make().listing_record()
    record_.save("failed", "refused", [])
    assert cache.with_name(cache.name + ".listing").exists()


@pytest.mark.parametrize("code,expected", [
    ("conflict", ErrorCode.CONFLICT),
    ("busy", ErrorCode.INTERNAL),
    (None, ErrorCode.INTERNAL),
    ([], ErrorCode.INTERNAL),
])
def test_a_raised_error_carries_a_real_code(make, backend, code, expected) -> None:
    provider = make()
    row = _run(provider.fetch_instances_cached())[0]
    backend.fail_with = ProviderError(code, "The server is busy.")
    with pytest.raises(ProviderError) as caught:
        _run(provider.power(row, PowerAction.STOP))
    assert type(caught.value.code) is ErrorCode and caught.value.code == expected


class _Unprintable(Exception):
    def __str__(self) -> str:
        raise RuntimeError("cannot be written out")


@pytest.mark.parametrize("message", ["", "\n", "\x1b\u200b", None, _Unprintable()])
def test_an_error_without_a_reason_says_so(
    make, backend, message, registered_fake,  # noqa: F811
) -> None:
    provider = make()
    rows = _run(provider.fetch_instances_cached())
    backend.fail_with = ProviderError(ErrorCode.AUTH_FAILED, "x")
    backend.fail_with.message = message
    assert _run(provider.fetch_instances_cached(force_refresh=True)) == rows
    assert provider.last_fetch_error == "ExampleCloud gave no reason for the failure."


def test_an_exception_that_cannot_be_written_out_is_named(make, backend) -> None:
    backend.fail_with = _Unprintable()
    with pytest.raises(ProviderError) as caught:
        _run(make().fetch_instances_cached())
    assert caught.value.message == "_Unprintable"


@pytest.mark.parametrize("given,kept", [
    (30, 30.0), (0, 0.0), (1.5, 1.5), (-1, None), (float("nan"), None),
    (float("inf"), None), (10 ** 400, None), ("30", None), (True, None), (None, None),
])
def test_a_retry_wait_is_a_finite_number_or_none(make, backend, given, kept) -> None:
    backend.fail_with = ProviderError(
        ErrorCode.RATE_LIMITED, "Slow down.", retry_after_seconds=given,
    )
    with pytest.raises(ProviderError) as caught:
        _run(make().fetch_instances_cached())
    assert caught.value.retry_after_seconds == kept


class _HeldListing(FakeBackend):
    """A backend whose listing and power calls wait until they are released."""

    async def list_servers(self):
        listing = await super().list_servers()
        await self.listing_gate.wait()
        return listing

    async def power(self, native_id, action) -> None:
        await super().power(native_id, action)
        await self.power_gate.wait()


@pytest.mark.parametrize("order", [
    ("list", "power", "power ends", "list ends"),
    ("list", "power", "list ends", "power ends"),
    ("power", "list", "power ends", "list ends"),
])
def test_a_listing_that_overlaps_a_power_action_is_saved_as_stale(tmp_path, order) -> None:
    backend = _HeldListing([record("101", "web-1")])
    provider = CachedProvider(
        "examplecloud", backend, cache_path=tmp_path / "cache.json",
        cache_ttl_seconds=3600, capabilities=CAPABILITIES,
    )
    row = {"id": "examplecloud-101", "native_id": "101", "provider": "examplecloud"}

    async def scenario() -> list:
        backend.listing_gate, backend.power_gate = asyncio.Event(), asyncio.Event()
        calls = {}
        for step in order:
            if step == "list":
                calls[step] = asyncio.ensure_future(provider.fetch_instances_cached(True))
            elif step == "power":
                calls[step] = asyncio.ensure_future(provider.power(row, PowerAction.STOP))
            else:
                name = step.split()[0]
                gate = backend.listing_gate if name == "list" else backend.power_gate
                gate.set()
                await calls[name]
            await asyncio.sleep(0)
        return calls["list"].result()

    rows = _run(scenario())
    assert [r["name"] for r in rows] == ["web-1"]
    assert provider.get_cached_instances() == rows
    assert not provider.is_cache_fresh()

    # A listing that starts afterwards is fresh again.
    async def again() -> None:
        backend.listing_gate = asyncio.Event()
        backend.listing_gate.set()
        await provider.fetch_instances_cached(True)

    _run(again())
    assert provider.is_cache_fresh()


@pytest.mark.parametrize("outcome", [
    RuntimeError("Lost the reply."), asyncio.CancelledError(),
])
def test_a_power_call_that_did_not_return_leaves_the_cache_stale(make, backend, outcome) -> None:
    provider = make()
    row = _run(provider.fetch_instances_cached())[0]
    backend.fail_with = outcome
    with pytest.raises((ProviderError, asyncio.CancelledError)):
        _run(provider.power(row, PowerAction.REBOOT))
    assert not provider.is_cache_fresh()


def test_a_refusal_before_the_call_leaves_the_cache_fresh(make, backend) -> None:
    provider = make(capabilities=frozenset(("list",)))
    row = _run(provider.fetch_instances_cached())[0]
    with pytest.raises(ProviderError):
        _run(provider.power(row, PowerAction.STOP))
    assert provider.is_cache_fresh() and backend.power_calls == []


def test_a_left_out_server_is_counted_but_not_named(
    make, backend, caplog, registered_fake,  # noqa: F811
) -> None:
    backend.servers = [
        record("101", "web-1"), record("acme-billing-db", "db-1", state="deallocating"),
    ]
    provider = make()
    for complete in (True, False):
        backend.complete = complete
        _run(provider.fetch_instances_cached(force_refresh=True))
        assert provider.last_fetch_error == (
            "One ExampleCloud server was left out of the list. "
            "Not listed because its state is not valid."
        )
    backend.servers = backend.servers[1:]
    _run(provider.fetch_instances_cached(force_refresh=True))
    assert "acme-billing-db" not in provider.last_fetch_error + caplog.text


def _network_errors():
    import requests
    import urllib.error

    wrapped = urllib.error.URLError("lookup failed")
    wrapped.__context__ = socket.gaierror("Name or service not known")
    return [
        requests.exceptions.ConnectionError("Connection refused."),
        requests.exceptions.ReadTimeout("Read timed out."),
        socket.gaierror("Name or service not known"),
        wrapped,
        asyncio.TimeoutError(),
    ]


@pytest.mark.parametrize("failure", _network_errors(), ids=lambda e: type(e).__name__)
def test_a_network_error_of_any_library_is_no_answer(make, backend, failure) -> None:
    backend.fail_with = failure
    provider = make()
    with pytest.raises(ConnectionError):
        _run(provider.fetch_instances_cached())
    assert provider.last_fetch_exception.__cause__.code == ErrorCode.PROVIDER_UNAVAILABLE


def test_a_tls_failure_is_an_answer(make, backend) -> None:
    import requests

    backend.fail_with = requests.exceptions.SSLError("Certificate refused.")
    with pytest.raises(ProviderError) as caught:
        _run(make().fetch_instances_cached())
    assert caught.value.code == ErrorCode.INTERNAL


def test_a_complete_listing_with_problems_is_saved_and_reported(
    make, backend, cache, registered_fake,  # noqa: F811
) -> None:
    provider = make(secrets=("tok-123",))
    backend.problems = [
        ListingProblem("eu", ErrorCode.PERMISSION_DENIED, "Not allowed for tok-123."),
    ]
    rows = _run(provider.fetch_instances_cached())
    assert [r["name"] for r in rows] == ["web-1"]
    assert provider.get_cached_instances() == rows and provider.is_cache_fresh()
    assert provider.last_fetch_error == "eu: Not allowed for <redacted>."
    assert provider.last_fetch_partial is True
    assert provider.last_fetch_exception is None

    backend.problems = []
    _run(provider.fetch_instances_cached(force_refresh=True))
    assert (provider.last_fetch_error, provider.last_fetch_partial) == (None, False)


def test_problems_and_left_out_servers_are_reported_together(
    make, backend, registered_fake,  # noqa: F811
) -> None:
    backend.servers.append(record("102", "web-2", ssh_port="x"))
    backend.problems = [ListingProblem("", ErrorCode.NOT_FOUND, "No such part.")]
    provider = make()
    _run(provider.fetch_instances_cached())
    assert provider.last_fetch_error == (
        "No such part.; One ExampleCloud server was left out of the list. "
        "Not listed because its ssh_port is not valid."
    )
    assert provider.is_cache_fresh()


def _unreadable_project(backend: FakeBackend) -> None:
    backend.problems = (
        ListingProblem("shop", ErrorCode.PERMISSION_DENIED, "No access, token tok-123."),
    )


def test_another_reader_of_the_cache_learns_what_was_not_listed(
    make, backend, cache,
) -> None:
    _unreadable_project(backend)
    writer = make(secrets=("tok-123",))
    rows = _run(writer.fetch_instances_cached())
    assert "tok-123" not in cache.read_text(encoding="utf-8")

    reader = make()
    assert _run(reader.fetch_instances_cached()) == rows
    assert backend.list_calls == 1
    assert reader.last_fetch_error == writer.last_fetch_error
    assert reader.last_fetch_error.startswith("shop: No access")
    assert reader.last_fetch_partial is True

    # A later clean listing takes the problem out of the file again.
    backend.problems = ()
    _run(writer.fetch_instances_cached(force_refresh=True))
    _run(reader.fetch_instances_cached())
    assert reader.last_fetch_error is None
    assert reader.last_fetch_partial is False


def test_expiring_the_cache_keeps_what_was_not_listed(make, backend, cache) -> None:
    _unreadable_project(backend)
    provider = make()
    rows = _run(provider.fetch_instances_cached())
    _run(provider.power(rows[0], PowerAction.STOP))

    assert json.loads(cache.read_text(encoding="utf-8"))["problem"] == (
        provider.last_fetch_error
    )


@pytest.mark.parametrize("problem", [None, 7, ["shop"], ""])
def test_a_cache_without_a_usable_problem_reads_as_clean(make, cache, problem) -> None:
    _run(make().fetch_instances_cached())
    data = json.loads(cache.read_text(encoding="utf-8"))
    assert "problem" not in data
    cache.write_text(json.dumps({**data, "problem": problem}), encoding="utf-8")

    provider = make()
    assert _run(provider.fetch_instances_cached())
    assert provider.last_fetch_error is None
    assert provider.last_fetch_partial is False
