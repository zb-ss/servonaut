"""The Compute Engine calls: paging, unread scopes, retries and time limits."""

from __future__ import annotations

import asyncio
import ssl

import httpx
import pytest

from servonaut.providers.contract import ErrorCode
from servonaut.services.gcp.client import ComputeClient, Location, each_project
from servonaut.services.gcp.errors import GcpError, GcpReason
from tests.gcp_api_fakes import (
    DB_ID,
    LAB,
    SHOP,
    WEB_ID,
    ZONE_B,
    ZONE_C,
    FakeCompute,
    FakeTokens,
    seeded,
)

WEB = Location(SHOP, ZONE_B, WEB_ID)


def _run(compute: FakeCompute, call, tokens: FakeTokens = None):
    client = ComputeClient(
        tokens or FakeTokens(), timeout_seconds=5, page_size=500, transport=compute.transport
    )

    async def go():
        async with client.session() as http:
            return await call(client, http)

    return asyncio.run(go())


def _list(compute: FakeCompute, project: str = SHOP, tokens: FakeTokens = None):
    return _run(compute, lambda c, http: c.aggregated_instances(http, project), tokens)


def test_every_page_is_read() -> None:
    compute = seeded()
    compute.page_size = 1

    listing = _list(compute)

    assert [item["id"] for item in listing.instances] == [WEB_ID, DB_ID]
    assert listing.unread == ()
    assert [request.url.params.get("pageToken") for request in compute.requests] == [None, "1"]
    first = compute.requests[0].url.params
    assert (first["maxResults"], first["returnPartialSuccess"]) == ("500", "true")
    assert "items/*/instances(id,name,status" in first["fields"]


def test_unreachable_zones_are_named_once() -> None:
    compute = seeded()
    compute.unreachable[SHOP] = [ZONE_C]

    listing = _list(compute)

    assert listing.unread == (f"zones/{ZONE_C}",)
    assert [item["id"] for item in listing.instances] == [WEB_ID]


def test_a_refused_token_is_replaced_and_the_call_repeated_once() -> None:
    compute, tokens = seeded(), FakeTokens()
    compute.revoked = {"token-1"}

    assert len(_list(compute, tokens=tokens).instances) == 2
    assert tokens.forgets == 1
    assert len(compute.requests) == 2


def test_a_second_refusal_is_not_retried() -> None:
    compute, tokens = seeded(), FakeTokens()
    compute.revoked = {"token-1", "token-2"}

    with pytest.raises(GcpError) as caught:
        _list(compute, tokens=tokens)

    assert caught.value.code is ErrorCode.AUTH_FAILED
    assert len(compute.requests) == 2


@pytest.mark.parametrize("project", ["..", "Example-Shop", "a/b", "shop?x=1", ""])
def test_an_invalid_project_id_is_never_called(project) -> None:
    compute = seeded()

    with pytest.raises(GcpError) as caught:
        _list(compute, project)

    assert caught.value.code is ErrorCode.INVALID_SETTINGS
    assert compute.requests == []


@pytest.mark.parametrize("error, code, reason", [
    (httpx.RemoteProtocolError("dropped"), ErrorCode.PROVIDER_UNAVAILABLE, GcpReason.UNREACHABLE),
    (httpx.ReadTimeout("slow"), ErrorCode.PROVIDER_UNAVAILABLE, GcpReason.UNREACHABLE),
    (ssl.SSLError("bad certificate"), ErrorCode.INTERNAL, GcpReason.TLS),
])
def test_a_request_without_an_answer(error, code, reason) -> None:
    compute = seeded()
    compute.failures[SHOP] = error

    with pytest.raises(GcpError) as caught:
        _list(compute)

    assert (caught.value.code, caught.value.reason) == (code, reason)


def test_an_answer_that_is_not_json_is_an_error() -> None:
    transport = httpx.MockTransport(lambda request: httpx.Response(200, text="<html>"))
    client = ComputeClient(FakeTokens(), timeout_seconds=5, page_size=500, transport=transport)

    async def go():
        async with client.session() as http:
            await client.aggregated_instances(http, SHOP)

    with pytest.raises(GcpError) as caught:
        asyncio.run(go())
    assert caught.value.reason is GcpReason.OTHER


def test_the_address_can_be_overridden(monkeypatch) -> None:
    monkeypatch.setenv("SERVONAUT_GCP_API_URL", "http://127.0.0.1:9999/compute/v1")
    compute = seeded()

    _list(compute)

    assert compute.requests[0].url.host == "127.0.0.1"


def test_an_unsafe_override_sends_nothing(monkeypatch) -> None:
    monkeypatch.setenv("SERVONAUT_GCP_API_URL", "http://10.0.0.8/compute/v1")
    compute = seeded()

    with pytest.raises(GcpError):
        _list(compute)
    assert compute.requests == []


def test_an_operation_is_waited_for_until_done() -> None:
    compute = seeded()
    compute.operation_looks = 2

    finished = _run(compute, lambda c, http: c.wait_operation(
        http, WEB, "operation-1", timeout_seconds=3,
    ))

    assert finished["status"] == "DONE"
    assert len(compute.requests) == 2
    assert compute.paths("POST")[0].endswith("operations/operation-1/wait")


def test_an_operation_that_cannot_be_watched_is_none() -> None:
    def wait(compute, name="operation-1", seconds=0.3):
        return _run(compute, lambda c, http: c.wait_operation(
            http, WEB, name, timeout_seconds=seconds,
        ))

    denied, endless = seeded(), seeded()
    denied.operation_denied = True
    endless.operation_looks = 1000

    assert wait(denied) is None
    assert wait(endless) is None
    assert wait(seeded(), name="../instances") is None


def test_a_wait_that_outlasts_the_request_time_limit_is_asked_again() -> None:
    compute = seeded()
    compute.operation_error = {"code": "NO_CAPACITY", "message": "No capacity."}
    answer, waits = compute._operation, []

    def timing_out_once():
        waits.append(1)
        if len(waits) == 1:
            raise httpx.ReadTimeout("the wait was too long")
        return answer()

    compute._operation = timing_out_once

    finished = _run(compute, lambda c, http: c.wait_operation(
        http, WEB, "operation-1", timeout_seconds=3,
    ))

    assert finished["status"] == "DONE"
    assert finished["error"]["errors"][0]["code"] == "NO_CAPACITY"
    assert len(waits) == 2


def test_granted_permissions() -> None:
    ask = lambda c, http: c.granted(http, WEB, ("compute.instances.start",))  # noqa: E731
    none_held, failing = seeded(), seeded()
    none_held.granted = ()
    failing.failures[SHOP] = (500, {})

    assert _run(seeded(), ask) == ("compute.instances.start",)
    assert _run(none_held, ask) == ()
    assert _run(failing, ask) is None


def test_projects_are_read_with_a_parallel_limit() -> None:
    projects = [f"example-project-{number}" for number in range(6)]
    compute = FakeCompute()
    client = ComputeClient(
        FakeTokens(), timeout_seconds=5, page_size=500, transport=compute.transport
    )

    async def go():
        async with client.session() as http:
            return await each_project(
                projects, lambda p: client.aggregated_instances(http, p),
                parallel=2, timeout_seconds=5,
            )

    results = asyncio.run(go())

    assert list(results) == projects
    assert compute.most_active == 2


def test_a_project_that_outlasts_the_time_limit_is_unanswered() -> None:
    compute = seeded()
    compute.slow = {LAB}
    client = ComputeClient(
        FakeTokens(), timeout_seconds=5, page_size=500, transport=compute.transport
    )

    async def go():
        async with client.session() as http:
            return await each_project(
                [SHOP, LAB], lambda p: client.aggregated_instances(http, p),
                parallel=4, timeout_seconds=0.2,
            )

    results = asyncio.run(go())

    assert len(results[SHOP].instances) == 2
    assert results[LAB].code is ErrorCode.PROVIDER_UNAVAILABLE
