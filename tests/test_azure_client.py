"""The Azure management client against a scripted API."""

from __future__ import annotations

import asyncio
import logging
from urllib.parse import unquote

import httpx
import pytest

from servonaut.providers.contract import ErrorCode
from servonaut.services.azure import client as arm
from servonaut.services.azure import endpoints
from servonaut.services.azure.errors import TENANT_IGNORED_ENV, AzureError, AzureReason as R
from servonaut.services.azure.locations import Place

from .azure_api_fakes import (
    ARM,
    OPERATION,
    OTHER_SUB,
    SUB,
    VM_PATH,
    VM_PLACE,
    FakeArm,
    FakeTokens,
    Limits,
    answer,
    page,
    refusal,
    settings,
)

ELSEWHERE = "https://example.com/subscriptions"


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch) -> None:
    monkeypatch.delenv(endpoints.API_URL_ENV, raising=False)
    monkeypatch.delenv(TENANT_IGNORED_ENV, raising=False)


@pytest.fixture
def sleeps(monkeypatch) -> list:
    """What the client waited for, without waiting."""
    waited: list = []
    real = asyncio.sleep

    async def record(seconds: float, *args) -> None:
        waited.append(seconds)
        await real(0)

    monkeypatch.setattr(asyncio, "sleep", record)
    return waited


def use(fake: FakeArm, act, *, tokens=None, limits=None, account=None):
    """Run *act* with a session on *fake*."""
    client = arm.ArmClient(
        account or settings(), limits or Limits(), tokens or FakeTokens(),
        transport=fake.transport,
    )

    async def run():
        async with client.session() as session:
            return await act(session)

    return asyncio.run(run())


def failure(fake: FakeArm, act, **kwargs) -> AzureError:
    with pytest.raises(AzureError) as caught:
        use(fake, act, **kwargs)
    return caught.value


def list_subscriptions(session):
    return session.subscriptions()


def query(*subscriptions, seconds: float = 30.0):
    async def act(session):
        deadline = asyncio.get_running_loop().time() + seconds
        return await session.graph_rows("Resources", subscriptions or (SUB,), deadline=deadline)

    return act


def restart(session):
    return session.vm_action(VM_PLACE, "restart")


def read_vm(session):
    return session.vm(VM_PLACE)


def watch(url: str = OPERATION, seconds: float = 5.0):
    def act(session):
        return session.wait_operation(url, wait_seconds=seconds)

    return act


# --- Requests ----------------------------------------------------------------


def test_subscriptions_are_read_over_all_pages_with_the_token() -> None:
    fake = FakeArm(
        answer(200, {"value": [{"subscriptionId": SUB}, "odd"], "nextLink": f"{ARM}/next?p=2"}),
        answer(200, {"value": [{"subscriptionId": OTHER_SUB}]}),
    )

    found = use(fake, list_subscriptions)

    assert [entry["subscriptionId"] for entry in found] == [SUB, OTHER_SUB]
    assert str(fake.requests[0].url) == f"{ARM}/subscriptions?api-version=2022-12-01"
    assert str(fake.requests[1].url) == f"{ARM}/next?p=2"
    assert fake.tokens_sent() == ["Bearer token-1"] * 2


def test_a_query_is_read_over_all_pages() -> None:
    fake = FakeArm(page([{"id": "a"}], "t1"), page([{"id": "b"}, "odd"]))

    rows = use(fake, query(SUB, OTHER_SUB), limits=Limits(page_size=1))

    assert [row["id"] for row in rows] == ["a", "b"]
    assert fake.requests[0].url.path == "/providers/Microsoft.ResourceGraph/resources"
    assert fake.requests[0].url.params["api-version"] == "2024-04-01"
    assert fake.sent(0) == {
        "subscriptions": [SUB, OTHER_SUB], "query": "Resources",
        "options": {"$top": 1, "resultFormat": "objectArray"},
    }
    assert fake.sent(1)["options"]["$skipToken"] == "t1"


def test_many_subscriptions_are_asked_in_batches(monkeypatch) -> None:
    monkeypatch.setattr(arm, "_MAX_SUBSCRIPTIONS_PER_QUERY", 1)
    fake = FakeArm(page([{"id": "a"}]), page([{"id": "b"}]))

    assert len(use(fake, query(SUB, OTHER_SUB))) == 2
    assert [fake.sent(i)["subscriptions"] for i in (0, 1)] == [[SUB], [OTHER_SUB]]


def test_a_machine_is_read_with_its_instance_view() -> None:
    fake = FakeArm(answer(200, {"name": "web-1"}))

    assert use(fake, read_vm) == {"name": "web-1"}
    url = fake.requests[0].url
    assert (url.path, url.params["$expand"]) == (VM_PATH, "instanceView")


def test_every_part_of_an_address_is_quoted() -> None:
    fake = FakeArm(answer(200, {}))
    place = Place(SUB, "rg(old)", "web?x#y")

    use(fake, lambda session: session.vm(place))

    raw = fake.requests[0].url.raw_path.decode()
    assert "rg%28old%29" in raw and "web%3Fx%23y?api-version=" in raw
    assert unquote(fake.requests[0].url.path).endswith("web?x#y")


@pytest.mark.parametrize("place", [
    Place("x/..", "rg-a", "web-1"), Place(SUB, "..", "web-1"), Place(SUB, "rg-a", ".."),
    Place(SUB, "rg-a", "a/b"),
])
def test_a_place_that_could_change_the_path_is_never_sent(place) -> None:
    fake = FakeArm(answer(200, {}))

    assert failure(fake, lambda session: session.vm(place)).reason is R.BAD_ANSWER
    assert not fake.requests


@pytest.mark.parametrize("scope", [
    f"/subscriptions/{SUB}", f"/subscriptions/{SUB}/resourceGroups/rg-a",
])
def test_permissions_of_a_scope(scope) -> None:
    fake = FakeArm(answer(200, {"value": [{"actions": ["*/read"]}]}))

    assert use(fake, lambda session: session.permissions(scope)) == [{"actions": ["*/read"]}]
    assert fake.requests[0].url.path == (
        f"{scope}/providers/Microsoft.Authorization/permissions"
    )


@pytest.mark.parametrize("scope", [
    "", "/", f"/subscriptions/{SUB}/../x", "/subscriptions/all",
    f"/subscriptions/{SUB}/resourceGroups/..",
])
def test_another_scope_is_refused(scope) -> None:
    fake = FakeArm(answer(200, {"value": []}))

    with pytest.raises(ValueError):
        use(fake, lambda session: session.permissions(scope))
    assert not fake.requests


# --- Where the token goes ----------------------------------------------------


@pytest.mark.parametrize("link", [
    ELSEWHERE, "http://management.azure.com/next", f"{ARM}@example.com/next", "/next", 7,
])
def test_a_next_link_elsewhere_is_never_requested(link) -> None:
    fake = FakeArm(answer(200, {"value": [], "nextLink": link}))

    assert failure(fake, list_subscriptions).reason is R.BAD_ANSWER
    assert [request.url.host for request in fake.requests] == ["management.azure.com"]


@pytest.mark.parametrize("header", ["azure_asyncoperation", "location"])
def test_an_operation_address_elsewhere_is_never_requested(header) -> None:
    fake = FakeArm(answer(202, **{header: ELSEWHERE}))

    async def act(session):
        url = await session.vm_action(VM_PLACE, "start")
        await session.wait_operation(url, wait_seconds=1)
        return "accepted"

    assert use(fake, act) == "accepted"
    assert len(fake.requests) == 1


@pytest.mark.parametrize("status", [301, 302, 307, 308])
@pytest.mark.parametrize("act", [list_subscriptions, restart], ids=["list", "power"])
def test_a_redirect_is_not_followed(status, act) -> None:
    fake = FakeArm(answer(status, location=ELSEWHERE))

    assert failure(fake, act).reason is R.BAD_ANSWER
    assert len(fake.requests) == 1


@pytest.mark.parametrize("account,reason", [
    (settings(cloud=""), R.SETTINGS_PROBLEM),
    (settings(cloud="chnia"), R.SETTINGS_PROBLEM),
])
def test_an_unknown_cloud_opens_no_session(account, reason) -> None:
    fake = FakeArm(answer(200, {"value": []}))

    error = failure(fake, list_subscriptions, account=account)

    assert (error.reason, error.code) == (reason, ErrorCode.INVALID_SETTINGS)
    assert not fake.requests


def test_an_unsafe_address_override_opens_no_session(monkeypatch) -> None:
    monkeypatch.setenv(endpoints.API_URL_ENV, "http://9.9.9.9")
    fake = FakeArm(answer(200, {"value": []}))

    assert failure(fake, list_subscriptions).code is ErrorCode.INVALID_SETTINGS
    assert not fake.requests


def test_a_failed_sign_in_sends_nothing() -> None:
    fake = FakeArm(answer(200, {"value": []}))
    refused = AzureError(ErrorCode.AUTH_FAILED, "no", reason=R.NO_MACHINE_LOGIN)

    assert failure(fake, list_subscriptions, tokens=FakeTokens(refused)) is refused
    assert not fake.requests


# --- 401 ---------------------------------------------------------------------


def test_one_401_signs_in_again_and_asks_again() -> None:
    fake = FakeArm(refusal(401, "ExpiredAuthenticationToken"), answer(200, {"value": []}))
    tokens = FakeTokens()

    assert use(fake, list_subscriptions, tokens=tokens) == []
    assert fake.tokens_sent() == ["Bearer token-1", "Bearer token-2"]
    assert tokens.forgets == 1


def test_a_second_401_is_the_error() -> None:
    fake = FakeArm(refusal(401, "ExpiredAuthenticationToken"))
    tokens = FakeTokens()

    assert failure(fake, list_subscriptions, tokens=tokens).reason is R.SIGN_IN_REFUSED
    assert (len(fake.requests), tokens.forgets) == (2, 1)


def test_a_401_names_an_ignored_directory(monkeypatch) -> None:
    monkeypatch.setenv(TENANT_IGNORED_ENV, "1")
    fake = FakeArm(refusal(401, "InvalidAuthenticationTokenTenant"))

    error = failure(fake, list_subscriptions, account=settings(tenant_id="contoso.example"))

    assert error.reason is R.WRONG_TENANT
    assert TENANT_IGNORED_ENV in error.message


# --- A power action is sent once ---------------------------------------------


@pytest.mark.parametrize("step,reason", [
    (refusal(401, "ExpiredAuthenticationToken"), R.SIGN_IN_REFUSED),
    (answer(401), R.SIGN_IN_REFUSED),
    (refusal(429, "TooManyRequests", retry_after="1"), R.RATE_LIMITED),
    (refusal(500, "InternalServerError"), R.OTHER),
    (refusal(503, "ServiceUnavailable", retry_after="1"), R.OTHER),
    (httpx.ReadTimeout("slow"), R.TIMEOUT),
    (httpx.ConnectError("refused"), R.UNREACHABLE),
    (httpx.RemoteProtocolError("closed"), R.UNREACHABLE),
    (refusal(403, "AuthorizationFailed"), R.NO_POWER_ROLE),
    (refusal(409, "OperationNotAllowed"), R.NOT_ALLOWED_NOW),
])
def test_a_power_action_is_never_sent_again(sleeps, step, reason) -> None:
    fake = FakeArm(step, answer(202))

    assert failure(fake, restart).reason is reason
    assert [request.method for request in fake.requests] == ["POST"]
    assert not sleeps


def test_a_refused_token_is_dropped_for_the_next_call() -> None:
    tokens = FakeTokens()

    failure(FakeArm(answer(401)), restart, tokens=tokens)

    assert tokens.forgets == 1


@pytest.mark.parametrize("action", ["start", "deallocate", "restart"])
def test_the_three_actions(action) -> None:
    fake = FakeArm(answer(200))

    assert use(fake, lambda session: session.vm_action(VM_PLACE, action)) is None
    request = fake.requests[0]
    assert (request.method, request.url.path) == ("POST", f"{VM_PATH}/{action}")
    assert request.content == b"" and request.headers["content-length"] == "0"


@pytest.mark.parametrize("action", ["delete", "powerOff", "../x"])
def test_no_other_action_is_sent(action) -> None:
    fake = FakeArm(answer(200))

    with pytest.raises(ValueError):
        use(fake, lambda session: session.vm_action(VM_PLACE, action))
    assert not fake.requests


@pytest.mark.parametrize("headers,address", [
    ({"azure_asyncoperation": "a", "location": "b"}, "a"),
    ({"location": "b"}, "b"),
    ({}, None),
])
def test_the_operation_address_of_an_accepted_action(headers, address) -> None:
    assert use(FakeArm(answer(202, **headers)), restart) == address


# --- Limits of Azure ---------------------------------------------------------


@pytest.mark.parametrize("act", [list_subscriptions, query(), read_vm],
                         ids=["list", "query", "read"])
def test_one_429_is_waited_out(sleeps, act) -> None:
    good = answer(200, {"value": [], "data": []})
    fake = FakeArm(refusal(429, "TooManyRequests", retry_after="3"), good)

    use(fake, act)

    assert (len(fake.requests), sleeps) == (2, [3.0])


@pytest.mark.parametrize("headers,sends,waited", [
    ({"retry_after": "3"}, 2, [3.0]),
    ({"retry_after": "3600"}, 1, []),
    ({}, 1, []),
])
def test_a_429_that_stays_or_asks_too_long_is_the_error(sleeps, headers, sends, waited) -> None:
    fake = FakeArm(refusal(429, "TooManyRequests", **headers))

    assert failure(fake, list_subscriptions).reason is R.RATE_LIMITED
    assert (len(fake.requests), sleeps) == (sends, waited)


def spent(reset: str, skip_token="t1"):
    return page([{"id": "a"}], skip_token, x_ms_user_quota_remaining="0",
                x_ms_user_quota_resets_after=reset)


def test_a_spent_quota_is_waited_out_before_the_next_page(sleeps) -> None:
    fake = FakeArm(spent("00:00:05"), page([{"id": "b"}]))

    assert len(use(fake, query())) == 2
    assert sleeps == [5.0]


def test_a_quota_back_too_late_fails_without_another_request(sleeps) -> None:
    fake = FakeArm(spent("00:01:00"), page([]))

    error = failure(fake, query(seconds=10.0))

    assert (error.reason, error.retry_after_seconds) == (R.RATE_LIMITED, 60.0)
    assert len(fake.requests) == 1 and not sleeps


@pytest.mark.parametrize("step", [
    spent("00:05:00", skip_token=None), spent("soon"), spent(""),
])
def test_no_wait_without_a_further_page_or_a_readable_time(sleeps, step) -> None:
    fake = FakeArm(step, page([]))

    use(fake, query())

    assert not sleeps


# --- Pages that do not end or cannot be read ---------------------------------


@pytest.mark.parametrize("second", [
    refusal(500, "InternalServerError"), answer(200, {"data": "x"}), answer(200),
    httpx.ReadTimeout("slow"), page([], truncated="true"),
])
def test_a_page_that_fails_fails_the_query(second) -> None:
    fake = FakeArm(page([{"id": "a"}], "t1"), second)

    failure(fake, query())


@pytest.mark.parametrize("step", [
    page([], "same"), page([], 7), page([], truncated="true"),
    page([], truncated=True), answer(200, ["odd"]), answer(200),
])
def test_a_query_that_cannot_be_completed(step) -> None:
    assert failure(FakeArm(step), query()).reason is R.BAD_ANSWER


def test_truncation_with_a_next_page_goes_on() -> None:
    fake = FakeArm(page([{"id": "a"}], "t1", truncated="true"), page([{"id": "b"}]))

    assert len(use(fake, query())) == 2


@pytest.mark.parametrize("body", [{}, {"value": "x"}, {"value": [], "nextLink": f"{ARM}/again"}])
def test_a_list_that_cannot_be_completed(body) -> None:
    assert failure(FakeArm(answer(200, body)), list_subscriptions).reason is R.BAD_ANSWER


def test_endless_next_pages_stop(monkeypatch) -> None:
    monkeypatch.setattr(arm, "_MAX_PAGES", 4)
    number = iter(range(100))
    links = FakeArm(lambda request: answer(
        200, {"value": [], "nextLink": f"{ARM}/page/{next(number)}"}
    ))
    tokens = FakeArm(lambda request: page([], f"t{next(number)}"))

    assert failure(links, list_subscriptions).reason is R.BAD_ANSWER
    assert failure(tokens, query()).reason is R.BAD_ANSWER
    assert (len(links.requests), len(tokens.requests)) == (4, 5)


# --- Size and time -----------------------------------------------------------


def streamed(chunks, *, status: int = 200, pause: float = 0.0):
    def make(request):
        async def body():
            for chunk in chunks:
                await asyncio.sleep(pause)
                yield chunk

        return httpx.Response(status, content=body())

    return make


def endless():
    while True:
        yield b"x" * 1024


@pytest.mark.parametrize("status,reason", [(200, R.BAD_ANSWER), (500, R.OTHER)])
def test_a_body_without_end_is_cut_off(monkeypatch, status, reason) -> None:
    monkeypatch.setattr(arm, "_MAX_BODY_BYTES", 4096)
    chunks = endless()
    read: list = []

    def counted():
        for chunk in chunks:
            read.append(chunk)
            yield chunk

    error = failure(FakeArm(streamed(counted(), status=status)), list_subscriptions)

    assert error.reason is reason
    assert len(read) < 10  # one kilobyte each: stopped at the limit, not later


def test_all_answers_of_a_session_together_are_limited(monkeypatch) -> None:
    monkeypatch.setattr(arm, "_MAX_SESSION_BYTES", 200)
    number = iter(range(100))
    fake = FakeArm(lambda request: page([{"id": "x" * 50}], f"t{next(number)}"))

    assert failure(fake, query()).reason is R.BAD_ANSWER
    assert len(fake.requests) < 4


def test_a_trickling_answer_ends_at_the_request_limit() -> None:
    # Each read is quick; only the whole request is too long.
    fake = FakeArm(streamed(endless(), pause=0.02))

    error = failure(fake, list_subscriptions, limits=Limits(request_timeout_seconds=0.1))

    assert error.reason is R.TIMEOUT


def test_the_listing_deadline_ends_a_slow_page() -> None:
    fake = FakeArm(streamed(endless(), pause=0.02))

    assert failure(fake, query(seconds=0.1)).reason is R.TIMEOUT


def test_a_deadline_that_has_passed_sends_nothing() -> None:
    fake = FakeArm(page([]))

    assert failure(fake, query(seconds=-1.0)).reason is R.TIMEOUT
    assert not fake.requests


# --- Watching an operation ---------------------------------------------------


def state(status: str, code: str = "", **headers: str):
    body = {"status": status}
    if code:
        body["error"] = {"code": code, "message": "words from Azure"}
    return answer(200, body, **headers)


@pytest.mark.parametrize("steps,sends", [
    ([state("Succeeded")], 1),
    ([state("InProgress"), state("Succeeded")], 2),
    ([answer(202), answer(200, {"name": "web-1"})], 2),
    ([answer(202), answer(204)], 2),
    ([refusal(429, "TooManyRequests"), state("Succeeded")], 2),
    ([refusal(500, "InternalServerError"), state("Succeeded")], 2),
    ([httpx.ConnectError("blip"), state("Succeeded")], 2),
    # Cannot be watched: the action was accepted all the same.
    ([refusal(403, "AuthorizationFailed")], 1),
    ([refusal(404, "NotFound")], 1),
    ([answer(302, location=ELSEWHERE)], 1),
])
def test_an_operation_that_shows_no_failure(sleeps, steps, sends) -> None:
    fake = FakeArm(*steps)

    assert use(fake, watch()) is None
    assert len(fake.requests) == sends


@pytest.mark.parametrize("step,reason", [
    (state("Failed", "SkuNotAvailable"), R.NO_CAPACITY),
    (state("Failed", "OperationNotAllowed"), R.NOT_ALLOWED_NOW),
    (state("Failed", "Unheard"), R.OTHER),
    (state("Canceled"), R.OTHER),
    (refusal(409, "SkuNotAvailable"), R.NO_CAPACITY),
    (refusal(409, "OperationNotAllowed"), R.NOT_ALLOWED_NOW),
    (refusal(500, "AllocationFailed"), R.NO_CAPACITY),
    # Codes nobody listed: the status alone says it failed.
    (refusal(409, "Unheard"), R.BUSY),
    (refusal(400, "Unheard"), R.BAD_ANSWER),
    (refusal(403, "ReadOnlyDisabledSubscription"), R.SUBSCRIPTION_READ_ONLY),
])
def test_a_failed_operation(step, reason) -> None:
    assert failure(FakeArm(step), watch()).reason is reason


@pytest.mark.parametrize("header,pause", [("10", 1.0), ("0", 0.2), (None, 0.2)])
def test_the_pause_between_looks(sleeps, header, pause) -> None:
    headers = {} if header is None else {"retry_after": header}
    fake = FakeArm(state("InProgress", **headers), state("Succeeded"))

    use(fake, watch())

    assert sleeps == [pause]


def test_an_operation_still_running_at_the_end_is_no_error() -> None:
    fake = FakeArm(state("InProgress"))

    assert use(fake, watch(seconds=0.3)) is None
    assert fake.requests


def test_a_look_that_hangs_ends_with_the_wait() -> None:
    fake = FakeArm(streamed(endless(), pause=0.02))

    assert use(fake, watch(seconds=0.1)) is None


# --- Privacy -----------------------------------------------------------------


@pytest.mark.parametrize("step", [
    httpx.ConnectError(f"cannot reach {ARM}/subscriptions/{SUB}"),
    refusal(403, "AuthorizationFailed"),
])
def test_no_log_line_and_no_error_holds_an_address_or_a_token(caplog, step) -> None:
    caplog.set_level(logging.DEBUG)
    caplog.set_level(logging.WARNING, logger="httpx")  # as the app's log setup does

    error = failure(FakeArm(step), read_vm)

    assert error.__context__ is None and error.__cause__ is None
    for private in (ARM, "token-1"):
        assert private not in f"{error} {error!r} {caplog.text}"
    assert SUB not in caplog.text
