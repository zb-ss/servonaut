"""The Azure connection test: what it says, and that it only reads."""

from __future__ import annotations

import asyncio
from typing import Any, List, Optional

import httpx
import pytest

from servonaut.providers.contract import ErrorCode
from servonaut.services.azure.auth import IdentityKind
from servonaut.services.azure.check import (
    IDENTITY_SENTENCES,
    POWER_ACTIONS,
    ConnectionReport,
    check_account,
)
from servonaut.services.azure.errors import TENANT_IGNORED_ENV, AzureError, AzureReason
from tests.azure_api_fakes import (
    OTHER_SUB,
    SUB,
    FakeTokens,
    answer,
    page,
    refusal,
    settings,
)
from tests.test_azure_backend import limits

TENANT = "11111111-1111-1111-1111-111111111111"


class Tokens(FakeTokens):
    def __init__(
        self, error: Optional[Exception] = None,
        kind: IdentityKind = IdentityKind.AZURE_CLI,
    ) -> None:
        super().__init__(error)
        self.kind = kind

    async def identity(self) -> IdentityKind:
        await self.token()
        return self.kind


class Azure:
    def __init__(self) -> None:
        self.granted: Any = [{"actions": ["*"], "notActions": []}]
        self.visible = {SUB: "Enabled"}
        self.missing_groups: List[str] = []
        self.missing_in: set = set()
        self.calls: List[httpx.Request] = []

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self._handle)

    def _handle(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request)
        path = request.url.path
        if path == "/subscriptions":
            return answer(200, {"value": [
                {"subscriptionId": key, "state": state}
                for key, state in self.visible.items()
            ]})
        if path.endswith("/permissions"):
            _, _, subscription, _, group = path.split("/")[:5]
            if group in self.missing_groups or (subscription, group) in self.missing_in:
                return refusal(404, "ResourceGroupNotFound")
            if isinstance(self.granted, httpx.Response):
                return self.granted
            return answer(200, {"value": self.granted})
        return page([{"servers": 3}])


@pytest.fixture
def azure() -> Azure:
    return Azure()


def check(azure: Azure, tokens: Optional[Tokens] = None, **changes: Any) -> ConnectionReport:
    return asyncio.run(check_account(
        settings(**changes), limits(), tokens=tokens or Tokens(),
        transport=azure.transport(),
    ))


def test_a_good_account_reports_servers_and_power(azure) -> None:
    tokens = Tokens()

    report = check(azure, tokens)

    assert (report.reason, report.message) == (
        None, "Signed in with the Azure CLI login (az login).",
    )
    assert report.sign_in_kind == "machine" and report.identity is IdentityKind.AZURE_CLI
    (only,) = report.subscriptions
    assert (only.subscription_id, only.reason, only.servers, only.power) == (SUB, None, 3, True)
    assert tokens.forgets == 1


def test_a_test_changes_nothing(azure) -> None:
    check(azure, resource_groups=("rg-a",))

    for request in azure.calls:
        assert request.method == "GET" or "ResourceGraph" in request.url.path


def test_every_way_of_signing_in_has_a_sentence() -> None:
    assert set(IDENTITY_SENTENCES) == set(IdentityKind)
    assert len(set(IDENTITY_SENTENCES.values())) == len(IdentityKind)


@pytest.mark.parametrize("granted, allowed", [
    ([{"actions": ["Microsoft.Compute/*/read"]}], False),
    ([{"actions": list(POWER_ACTIONS[:2])}], False),
    ([{"actions": [name.upper() for name in POWER_ACTIONS]}], True),
    ([{"actions": ["Microsoft.Compute/*"], "notActions": ["*/deallocate/action"]}], False),
    ([{"actions": ["*"], "notActions": ["*"]}, {"actions": ["*"]}], True),
    (refusal(403, "AuthorizationFailed"), None),
])
def test_the_power_line(azure, granted, allowed) -> None:
    azure.granted = granted

    assert check(azure).subscriptions[0].power is allowed


def test_each_subscription_has_its_own_outcome(azure) -> None:
    report = check(azure, subscription_ids=(SUB, OTHER_SUB, "my-shop"))

    assert [one.reason for one in report.subscriptions] == [
        None, AzureReason.NO_SUBSCRIPTION_ACCESS, AzureReason.SETTINGS_PROBLEM,
    ]
    assert report.subscriptions[1].servers is None and report.subscriptions[1].power is None
    assert report.subscriptions[1].message


def test_without_a_subscription_the_visible_ones_are_suggested(azure) -> None:
    azure.visible = {SUB: "Enabled", OTHER_SUB: "Disabled"}

    report = check(azure, subscription_ids=())

    assert report.reason is AzureReason.SETTINGS_PROBLEM
    assert report.suggested_subscriptions == (SUB,) and report.subscriptions == ()


def test_a_missing_group_is_named(azure) -> None:
    azure.missing_groups = ["rg-typo"]

    report = check(azure, resource_groups=("rg-typo",))

    assert report.reason is AzureReason.SETTINGS_PROBLEM
    assert "rg-typo does not exist" in report.message


def test_an_ignored_directory_id_is_named(azure, monkeypatch) -> None:
    monkeypatch.setenv(TENANT_IGNORED_ENV, "1")

    report = check(azure, tenant_id=TENANT)

    assert report.tenant_ignored
    assert TENANT_IGNORED_ENV in report.message and TENANT not in report.message


def test_a_failed_sign_in_is_reported(azure) -> None:
    error = AzureError(
        ErrorCode.AUTH_FAILED, "Azure refused.", reason=AzureReason.EXPIRED_SECRET,
        detail="7000222",
    )

    report = check(azure, Tokens(error))

    assert (report.reason, report.message, report.detail) == (
        AzureReason.EXPIRED_SECRET, "Azure refused.", "7000222",
    )
    assert report.subscriptions == () and azure.calls == []


def test_an_unexpected_failure_names_its_type_only(azure) -> None:
    report = check(azure, Tokens(RuntimeError("made-up-secret")))

    assert report.reason is AzureReason.OTHER
    assert "RuntimeError" in report.message and "made-up-secret" not in report.message


def test_an_unknown_cloud_sends_nothing(azure) -> None:
    report = asyncio.run(check_account(
        settings(cloud=""), limits(), transport=azure.transport(),
    ))

    assert report.reason is AzureReason.SETTINGS_PROBLEM and azure.calls == []


def test_a_reason_comes_without_the_sign_in_sentence(azure, monkeypatch) -> None:
    monkeypatch.setenv(TENANT_IGNORED_ENV, "1")

    report = check(azure, subscription_ids=(), tenant_id=TENANT)

    assert report.message == "Add a subscription ID to this account."
    assert report.tenant_ignored


def test_groups_spread_over_subscriptions_each_get_a_power_line(azure) -> None:
    azure.visible = {SUB: "Enabled", OTHER_SUB: "Enabled"}
    azure.missing_in = {(SUB, "lab"), (OTHER_SUB, "shop")}

    report = check(
        azure, subscription_ids=(SUB, OTHER_SUB), resource_groups=("shop", "lab"),
    )

    assert [one.power for one in report.subscriptions] == [True, True]
    assert report.reason is None


def test_a_subscription_with_none_of_the_groups_has_no_power_line(azure) -> None:
    azure.visible = {SUB: "Enabled", OTHER_SUB: "Enabled"}
    azure.missing_in = {(OTHER_SUB, "shop")}

    report = check(azure, subscription_ids=(SUB, OTHER_SUB), resource_groups=("shop",))

    assert [one.power for one in report.subscriptions] == [True, None]


def test_the_count_is_of_the_named_groups(azure) -> None:
    check(azure, resource_groups=("shop", "bad name'"))

    query = next(r.content for r in azure.calls if b"summarize" in r.content)
    assert b"'shop'" in query and b"bad name" not in query


def test_nothing_is_counted_when_no_group_name_is_usable(azure) -> None:
    (only,) = check(azure, resource_groups=("bad name'",)).subscriptions

    assert only.reason is AzureReason.SETTINGS_PROBLEM and only.servers is None
    assert not any(b"summarize" in r.content for r in azure.calls)


def test_a_rejected_value_is_named_by_its_place_in_the_report() -> None:
    secret = "Zz9~made.up-secret_value/not=an+id"

    report = asyncio.run(check_account(
        settings(subscription_ids=(SUB, secret), resource_groups=(secret,)), limits(),
        tokens=Tokens(), transport=httpx.MockTransport(lambda _request: answer(200, {"value": []})),
    ))

    row = report.subscriptions[1]
    assert (row.subscription_id, row.entry) == ("Subscription entry 2", 2)
    assert secret not in repr(report)


def test_a_past_due_subscription_passes_the_test(azure) -> None:
    azure.visible = {SUB: "PastDue"}

    (only,) = check(azure).subscriptions

    assert (only.reason, only.servers, only.power) == (None, 3, True)


@pytest.mark.parametrize("state, reason", [
    ("Warned", AzureReason.SUBSCRIPTION_WARNED),
    ("Deleted", AzureReason.SUBSCRIPTION_DELETED),
    ("Disabled", AzureReason.SUBSCRIPTION_DISABLED),
])
def test_a_subscription_that_cannot_be_used_says_which_way(azure, state, reason) -> None:
    azure.visible = {SUB: state}

    (only,) = check(azure).subscriptions

    assert only.reason is reason
    assert ("Re-enable" in only.message) is (state == "Disabled")
