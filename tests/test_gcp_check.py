"""Test connection: what is reported for each sign-in and project outcome."""

from __future__ import annotations

import asyncio

from servonaut.config.gcp_accounts import SIGN_IN_KEY_FILE
from servonaut.providers.contract import ErrorCode
from servonaut.services.gcp.backend import GcpBackend
from servonaut.services.gcp.errors import GcpError, GcpReason
from tests.gcp_api_fakes import (
    API_OFF,
    LAB,
    SHOP,
    ZONE_C,
    FakeTokens,
    backend,
    limits,
    seeded,
    settings,
)
from tests.gcp_fakes import CLIENT_EMAIL, service_account_info, write_json


def _check(target):
    return asyncio.run(target.check())


def test_every_project_is_counted_and_power_is_asked() -> None:
    compute, tokens = seeded(), FakeTokens()

    report = _check(backend(compute, tokens=tokens))

    assert (report.reason, report.sign_in_kind, report.identity) == (None, "machine", "")
    assert [(p.project, p.servers, p.power, p.reason) for p in report.projects] == [
        (SHOP, 2, True, None), (LAB, 1, True, None),
    ]
    assert tokens.forgets == 1
    asked = [path for path in compute.paths("POST") if path.endswith("testIamPermissions")]
    assert len(asked) == 2


def test_a_missing_power_permission_is_named() -> None:
    compute = seeded()
    compute.granted = ("compute.instances.start",)

    shop = _check(backend(compute, SHOP)).projects[0]

    assert shop.power is False
    assert shop.detail["permission"] == "compute.instances.stop"


def test_a_failing_project_is_reported_beside_the_others() -> None:
    compute = seeded()
    compute.failures[LAB] = API_OFF

    shop, lab = _check(backend(compute)).projects

    assert (shop.servers, shop.reason) == (2, None)
    assert (lab.servers, lab.power, lab.reason) == (None, None, GcpReason.API_DISABLED)
    assert lab.detail["project"] == LAB


def test_a_rejected_id_is_named_by_its_place_in_the_report() -> None:
    secret = "Zz9~made.up-secret_value/not=an+id"

    report = _check(backend(seeded(), SHOP, secret))

    row = report.projects[1]
    assert (row.project, row.entry) == ("Project entry 2", 2)
    assert secret not in repr(report)


def test_an_empty_project_leaves_power_unknown() -> None:
    compute = seeded()
    compute.projects[LAB] = []

    lab = _check(backend(compute, LAB)).projects[0]

    assert (lab.servers, lab.power, lab.reason) == (0, None, None)


def test_an_unread_zone_is_not_a_clean_result() -> None:
    compute = seeded()
    compute.unreachable[SHOP] = [ZONE_C]

    shop = _check(backend(compute, SHOP)).projects[0]

    assert (shop.servers, shop.reason) == (1, GcpReason.UNREACHABLE)


def test_the_time_limit_applies() -> None:
    compute = seeded()
    compute.slow = {LAB}

    shop, lab = _check(backend(compute, listing_timeout_seconds=0.3)).projects

    assert shop.reason is None
    assert lab.reason is GcpReason.UNREACHABLE


def test_a_failed_sign_in_tries_no_project() -> None:
    compute = seeded()
    refused = GcpError(
        ErrorCode.INVALID_SETTINGS, "wrong kind", reason=GcpReason.KEY_FILE_TYPE,
        detail={"kind": "external_account"},
    )

    report = _check(backend(compute, tokens=FakeTokens(refused)))

    assert (report.reason, report.message) == (GcpReason.KEY_FILE_TYPE, "wrong kind")
    assert report.detail == {"kind": "external_account"}
    assert report.projects == ()
    assert compute.requests == []


def test_an_unexpected_failure_does_not_raise() -> None:
    report = _check(backend(seeded(), tokens=FakeTokens(RuntimeError("boom"))))

    assert report.reason is GcpReason.OTHER
    assert "boom" not in report.message


def test_without_a_project_the_logins_own_is_suggested() -> None:
    def report(project):
        return _check(GcpBackend(
            settings(), limits(), tokens=FakeTokens(project=project),
            transport=seeded().transport,
        ))

    assert report("example-shop").suggested_project == "example-shop"
    assert report("example-shop").reason is GcpReason.NO_PROJECTS
    assert report("12345").suggested_project is None


def test_the_identity_is_the_service_accounts_address(tmp_path) -> None:
    key = write_json(tmp_path / "key.json", service_account_info())
    target = GcpBackend(
        settings(SHOP, sign_in=SIGN_IN_KEY_FILE, path=key), limits(),
        tokens=FakeTokens(kind=SIGN_IN_KEY_FILE), transport=seeded().transport,
    )

    report = _check(target)

    assert (report.sign_in_kind, report.identity) == (SIGN_IN_KEY_FILE, CLIENT_EMAIL)
