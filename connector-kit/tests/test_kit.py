"""The simple example, unchanged, through the pytest fixtures and every fault."""

import base64
import json

import pytest
from fake_examplecloud import FakeExampleCloud

TOKEN = FakeExampleCloud.accounts[0]["EXAMPLECLOUD_TOKEN"]


@pytest.fixture
def kit_provider():
    return FakeExampleCloud()


@pytest.fixture
def kit_connector(example, kit_fake):
    return example("servonaut_examplecloud")


def test_listing_state_and_power(kit):
    kit.fake.provider.change({"count": 1203})
    result = kit.list_servers()
    assert result["complete"] and len(result["servers"]) == 1203
    first = kit.fake.provider.servers()[0]
    assert kit.state(first.id) == {"state": "running"}
    assert kit.power(first.id, "stop") == {"accepted": True}
    assert kit.state(first.id) == {"state": "stopped"}
    assert kit.fake.actions == [{"account": 0, "id": first.id, "action": "stop"}]
    assert kit.state("999999")["error"]["code"] == "not_found"
    assert kit.describe()["family"] == "examplecloud"
    assert {r["host"] for r in kit.fake.requests} == {"api.examplecloud.test"}


@pytest.mark.parametrize("scenario, code", [
    ("limit", "rate_limited"), ("unauthorized", "auth_failed"), ("forbidden", "permission_denied"),
    ("down", "provider_unavailable"), ("html", "provider_unavailable"),
    ("broken_json", "provider_unavailable"), ("empty_body", "internal"),
    ("redirect", "internal"),
])
def test_faults_of_the_whole_provider(kit, scenario, code):
    kit.fake.scenario(scenario)
    assert kit.list_servers()["error"]["code"] == code
    assert not [r for r in kit.fake.requests if r["listener"] == "other"]


def test_the_limit_is_asked_once_and_reported(kit):
    kit.fake.scenario("limit")
    assert kit.list_servers()["error"]["retry_after_seconds"] >= 59.9
    kit.power("1000", "reboot")
    assert len(kit.fake.requests) == 1


@pytest.mark.parametrize("scenario, options", [
    ("page2_fails", {}), ("part_down", {"part": "sgp1"}),
])
def test_part_of_the_listing_is_missing(kit, scenario, options):
    kit.fake.provider.change({"count": 250})
    kit.fake.scenario(scenario, **options)
    result = kit.list_servers()
    assert not result["complete"] and result["problems"]
    assert 0 < len(result["servers"]) < 250


@pytest.mark.parametrize("status", [401, 429, 500])
def test_nothing_of_a_provider_that_repeats_the_credential(kit, status, capsys):
    kit.fake.scenario("echo", status=status)
    said = json.dumps([kit.list_servers(), kit.state("1000"), kit.power("1000", "stop")])
    said += capsys.readouterr().err
    data = TOKEN.encode()
    for form in (TOKEN, base64.b64encode(data).decode(), data.hex(), "Bearer", "request was"):
        assert form not in said


@pytest.mark.parametrize("scenario, code", [
    ("power_refused", "conflict"), ("power_error", "provider_unavailable"),
])
def test_a_power_call_that_fails_is_sent_once(kit, scenario, code):
    kit.fake.scenario(scenario)
    assert kit.power("1000", "reboot")["error"]["code"] == code
    assert len(kit.fake.requests) == 1


def test_a_provider_that_hangs_or_is_slow(kit, monkeypatch):
    import servonaut_examplecloud

    monkeypatch.setattr(servonaut_examplecloud.api, "_timeout", 0.3)
    monkeypatch.setattr(servonaut_examplecloud.api, "_client", None)
    for scenario in ("hang", "power_slow"):
        kit.fake.scenario(scenario, seconds=2)
        answer = kit.power("1000", "start")
        assert answer["error"]["code"] == "provider_unavailable"
        assert len(kit.fake.requests) == 1
