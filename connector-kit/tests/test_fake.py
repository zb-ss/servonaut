import base64
import http.client
import json
import os
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from urllib.error import HTTPError

import pytest
from fake_examplecloud import FakeExampleCloud

from servonaut_connector.testing import FakeProvider, FakeReply, running
from servonaut_connector.testing._fake import FakeRequest, Scenario
from servonaut_connector.testing._fake import SCENARIOS

TOKEN = FakeExampleCloud.accounts[0]["EXAMPLECLOUD_TOKEN"]
SOURCE = Path(__file__).parents[1] / "src"


def ask(fake, path, method="GET", token=TOKEN, body=None, headers=None):
    sent = {"Authorization": f"Bearer {token}", **(headers or {})}
    request = urllib.request.Request(fake.url + path, body, sent, method=method)
    try:
        with urllib.request.urlopen(request, timeout=5) as answer:
            return answer.status, answer.headers, answer.read()
    except HTTPError as error:
        return error.code, error.headers, error.read()


def control(fake, command, data=None):
    body = None if data is None else json.dumps(data).encode()
    method = "GET" if data is None else "POST"
    status, _, answer = ask(fake, f"/__kit__/{command}", method, body=body)
    return status, json.loads(answer)


LIST = "/v1/servers?region=fra1&page=1&per_page=100"


def test_a_fixed_seed_gives_the_same_world():
    one, two = FakeExampleCloud(), FakeExampleCloud()
    one.reset(50)
    two.reset(50)
    assert one.describe() == two.describe()
    assert {s.part for s in one.servers()} == {"fra1", "sgp1"}
    assert {s.state for s in one.servers()} == set(one.states)
    assert not {s.id for s in one.servers(0)} & {s.id for s in one.servers(1)}


@pytest.mark.parametrize("name, path, status, header", [
    ("limit", LIST, 429, ("Retry-After", "60")),
    ("unauthorized", LIST, 401, None),
    ("forbidden", LIST, 403, None),
    ("down", LIST, 503, None),
    ("html", LIST, 200, None),
    ("broken_json", LIST, 200, None),
    ("empty_body", LIST, 200, None),
    ("page2_fails", LIST.replace("page=1", "page=2"), 500, None),
])
def test_each_fault(name, path, status, header):
    with running(FakeExampleCloud()) as fake:
        fake.scenario(name)
        found, headers, body = ask(fake, path)
        assert found == status
        if header:
            assert headers[header[0]] == header[1]
        if status == 200:
            with pytest.raises(ValueError):
                json.loads(body)


def test_faults_that_hit_only_a_part_of_the_requests():
    with running(FakeExampleCloud()) as fake:
        fake.scenario("part_down", part="sgp1")
        assert [ask(fake, LIST.replace("fra1", part))[0] for part in ("fra1", "sgp1")] == [200, 503]
        fake.scenario("page2_fails")
        assert ask(fake, LIST)[0] == 200


def test_hang_answers_late():
    with running(FakeExampleCloud()) as fake:
        fake.scenario("hang", seconds=30)
        with pytest.raises(TimeoutError):
            urllib.request.urlopen(fake.url + LIST, timeout=0.3)
        assert fake.requests[0]["status"] is None


def test_echo_repeats_the_credential_in_every_encoding():
    with running(FakeExampleCloud()) as fake:
        fake.scenario("echo", status=401)
        status, headers, body = ask(fake, LIST)
        text = body.decode()
        assert status == 401 and TOKEN in headers["X-Echo"]
        for form in (TOKEN, base64.b64encode(TOKEN.encode()).decode(), TOKEN.encode().hex()):
            assert form in text


def test_redirect_goes_to_a_second_listener_that_records():
    with running(FakeExampleCloud()) as fake:
        fake.scenario("redirect")
        assert ask(fake, LIST)[0] == 200  # urllib follows and takes the token with it
        assert [(r["listener"], r["account"]) for r in fake.requests] == [("api", 0), ("other", 0)]
        assert "header:authorization" in fake.requests[1]["credential_in"]


@pytest.mark.parametrize("name, status, done", [
    ("power_refused", 409, 0), ("power_error", 500, 1), ("power_slow", 202, 1), ("ok", 202, 1),
])
def test_power_faults(name, status, done):
    with running(FakeExampleCloud()) as fake:
        fake.scenario(name, seconds=0.05)
        body = json.dumps({"type": "shutdown"}).encode()
        assert ask(fake, "/v1/servers/1000/actions", "POST", body=body)[0] == status
        assert len(fake.actions) == done


@pytest.mark.parametrize("ended_by", ["reset", "scenario"])
def test_a_slow_action_of_an_ended_test_changes_nothing(ended_by):
    with running(FakeExampleCloud()) as fake:
        fake.scenario("power_slow", seconds=1)
        body = json.dumps({"type": "shutdown"}).encode()
        with pytest.raises(TimeoutError):
            urllib.request.urlopen(urllib.request.Request(
                f"{fake.url}/v1/servers/1000/actions", body,
                {"Authorization": f"Bearer {TOKEN}"}, method="POST",
            ), timeout=0.2)
        late = fake.requests[0]
        assert control(fake, ended_by, {} if ended_by == "reset" else {"name": "ok"})[0] == 200
        until = time.monotonic() + 10
        while late["status"] is None and time.monotonic() < until:
            time.sleep(0.02)
        assert late["status"] == 503 and fake.actions == []


class Anywhere(FakeExampleCloud):
    credential_in = ()


def test_the_record_says_where_the_credential_stood():
    with running(Anywhere()) as fake:
        ask(fake, f"/v1/x?key={TOKEN}", "POST", body=TOKEN.encode(), token="other",
            headers={"X-Kit-Host": "api.examplecloud.test"})
        entry = fake.requests[0]
        assert entry["credential_in"] == ["query:key", "body"]
        assert entry["host"] == "api.examplecloud.test" and entry["account"] == 0
        ask(fake, LIST, token=FakeExampleCloud.accounts[1]["EXAMPLECLOUD_TOKEN"])
        assert fake.requests[1]["account"] == 1
        ask(fake, LIST, token="wrong")
        assert (fake.requests[2]["account"], fake.requests[2]["status"]) == (None, 401)


def test_a_basic_sign_in_is_recognised():
    class Basic(FakeProvider):
        accounts = ({"A_USER": "someone", "A_PASSWORD": "password-123"},)
        credential_names = ("A_USER", "A_PASSWORD")

    with running(Basic()) as fake:
        value = base64.b64encode(b"someone:password-123").decode()
        ask(fake, "/x", headers={"Authorization": f"Basic {value}"})
        assert fake.requests[0]["account"] == 0


def test_a_credential_is_compared_as_a_whole():
    with running(Anywhere()) as fake:
        for sent in (TOKEN + "-wrong", "x" + TOKEN, TOKEN + "0", TOKEN[:-1]):
            assert ask(fake, LIST, token=sent)[0] == 401, sent
        for headers in (
            {"Authorization": TOKEN}, {"Cookie": f"session={TOKEN}; lang=en"},
            {"Authorization": f"ApiKey someone:{TOKEN}"},
        ):
            assert ask(fake, LIST, token="other", headers=headers)[0] == 200, headers
        body = json.dumps({"token": TOKEN}).encode()
        ask(fake, "/v1/x", "POST", token="other", body=body)
        assert fake.requests[-1]["account"] == 0


def test_a_wrong_basic_password_is_refused():
    class Basic(FakeProvider):
        accounts = ({"A_USER": "someone", "A_PASSWORD": "password-123"},)
        credential_names = ("A_USER", "A_PASSWORD")

    with running(Basic()) as fake:
        value = base64.b64encode(b"someone:password-123-wrong").decode()
        assert ask(fake, "/x", headers={"Authorization": f"Basic {value}"})[0] == 401


def test_a_credential_outside_its_place_is_refused():
    with running(FakeExampleCloud()) as fake:
        assert ask(fake, LIST)[0] == 200
        assert ask(fake, f"{LIST}&key={TOKEN}")[0] == 401
        assert ask(fake, LIST, token="other", headers={"X-Token": TOKEN})[0] == 401
        assert fake.requests[1]["account"] is None


def test_a_mistake_in_the_routes_is_shown(capsys):
    class Broken(FakeProvider):
        accounts = ({"A_TOKEN": TOKEN},)
        credential_names = ("A_TOKEN",)

        def routes(self, request, account):
            return FakeReply(200, {"page": request.query["missing"]})

    with running(Broken()) as fake:
        with pytest.raises((HTTPError, OSError, http.client.HTTPException)):
            ask(fake, "/x")
        for _ in range(100):
            said = capsys.readouterr().err
            if said:
                break
            time.sleep(0.02)
    assert "KeyError: 'missing'" in said


def test_the_control_address():
    with running(FakeExampleCloud()) as fake:
        world = control(fake, "world")[1]
        first = world["accounts"][0]["servers"][0]
        assert world["states"]["running"] == "active" and world["parts"] == ["fra1", "sgp1"]
        change = {
            "rename": first["id"], "readdress": first["id"], "reorder": True,
            "state": {"id": first["id"], "state": "stopped"},
        }
        assert control(fake, "change", change) == (200, {"ok": True})
        changed = control(fake, "world")[1]["accounts"][0]["servers"][-1]
        assert changed["id"] == first["id"] and changed["state"] == "stopped"
        assert changed["name"] != first["name"] and changed["public_ip"] != first["public_ip"]
        control(fake, "change", {"count": 7})
        assert len(control(fake, "world")[1]["accounts"][1]["servers"]) == 7
        control(fake, "scenario", {"name": "down"})
        assert ask(fake, LIST)[0] == 503
        assert [r["status"] for r in control(fake, "requests")[1]["requests"]] == [503]
        control(fake, "reset", {})
        assert ask(fake, LIST)[0] == 200
        assert control(fake, "scenario", {"name": "nonsense"})[0] == 400
        assert control(fake, "scenario", {"name": "ok", "speed": 1})[0] == 400


def test_every_scenario_has_a_test():
    source = Path(__file__).read_text() + (Path(__file__).parent / "test_kit.py").read_text()
    assert [name for name in SCENARIOS if f'"{name}"' not in source] == []


def test_it_runs_as_a_program_of_its_own():
    env = {**os.environ, "PYTHONPATH": str(SOURCE)}
    process = subprocess.Popen(
        [sys.executable, str(Path(__file__).parent / "fake_examplecloud.py")],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, env=env,
    )
    try:
        started = json.loads(process.stdout.readline())
        assert started["url"].startswith("http://127.0.0.1:")
        assert started["accounts"][0]["EXAMPLECLOUD_TOKEN"] == TOKEN
        process.stdin.close()
        assert process.wait(10) == 0
    finally:
        process.kill()
        process.wait()


def test_the_testing_package_itself_imports_no_third_party_module():
    folder = SOURCE / "servonaut_connector" / "testing"
    for name in ("__init__.py", "_fake.py", "_control.py"):
        text = (folder / name).read_text()
        assert not [w for w in ("httpx", "mcp", "anyio", "pytest") if f"import {w}" in text], name
    assert FakeReply().status == 200


def test_a_part_is_found_in_the_query_before_the_path():
    class Zoned(FakeProvider):
        parts = ("droplets", "north")

    request = FakeRequest("GET", "/v2/droplets", {"region": "north"}, {}, b"")
    assert Zoned().part_of(request) == "north"
    assert Zoned().part_of(FakeRequest("GET", "/v2/droplets", {}, {}, b"")) == "droplets"


def test_a_stand_in_can_say_that_no_waiting_time_is_documented():
    class Silent(FakeProvider):
        limit_says_wait = False

    assert "Retry-After" not in Silent().rate_limited(9).headers
    assert Silent().describe()["limit_says_wait"] is False
    assert FakeProvider().rate_limited(9).headers["Retry-After"] == "9"


def test_a_stand_in_can_refuse_an_unknown_credential_with_403():
    class Refusing(FakeProvider):
        accounts = ({"TOKEN": "made-up-token"},)
        credential_names = ("TOKEN",)
        refused_status = 403

    request = FakeRequest("GET", "/x", {}, {"authorization": "Bearer other"}, b"")
    assert Refusing().answer(request)[0].status == 403
    assert Refusing().describe()["refused_status"] == 403
    refusing = Refusing()
    refusing.scenario = Scenario("unauthorized")
    assert refusing.answer(request)[0].status == 403


def test_ids_can_have_another_shape_and_a_provider_no_parts():
    class Flat(FakeProvider):
        parts = ()

        def new_id(self, number):
            return f"srv-{number}"

    provider = Flat()
    assert [server.id for server in provider.servers()][:2] == ["srv-1000", "srv-1001"]
    assert {server.part for server in provider.servers()} == {""}
    assert provider.describe()["parts"] == []
    assert provider.part_of(FakeRequest("GET", "/servers", {}, {}, b"")) is None


def test_a_query_without_a_name_reaches_the_stand_in():
    seen = []

    class Odd(FakeProvider):
        accounts = ({"TOKEN": "made-up-token"},)
        credential_names = ("TOKEN",)

        def routes(self, request, account):
            seen.append(request)
            return FakeReply(200, {})

    with running(Odd()) as fake:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        asked = urllib.request.Request(
            fake.url + "/x?%7B%22From%22:0%7D&empty=", headers={"X-Key": "made-up-token"},
        )
        opener.open(asked, timeout=10).close()
    assert seen[0].raw_query == "%7B%22From%22:0%7D&empty="
    assert seen[0].query == {'{"From":0}': "", "empty": ""}


def test_a_stand_in_can_refuse_with_status_200():
    class Polite(FakeProvider):
        refused_status = 200

        def error(self, status, text):
            return FakeReply(status, {"errors": [text]})

    polite = Polite()
    polite.scenario = Scenario("unauthorized")
    reply = polite.answer(FakeRequest("GET", "/x", {}, {}, b""))[0]
    assert (reply.status, reply.data) == (200, {"errors": ["invalid credentials"]})
