"""The two example connectors, unchanged, against small stand-ins of their APIs."""

import hashlib
import hmac

from conftest import Reply, listing

ZONES = ("z1", "z2")


def cloud(count=250):
    def answer(request):
        if request.headers.get("Authorization") != "Bearer example-token-123":
            return Reply(401)
        if request.method == "POST":
            return Reply(202, {"action": {}})
        region = request.query.get("region")
        found = [
            {"id": n, "name": f"web-{n}", "status": "active", "region": region, "tags": ["web"]}
            for n in range(count) if ("fra1", "sgp1")[n % 2] == region
        ]
        if request.path.endswith("/servers"):
            page, size = int(request.query["page"]), int(request.query["per_page"])
            return Reply(data={"servers": found[(page - 1) * size:page * size]})
        return Reply(data={"server": {"status": "off"}})

    return answer


def test_the_simple_example(server, example, monkeypatch):
    monkeypatch.setenv("EXAMPLECLOUD_TOKEN", "example-token-123")
    connector = example("servonaut_examplecloud")
    server.handle = cloud()
    result = listing(connector)
    assert result["complete"] and len(result["servers"]) == 250
    assert result["servers"][0] == {
        "id": "0", "name": "web-0", "state": "running", "region": "fra1", "tags": {"web": ""},
    }
    assert connector._call("servonaut_server_state", {"id": "7"})[0] == {"state": "stopped"}
    server.seen.clear()
    assert connector._call("servonaut_power", {"id": "7", "action": "stop"})[0] == {
        "accepted": True,
    }
    assert [(r.method, r.path, r.body) for r in server.seen] == [
        ("POST", "/v1/servers/7/actions", b'{"type": "shutdown"}'),
    ]


def harbor(request):
    """Checks the signature as the provider would."""
    path = request.path + ("?" + request.raw_query if request.raw_query else "")
    text = "\n".join([
        request.method, path, request.headers["X-Timestamp"],
        hashlib.sha256(request.body).hexdigest(),
    ])
    expected = hmac.new(b"harbor-secret-123", text.encode(), hashlib.sha256).hexdigest()
    if request.headers["X-Signature"] != expected:
        return Reply(401)
    if request.method == "POST":
        return Reply(202)
    if request.path == "/v2/zones":
        return Reply(data={"zones": [{"id": zone} for zone in ZONES]})
    item = {
        "uuid": "u1", "display_name": "db", "state": "RUNNING", "flavor": "s",
        "nics": [{"public_ipv4": "9.9.9.9", "private_ipv4": "10.0.0.1"}],
        "default_user": "admin", "labels": {"env": "test"},
    }
    if request.path.endswith("/instances"):
        if request.query.get("marker") is None:
            return Reply(data={"instances": [item], "next_marker": "m 2"})
        return Reply(data={"instances": [{**item, "uuid": "u2"}]})
    return Reply(data={"instance": item})


def test_the_signed_example(server, example, monkeypatch):
    monkeypatch.setenv("HARBORCLOUD_ACCESS_KEY", "harbor-access-123")
    monkeypatch.setenv("HARBORCLOUD_SECRET_KEY", "harbor-secret-123")
    connector = example("servonaut_harborcloud")
    server.handle = harbor
    result = listing(connector)
    assert result["complete"], result
    assert [item["id"] for item in result["servers"]] == ["z1.u1", "z1.u2", "z2.u1", "z2.u2"]
    assert result["servers"][0]["public_ip"] == "9.9.9.9"
    assert connector._call("servonaut_server_state", {"id": "z1.u1"})[0] == {"state": "running"}
    assert connector._call("servonaut_server_state", {"id": "plain"})[0]["error"] == {
        "code": "not_found", "message": "There is no such server.",
    }
    server.seen.clear()
    assert connector._call("servonaut_power", {"id": "z2.u2", "action": "reboot"})[0] == {
        "accepted": True,
    }
    assert [(r.method, r.path) for r in server.seen] == [
        ("POST", "/v2/zones/z2/instances/u2/reboot"),
    ]
