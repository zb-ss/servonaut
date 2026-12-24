"""Self-tests for the Google Cloud stand-in.

Journeys about Google Cloud prove something only if the fake behaves like the
services it stands in for: the real sign-in library gets a token from it, an
account reaches its own projects only, the list is paged and reports zones it
could not read, power actions change servers the way Compute Engine does, and
every switch answers with the error Google would give.
"""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any, Optional

import httpx
import pytest

from e2e.harness import bootstrap, endpoints, gcp_keys
from e2e.harness.fake_providers import gcp

pytestmark = [pytest.mark.e2e_pr]

SCOPE = "https://www.googleapis.com/auth/compute"
_TIMEOUT_SECONDS = 10.0


@pytest.fixture
def cloud(providers, journey, monkeypatch):
    """The seeded fake, with this process's sign-in kept local."""
    home = journey.new_sandbox().home
    for key, value in endpoints.gcp_env(providers, home).items():
        monkeypatch.setenv(key, value)
    gcp.seed_fleet(providers.gcp)
    providers.sign_in_home = home
    return providers


def _service_account_token(providers: Any, account: str = gcp.PRIMARY_ACCOUNT) -> str:
    from google.auth.transport.requests import Request
    from google.oauth2 import service_account

    path = gcp_keys.write_service_account_key(
        providers.sign_in_home / f"{account}.json", account, token_url=providers.gcp_token_url
    )
    credentials = service_account.Credentials.from_service_account_file(str(path), scopes=[SCOPE])
    credentials.refresh(Request())
    return credentials.token


def _call(
    providers: Any, method: str, path: str, token: Optional[str], **kwargs: Any
) -> httpx.Response:
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    return httpx.request(
        method, f"{providers.gcp_api_url}{path}", headers=headers,
        timeout=_TIMEOUT_SECONDS, **kwargs,
    )


def _list(providers: Any, project: str, token: str, **params: str) -> httpx.Response:
    params = {"returnPartialSuccess": "true", **params}
    return _call(providers, "GET", f"/projects/{project}/aggregated/instances", token, params=params)


def _instances(body: dict) -> list[dict]:
    return [i for scope in body["items"].values() for i in scope.get("instances", [])]


def _instance_path(project: str, instance: gcp.GcpInstance) -> str:
    return f"/projects/{project}/zones/{instance.zone}/instances/{instance.instance_id}"


def _power(providers: Any, project: str, name: str, action: str, token: str) -> httpx.Response:
    instance = providers.gcp.projects[project].instance_named(name)
    return _call(providers, "POST", f"{_instance_path(project, instance)}/{action}", token)


def _finished(providers: Any, project: str, operation: dict, token: str) -> dict:
    zone = operation["zone"].rsplit("/", 1)[1]
    path = f"/projects/{project}/zones/{zone}/operations/{operation['name']}"
    assert operation["status"] == "RUNNING"
    assert _call(providers, "POST", f"{path}/wait", token).json()["status"] == "RUNNING"
    done = _call(providers, "GET", path, token).json()
    assert done["status"] == "DONE"
    return done


def _reason(response: httpx.Response) -> tuple[int, str]:
    error = response.json()["error"]
    assert error["code"] == response.status_code and error["message"]
    return response.status_code, error["errors"][0]["reason"]


# ---------------------------------------------------------------------------
# Sign-in
# ---------------------------------------------------------------------------


def test_the_machine_login_of_the_library_gets_a_token(cloud, monkeypatch):
    import google.auth
    from google.auth.transport.requests import Request

    path = gcp_keys.write_service_account_key(
        cloud.sign_in_home / "machine.json", gcp.PRIMARY_ACCOUNT, token_url=cloud.gcp_token_url
    )
    monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", str(path))

    credentials, _project = google.auth.default(scopes=[SCOPE], request=Request())
    credentials.refresh(Request())

    listing = _list(cloud, gcp.SHOP_PROJECT, credentials.token)
    assert {i["name"] for i in _instances(listing.json())} == {"web-1", "db-1"}
    assert [(e["method"], e["api_path"], e["account"]) for e in cloud.requests("gcp")] == [
        ("POST", "/token", gcp.PRIMARY_ACCOUNT),
        ("GET", f"/projects/{gcp.SHOP_PROJECT}/aggregated/instances", gcp.PRIMARY_ACCOUNT),
    ]


def test_a_user_login_gets_a_token_with_its_refresh_token(cloud):
    import json

    from google.auth.transport.requests import Request
    from google.oauth2.credentials import Credentials

    path = gcp_keys.write_user_login(cloud.sign_in_home / "user.json", gcp.SECOND_ACCOUNT)
    info = json.loads(path.read_text(encoding="utf-8"))
    credentials = Credentials(
        None, refresh_token=info["refresh_token"], client_id=info["client_id"],
        client_secret=info["client_secret"], token_uri=cloud.gcp_token_url,
    )

    credentials.refresh(Request())

    listing = _list(cloud, gcp.TOOLS_PROJECT, credentials.token)
    assert [i["name"] for i in _instances(listing.json())] == ["build-1"]


def test_an_expired_login_gets_no_token_and_loses_the_old_one(cloud):
    from google.auth.exceptions import RefreshError

    token = _service_account_token(cloud)
    cloud.gcp.primary.invalid_grant = True

    with pytest.raises(RefreshError, match="invalid_grant"):
        _service_account_token(cloud)
    assert _reason(_list(cloud, gcp.SHOP_PROJECT, token)) == (401, "authError")
    # The other account is not affected.
    other = _service_account_token(cloud, gcp.SECOND_ACCOUNT)
    assert _list(cloud, gcp.TOOLS_PROJECT, other).status_code == 200


def test_a_call_without_a_known_token_is_refused(cloud):
    missing = _list(cloud, gcp.SHOP_PROJECT, None)
    assert _reason(missing) == (401, "required")
    assert missing.json()["error"]["status"] == "UNAUTHENTICATED"
    assert missing.json()["error"]["details"][0]["reason"] == "CREDENTIALS_MISSING"
    assert _reason(_list(cloud, gcp.SHOP_PROJECT, "made-up")) == (401, "authError")


# ---------------------------------------------------------------------------
# Listing
# ---------------------------------------------------------------------------


def test_the_list_is_paged_and_has_googles_shape(cloud):
    token = _service_account_token(cloud)
    cloud.gcp.projects[gcp.SHOP_PROJECT].page_size = 1

    first = _list(cloud, gcp.SHOP_PROJECT, token).json()
    second = _list(cloud, gcp.SHOP_PROJECT, token, pageToken=first["nextPageToken"]).json()

    assert "nextPageToken" not in second and "unreachables" not in first
    web_1, db_1 = _instances(first) + _instances(second)
    assert web_1["id"] == gcp.SHOP_WEB_1_ID and web_1["status"] == "RUNNING"
    assert web_1["zone"].endswith(f"/projects/{gcp.SHOP_PROJECT}/zones/europe-west1-b")
    assert web_1["machineType"].endswith("/machineTypes/e2-small")
    assert web_1["networkInterfaces"][0]["accessConfigs"][0]["natIP"] == "9.9.9.9"
    assert db_1["status"] == "TERMINATED"
    assert "natIP" not in db_1["networkInterfaces"][0]["accessConfigs"][0]
    empty = first["items"]["zones/us-central1-a"]
    assert empty["warning"]["code"] == "NO_RESULTS_ON_PAGE" and "instances" not in empty


def test_the_fields_mask_limits_the_answer(cloud):
    token = _service_account_token(cloud)
    mask = "nextPageToken,items/*/instances(id,networkInterfaces(accessConfigs(natIP)))"

    body = _list(cloud, gcp.LAB_PROJECT, token, fields=mask).json()

    assert set(body) == {"items"}
    assert _instances(body) == [{
        "id": gcp.LAB_WEB_1_ID,
        "networkInterfaces": [{"accessConfigs": [{"natIP": "1.1.1.1"}]}],
    }]
    broken = _list(cloud, gcp.LAB_PROJECT, token, fields="items(")
    assert _reason(broken) == (400, "invalidParameter")


def test_an_unreachable_zone_is_reported_not_listed(cloud):
    token = _service_account_token(cloud)
    cloud.gcp.projects[gcp.SHOP_PROJECT].unreachable_zones = {"europe-west1-c"}

    body = _list(cloud, gcp.SHOP_PROJECT, token).json()

    assert [i["name"] for i in _instances(body)] == ["web-1"]
    assert body["unreachables"] == ["zones/europe-west1-c"]
    assert body["items"]["zones/europe-west1-c"]["warning"]["code"] == "UNREACHABLE"
    whole = _list(cloud, gcp.SHOP_PROJECT, token, returnPartialSuccess="false")
    assert whole.status_code == 503


@pytest.mark.parametrize(
    ("switch", "status", "reason"),
    [
        ("api_disabled", 403, "accessNotConfigured"),
        ("forbidden", 403, "forbidden"),
        ("not_found", 404, "notFound"),
        ("rate_limited", 403, "rateLimitExceeded"),
        ("fail", 503, "backendError"),
    ],
)
def test_a_project_switch_answers_with_googles_error(cloud, switch, status, reason):
    token = _service_account_token(cloud)
    setattr(cloud.gcp.projects[gcp.SHOP_PROJECT], switch, True)

    assert _reason(_list(cloud, gcp.SHOP_PROJECT, token)) == (status, reason)
    # One project failing leaves the account's other project readable.
    assert _list(cloud, gcp.LAB_PROJECT, token).status_code == 200


def test_an_account_reaches_its_own_projects_only(cloud):
    token = _service_account_token(cloud)

    assert _reason(_list(cloud, gcp.TOOLS_PROJECT, token)) == (403, "forbidden")
    assert _reason(_list(cloud, "example-none", token)) == (404, "notFound")


def test_a_dropped_connection_answers_nothing(cloud):
    token = _service_account_token(cloud)
    cloud.gcp.projects[gcp.SHOP_PROJECT].close_connection = True

    with pytest.raises(httpx.RemoteProtocolError):
        _list(cloud, gcp.SHOP_PROJECT, token)


def test_a_held_project_answers_once_released(cloud):
    token = _service_account_token(cloud)
    hold = cloud.gcp.projects[gcp.SHOP_PROJECT].hold = threading.Event()
    answers: list[int] = []
    waiting = threading.Thread(
        target=lambda: answers.append(_list(cloud, gcp.SHOP_PROJECT, token).status_code)
    )
    waiting.start()

    # Another project answers while this one is held.
    assert _list(cloud, gcp.LAB_PROJECT, token).status_code == 200
    assert not answers
    hold.set()
    waiting.join(_TIMEOUT_SECONDS)
    assert answers == [200]


# ---------------------------------------------------------------------------
# Servers and power
# ---------------------------------------------------------------------------


def test_a_server_is_read_by_id_or_name(cloud):
    token = _service_account_token(cloud)
    web_1 = cloud.gcp.projects[gcp.SHOP_PROJECT].instance_named("web-1")
    base = f"/projects/{gcp.SHOP_PROJECT}/zones/{web_1.zone}/instances"

    for ref in (web_1.instance_id, web_1.name):
        read = _call(cloud, "GET", f"{base}/{ref}", token, params={"fields": "status"})
        assert read.json() == {"status": "RUNNING"}
    assert _reason(_call(cloud, "GET", f"{base}/1", token)) == (404, "notFound")


def test_stop_releases_the_address_and_start_gives_another(cloud):
    token = _service_account_token(cloud)
    web_1 = cloud.gcp.projects[gcp.SHOP_PROJECT].instance_named("web-1")

    stop = _power(cloud, gcp.SHOP_PROJECT, "web-1", "stop", token)
    assert "error" not in _finished(cloud, gcp.SHOP_PROJECT, stop.json(), token)
    assert (web_1.status, web_1.public_ip) == ("TERMINATED", None)

    start = _power(cloud, gcp.SHOP_PROJECT, "web-1", "start", token)
    assert start.json()["operationType"] == "start"
    assert web_1.status == "RUNNING"
    assert web_1.public_ip in gcp.PUBLIC_ADDRESSES and web_1.public_ip != "9.9.9.9"
    reset = _power(cloud, gcp.SHOP_PROJECT, "web-1", "reset", token)
    assert reset.status_code == 200 and web_1.status == "RUNNING"


def test_a_suspended_server_is_resumed_not_started(cloud):
    token = _service_account_token(cloud, gcp.SECOND_ACCOUNT)
    build_1 = cloud.gcp.projects[gcp.TOOLS_PROJECT].instance_named("build-1")

    refused = _power(cloud, gcp.TOOLS_PROJECT, "build-1", "start", token)
    assert _reason(refused) == (400, "resourceNotReady")
    assert build_1.status == "SUSPENDED"

    assert _power(cloud, gcp.TOOLS_PROJECT, "build-1", "resume", token).status_code == 200
    assert build_1.status == "RUNNING"
    again = _power(cloud, gcp.TOOLS_PROJECT, "build-1", "resume", token)
    assert _reason(again) == (400, "resourceNotReady")


def test_a_start_without_capacity_fails_in_its_operation(cloud):
    token = _service_account_token(cloud)
    db_1 = cloud.gcp.projects[gcp.SHOP_PROJECT].instance_named("db-1")
    db_1.start_fails_no_capacity = True

    accepted = _power(cloud, gcp.SHOP_PROJECT, "db-1", "start", token)
    done = _finished(cloud, gcp.SHOP_PROJECT, accepted.json(), token)

    assert done["error"]["errors"][0]["code"] == "ZONE_RESOURCE_POOL_EXHAUSTED"
    assert done["httpErrorStatusCode"] == 503
    assert db_1.status == "TERMINATED"


def test_a_local_ssd_refuses_a_plain_stop(cloud):
    token = _service_account_token(cloud)
    web_1 = cloud.gcp.projects[gcp.SHOP_PROJECT].instance_named("web-1")
    web_1.has_local_ssd = True

    refused = _power(cloud, gcp.SHOP_PROJECT, "web-1", "stop", token)

    assert refused.status_code == 400
    assert "Local SSD" in refused.json()["error"]["message"]
    assert web_1.status == "RUNNING"


def test_a_read_only_login_may_look_but_not_touch(cloud):
    token = _service_account_token(cloud)
    web_1 = cloud.gcp.projects[gcp.SHOP_PROJECT].instance_named("web-1")
    asked = ["compute.instances.get", "compute.instances.stop"]
    path = f"{_instance_path(gcp.SHOP_PROJECT, web_1)}/testIamPermissions"

    def granted() -> list[str]:
        response = _call(cloud, "POST", path, token, json={"permissions": asked})
        return response.json().get("permissions", [])

    assert granted() == asked
    cloud.gcp.primary.read_only = True
    assert granted() == ["compute.instances.get"]
    refused = _power(cloud, gcp.SHOP_PROJECT, "web-1", "stop", token)
    assert _reason(refused) == (403, "forbidden")
    assert "compute.instances.stop" in refused.json()["error"]["message"]
    assert web_1.status == "RUNNING"


# ---------------------------------------------------------------------------
# Harness plumbing
# ---------------------------------------------------------------------------


def test_the_child_environment_stays_local(providers, journey):
    from servonaut.utils.endpoints import validate_endpoint_url

    env = endpoints.gcp_env(providers, journey.directory)

    for name in ("SERVONAUT_GCP_API_URL", "SERVONAUT_GCP_TOKEN_URL"):
        # The product accepts plain HTTP for a loopback host only.
        assert validate_endpoint_url(env[name], source=name) == env[name]
        assert env[name].startswith(providers.url)
    assert env["NO_GCE_CHECK"] == "true"
    assert Path(env["CLOUDSDK_CONFIG"]).is_relative_to(journey.directory)


def test_a_reset_forgets_accounts_projects_and_tokens(cloud):
    token = _service_account_token(cloud)

    cloud.reset()

    assert list(cloud.gcp.accounts) == [gcp.PRIMARY_ACCOUNT]
    assert cloud.gcp.projects == {}
    assert _list(cloud, gcp.SHOP_PROJECT, token).status_code == 401


def test_the_sign_in_library_is_required_by_the_suite(monkeypatch):
    assert "google.auth" in bootstrap.REQUIRED_MODULES
    # A dotted name with no parent package is missing, not an error.
    monkeypatch.setattr(bootstrap, "REQUIRED_MODULES", ("no_such_package.auth",))
    assert bootstrap.missing_modules() == ["no_such_package.auth"]
