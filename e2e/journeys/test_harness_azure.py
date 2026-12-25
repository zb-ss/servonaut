"""Self-tests for the Azure stand-in.

Journeys about Azure prove something only if the fake behaves like the services
it stands in for: an app registration gets a token for its secret and the
sign-in library gets one from the fake ``az``, a login reaches its directory's
subscriptions only, lists are paged, power actions change servers and are
followed through an operation, and every switch answers with the error Azure
would give.
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any, Optional

import httpx
import pytest

from e2e.harness import azure_fleet, bootstrap, endpoints
from e2e.harness.fake_providers import azure

pytestmark = [pytest.mark.e2e_pr]

_TIMEOUT_SECONDS = 10.0
_GRAPH = "/providers/Microsoft.ResourceGraph/resources"
_QUERY = (
    "Resources | where type =~ 'microsoft.compute/virtualmachines' "
    "| project id, name, vmId = tostring(properties.vmId) | order by id asc"
)


@pytest.fixture
def cloud(providers):
    azure.seed_fleet(providers.azure)
    return providers


def _sign_in(providers: Any, **form: str) -> httpx.Response:
    tenant = form.pop("tenant", azure.SECOND_TENANT)
    data = {
        "grant_type": "client_credentials",
        "client_id": azure.SECOND_CLIENT_ID,
        "client_secret": azure.secret_for(azure.SECOND_APP),
        "scope": azure.ARM_SCOPE,
        **form,
    }
    url = f"{providers.azure_login_url}/{tenant}/oauth2/v2.0/token"
    return httpx.post(url, data=data, timeout=_TIMEOUT_SECONDS)


def _machine_token(providers: Any) -> str:
    """A token of the machine login, issued as the fake ``az`` gets one."""
    response = httpx.post(
        f"{providers.azure_login_url}/cli-token",
        json={"resource": azure.ARM_RESOURCE, "tenant": ""}, timeout=_TIMEOUT_SECONDS,
    )
    return response.json()["accessToken"]


def _call(
    providers: Any, method: str, url: str, token: Optional[str], version: str = "",
    **kwargs: Any,
) -> httpx.Response:
    """A management call; *url* is a path below the management base or absolute."""
    if not url.startswith("http"):
        url = f"{providers.azure_api_url}{url}"
    params = {"api-version": version, **kwargs.pop("params", {})} if version else None
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    return httpx.request(
        method, url, params=params, headers=headers, timeout=_TIMEOUT_SECONDS, **kwargs,
    )


def _subscriptions(providers: Any, token: Optional[str]) -> httpx.Response:
    return _call(providers, "GET", "/subscriptions", token, azure.SUBSCRIPTIONS_API_VERSION)


def _graph(
    providers: Any, token: str, *ids: str, query: str = _QUERY, **options: Any,
) -> httpx.Response:
    body = {"subscriptions": list(ids) or [azure.SHOP_SUBSCRIPTION], "query": query,
            "options": options}
    return _call(providers, "POST", _GRAPH, token, azure.RESOURCE_GRAPH_API_VERSION, json=body)


def _names(response: httpx.Response) -> list[str]:
    return sorted(row["name"] for row in response.json()["data"])


def _path(group: str = "shop-rg", name: str = "web-1", sub: str = azure.SHOP_SUBSCRIPTION) -> str:
    return (
        f"/subscriptions/{sub}/resourceGroups/{group}"
        f"/providers/Microsoft.Compute/virtualMachines/{name}"
    )


def _vm(providers: Any, token: str, path: str = "") -> httpx.Response:
    return _call(providers, "GET", path or _path(), token, azure.COMPUTE_API_VERSION,
                 params={"$expand": "instanceView"})


def _power(providers: Any, token: str, action: str, path: str = "") -> httpx.Response:
    return _call(providers, "POST", f"{path or _path()}/{action}", token,
                 azure.COMPUTE_API_VERSION)


def _state(providers: Any, token: str, path: str = "") -> str:
    statuses = _vm(providers, token, path).json()["properties"]["instanceView"]["statuses"]
    return statuses[1]["code"]


def _operation(providers: Any, token: str, accepted: httpx.Response) -> dict:
    """Poll an accepted action until it ends."""
    url = accepted.headers["Azure-AsyncOperation"]
    assert _call(providers, "GET", url, token).json()["status"] == "InProgress"
    return _call(providers, "GET", url, token).json()


def _error(response: httpx.Response) -> tuple[int, str]:
    error = response.json()["error"]
    assert error["message"]
    return response.status_code, error["code"]


def _shop(providers: Any) -> azure.FakeAzureSubscription:
    return providers.azure.subscriptions[azure.SHOP_SUBSCRIPTION]


# ---------------------------------------------------------------------------
# Sign-in
# ---------------------------------------------------------------------------


def test_an_app_registration_gets_a_token_for_its_secret(cloud):
    body = _sign_in(cloud).json()

    assert body["token_type"] == "Bearer" and body["expires_in"] == 3599
    listed = _subscriptions(cloud, body["access_token"]).json()["value"]
    assert [s["subscriptionId"] for s in listed] == [azure.TOOLS_SUBSCRIPTION]
    assert listed[0]["state"] == "Enabled" and listed[0]["tenantId"] == azure.SECOND_TENANT


@pytest.mark.parametrize(
    ("switch", "number"),
    [
        ("secret_invalid", 7000215),
        ("secret_expired", 7000222),
        ("app_missing", 700016),
        ("tenant_unknown", 90002),
    ],
)
def test_a_sign_in_switch_answers_with_entras_error(cloud, switch, number):
    setattr(cloud.azure.logins[azure.SECOND_APP], switch, True)

    refused = _sign_in(cloud)

    assert refused.status_code == 400
    body = refused.json()
    assert body["error_codes"] == [number] and body["error"]
    assert body["error_description"].startswith(f"AADSTS{number}: ")
    assert "Trace ID: " in body["error_description"] and "access_token" not in body


@pytest.mark.parametrize(
    ("form", "number"),
    [
        ({"client_secret": "wrong"}, 7000215),
        ({"client_id": "unknown"}, 700016),
        ({"tenant": azure.made_up_id(0xA9, 9)}, 90002),
        ({"tenant": azure.PRIMARY_TENANT}, 700016),
        ({"scope": "https://graph.example/.default"}, 70011),
        ({"grant_type": "password"}, 70003),
    ],
)
def test_a_wrong_sign_in_request_is_refused(cloud, form, number):
    assert _sign_in(cloud, **form).json()["error_codes"] == [number]


def test_a_call_without_a_valid_token_is_refused(cloud):
    token = _machine_token(cloud)

    assert _error(_subscriptions(cloud, None)) == (401, "AuthenticationFailed")
    assert _error(_subscriptions(cloud, "made-up")) == (401, "InvalidAuthenticationToken")
    wrong_scope = cloud.azure.issue_token(
        cloud.azure.machine_login, azure.PRIMARY_TENANT, "https://graph.example/.default",
    )
    assert _error(_subscriptions(cloud, wrong_scope)) == (401, "InvalidAuthenticationTokenAudience")
    assert _error(_graph(cloud, "made-up")) == (401, "InvalidAuthenticationToken")
    cloud.azure.expire_tokens()
    assert _error(_subscriptions(cloud, token)) == (401, "ExpiredAuthenticationToken")
    assert _subscriptions(cloud, _machine_token(cloud)).status_code == 200


def test_an_expired_secret_leaves_issued_tokens_until_they_expire(cloud):
    token = _sign_in(cloud).json()["access_token"]
    cloud.azure.logins[azure.SECOND_APP].secret_expired = True

    assert _subscriptions(cloud, token).status_code == 200
    cloud.azure.expire_tokens()
    assert _error(_subscriptions(cloud, token)) == (401, "ExpiredAuthenticationToken")


def test_no_token_or_secret_is_recorded(cloud):
    token = _sign_in(cloud).json()["access_token"]
    _graph(cloud, token, azure.TOOLS_SUBSCRIPTION)

    recorded = json.dumps([cloud.requests("azure"), cloud.azure.queries])

    assert token not in recorded and azure.secret_for(azure.SECOND_APP) not in recorded
    assert [(e["method"], e["api_path"], e["account"]) for e in cloud.requests("azure")] == [
        ("POST", f"/{azure.SECOND_TENANT}/oauth2/v2.0/token", azure.SECOND_APP),
        ("POST", _GRAPH, azure.SECOND_APP),
    ]


# ---------------------------------------------------------------------------
# Listing
# ---------------------------------------------------------------------------


def test_the_query_answers_rows_with_the_quota_headers(cloud):
    answer = _graph(cloud, _machine_token(cloud), azure.SHOP_SUBSCRIPTION, azure.LAB_SUBSCRIPTION)

    body = answer.json()
    assert body["totalRecords"] == body["count"] == 4 and body["resultTruncated"] == "false"
    assert "$skipToken" not in body
    assert answer.headers["x-ms-user-quota-remaining"] == "14"
    assert answer.headers["x-ms-user-quota-resets-after"] == "00:00:05"
    rows = {row["vmId"]: row for row in body["data"]}
    web_1 = rows[azure.SHOP_WEB_1_ID]
    assert web_1["power"] == "PowerState/running" and web_1["publicIp"] == "9.9.9.9"
    assert web_1["resourceGroup"] == "shop-rg" and web_1["adminUsername"] == "azureuser"
    assert rows[azure.SHOP_DB_1_ID]["power"] == "PowerState/deallocated"
    assert cloud.azure.queries[0]["query"] == _QUERY


def test_the_query_filters_groups_and_ids_and_counts(cloud):
    token = _machine_token(cloud)
    in_group = f"{_QUERY} | where resourceGroup in~ ('SHOP-RG', 'none(1)')"
    one = f"{_QUERY} | where vmId =~ '{azure.SHOP_DB_1_ID.upper()}'"
    counted = "Resources | where type =~ 'microsoft.compute/virtualmachines' | summarize count()"

    assert _names(_graph(cloud, token, query=in_group)) == ["batch-1", "web-1"]
    assert _names(_graph(cloud, token, query=one)) == ["db-1"]
    assert _graph(cloud, token, query=counted).json()["data"] == [{"count_": 3}]


def test_the_query_is_paged_by_top_and_skip_token(cloud):
    token = _machine_token(cloud)
    _shop(cloud).page_size = 2

    first = _graph(cloud, token).json()
    second = _graph(cloud, token, **{"$skipToken": first["$skipToken"]}).json()

    assert (first["count"], second["count"], second["totalRecords"]) == (2, 1, 3)
    assert "$skipToken" not in second
    _shop(cloud).page_size = None
    assert _graph(cloud, token, **{"$top": 1}).json()["count"] == 1
    assert _error(_graph(cloud, token, **{"$top": 1001})) == (400, "BadRequest")


def test_a_result_that_cannot_be_paged_says_so(cloud):
    token = _machine_token(cloud)
    no_id = "Resources | where type =~ 'microsoft.compute/virtualmachines' | project name"

    for query in (no_id, f"{_QUERY} | limit 10"):
        body = _graph(cloud, token, query=query, **{"$top": 1}).json()
        assert body["resultTruncated"] == "true" and "$skipToken" not in body
    _shop(cloud).truncate = True
    assert _graph(cloud, token).json()["resultTruncated"] == "true"


def test_a_later_page_can_fail(cloud):
    token = _machine_token(cloud)
    _shop(cloud).page_size = 1
    _shop(cloud).fail_after_pages = 1

    first = _graph(cloud, token)
    second = _graph(cloud, token, **{"$skipToken": first.json()["$skipToken"]})

    assert first.status_code == 200 and _error(second) == (500, "InternalServerError")


@pytest.mark.parametrize(
    ("switch", "status", "code"),
    [
        ("fail", 500, "InternalServerError"),
        ("not_found", 404, "SubscriptionNotFound"),
        ("not_registered", 409, "MissingSubscriptionRegistration"),
    ],
)
def test_a_subscription_switch_answers_with_azures_error(cloud, switch, status, code):
    token = _machine_token(cloud)
    setattr(_shop(cloud), switch, True)

    assert _error(_graph(cloud, token)) == (status, code)
    assert _graph(cloud, token, azure.LAB_SUBSCRIPTION).status_code == 200


def test_a_rate_limit_names_when_to_come_back_and_passes(cloud):
    token = _machine_token(cloud)
    _shop(cloud).rate_limited = 1

    limited = _graph(cloud, token)

    assert _error(limited) == (429, "RateLimiting")
    assert limited.headers["Retry-After"] == "7"
    assert limited.headers["x-ms-user-quota-remaining"] == "0"
    assert _graph(cloud, token).status_code == 200
    _shop(cloud).rate_limited = 1
    on_the_vm = _vm(cloud, token)
    assert _error(on_the_vm) == (429, "OperationNotAllowed")
    assert on_the_vm.json()["error"]["details"][0]["code"] == "TooManyRequests"


def test_a_spent_quota_is_reported_on_a_good_answer(cloud):
    _shop(cloud).quota_exhausted = True

    answer = _graph(cloud, _machine_token(cloud))

    assert answer.status_code == 200 and answer.headers["x-ms-user-quota-remaining"] == "0"


def test_a_hidden_subscription_is_left_out_without_an_error(cloud):
    token = _machine_token(cloud)
    _shop(cloud).hidden = True

    listed = _subscriptions(cloud, token).json()["value"]

    assert [s["displayName"] for s in listed] == ["lab"]
    both = _graph(cloud, token, azure.SHOP_SUBSCRIPTION, azure.LAB_SUBSCRIPTION)
    assert _names(both) == ["web-1"]
    assert _error(_vm(cloud, token)) == (403, "AuthorizationFailed")


def test_the_subscription_list_is_paged_to_wherever_the_fake_says(cloud):
    token = _machine_token(cloud)
    cloud.azure.subscriptions_page_size = 1

    first = _subscriptions(cloud, token).json()
    second = _call(cloud, "GET", first["nextLink"], token).json()

    assert first["nextLink"].startswith(f"{cloud.azure_api_url}/subscriptions?")
    assert [s["displayName"] for s in first["value"] + second["value"]] == ["shop", "lab"]
    assert "nextLink" not in second
    cloud.azure.next_link_base = "https://example.invalid"
    moved = _subscriptions(cloud, token).json()["nextLink"]
    assert moved.startswith("https://example.invalid/subscriptions?")


def test_a_login_reaches_its_directory_only(cloud):
    token = _machine_token(cloud)
    other = _path("tools-rg", "build-1", azure.TOOLS_SUBSCRIPTION)

    assert _names(_graph(cloud, token, azure.TOOLS_SUBSCRIPTION)) == []
    assert _error(_vm(cloud, token, other)) == (401, "InvalidAuthenticationTokenTenant")
    unknown = _path(sub=azure.made_up_id(0xB9, 9))
    assert _error(_vm(cloud, token, unknown)) == (404, "SubscriptionNotFound")


def test_a_login_without_a_role_or_in_the_wrong_directory(cloud):
    token = _machine_token(cloud)
    login = cloud.azure.machine_login
    login.no_role = True

    assert _subscriptions(cloud, token).json() == {"value": []}
    assert _names(_graph(cloud, token)) == []
    assert _error(_vm(cloud, token)) == (403, "AuthorizationFailed")

    login.no_role, login.token_wrong_tenant = False, True
    assert _error(_subscriptions(cloud, token)) == (401, "InvalidAuthenticationTokenTenant")


def test_a_call_without_its_api_version_is_refused(cloud):
    token = _machine_token(cloud)

    assert _error(_call(cloud, "GET", "/subscriptions", token)) == (400, "MissingApiVersionParameter")
    stale = _call(cloud, "GET", "/subscriptions", token, "2000-01-01")
    assert _error(stale) == (400, "InvalidApiVersionParameter")


def test_a_dropped_connection_answers_nothing(cloud):
    token = _machine_token(cloud)
    _shop(cloud).close_connection = True

    with pytest.raises(httpx.RemoteProtocolError):
        _graph(cloud, token)


def test_a_held_subscription_answers_once_released(cloud):
    token = _machine_token(cloud)
    hold = _shop(cloud).hold = threading.Event()
    answers: list[int] = []
    waiting = threading.Thread(target=lambda: answers.append(_graph(cloud, token).status_code))
    waiting.start()

    assert _graph(cloud, token, azure.LAB_SUBSCRIPTION).status_code == 200
    assert not answers
    hold.set()
    waiting.join(_TIMEOUT_SECONDS)
    assert answers == [200]


# ---------------------------------------------------------------------------
# Servers and power
# ---------------------------------------------------------------------------


def test_a_machine_is_read_with_its_id_and_power_state(cloud):
    token = _machine_token(cloud)

    body = _vm(cloud, token, _path("SHOP-RG", "Web-1")).json()

    assert body["properties"]["vmId"] == azure.SHOP_WEB_1_ID
    assert body["properties"]["osProfile"]["adminUsername"] == "azureuser"
    assert _state(cloud, token) == "PowerState/running"
    plain = _call(cloud, "GET", _path(), token, azure.COMPUTE_API_VERSION).json()
    assert "instanceView" not in plain["properties"]
    assert _error(_vm(cloud, token, _path(name="gone"))) == (404, "ResourceNotFound")


def test_deallocate_releases_the_address_and_start_gives_another(cloud):
    token = _machine_token(cloud)
    web_1 = _shop(cloud).vm_named("web-1")

    stopping = _power(cloud, token, "deallocate")
    assert stopping.status_code == 202 and stopping.headers["Retry-After"] == "10"
    assert _operation(cloud, token, stopping)["status"] == "Succeeded"
    assert (web_1.power, web_1.public_ip) == ("deallocated", None)
    assert _error(_power(cloud, token, "restart")) == (409, "OperationNotAllowed")

    assert _power(cloud, token, "start").status_code == 202
    assert web_1.power == "running"
    assert web_1.public_ip in azure.PUBLIC_ADDRESSES and web_1.public_ip != "9.9.9.9"
    assert _power(cloud, token, "restart").status_code == 202


def test_a_static_address_survives_a_deallocate(cloud):
    web_1 = _shop(cloud).vm_named("web-1")
    web_1.dynamic_public_ip = False

    _power(cloud, _machine_token(cloud), "deallocate")

    assert web_1.public_ip == "9.9.9.9"


def test_the_query_keeps_the_old_state_until_it_syncs(cloud):
    token = _machine_token(cloud)
    _shop(cloud).stale_graph = True
    query = f"{_QUERY} | where vmId =~ '{azure.SHOP_WEB_1_ID}'"

    _power(cloud, token, "deallocate")
    [stale] = _graph(cloud, token, query=query).json()["data"]
    _shop(cloud).sync()
    [fresh] = _graph(cloud, token, query=query).json()["data"]

    assert _state(cloud, token) == "PowerState/deallocated"
    assert (stale["power"], stale["publicIp"]) == ("PowerState/running", "9.9.9.9")
    assert (fresh["power"], fresh["publicIp"]) == ("PowerState/deallocated", "")


def test_a_start_without_capacity_fails_in_its_operation(cloud):
    token = _machine_token(cloud)
    db_1 = _shop(cloud).vm_named("db-1")
    db_1.start_fails_no_capacity = True

    accepted = _power(cloud, token, "start", _path("data-rg", "db-1"))
    done = _operation(cloud, token, accepted)

    assert done["status"] == "Failed" and done["error"]["code"] == "SkuNotAvailable"
    assert db_1.power == "deallocated"


def test_an_operation_may_stay_running(cloud):
    token = _machine_token(cloud)
    _shop(cloud).vm_named("web-1").operation_stays_running = True

    url = _power(cloud, token, "restart").headers["Azure-AsyncOperation"]

    states = [_call(cloud, "GET", url, token).json()["status"] for _ in range(3)]
    assert states == ["InProgress"] * 3


def test_an_operation_is_named_by_a_location_header_or_on_another_host(cloud):
    token = _machine_token(cloud)
    web_1 = _shop(cloud).vm_named("web-1")
    web_1.operation_header = "location"

    accepted = _power(cloud, token, "restart")
    url = accepted.headers["Location"]
    assert "Azure-AsyncOperation" not in accepted.headers
    assert _call(cloud, "GET", url, token).status_code == 202
    assert _call(cloud, "GET", url, token).status_code == 200

    web_1.operation_header = "foreign_origin"
    foreign = _power(cloud, token, "restart").headers["Azure-AsyncOperation"]
    assert foreign.startswith("https://example.invalid/")


def test_a_read_only_login_may_look_but_not_touch(cloud):
    token = _machine_token(cloud)

    def granted() -> list[str]:
        url = f"{_path()}/providers/Microsoft.Authorization/permissions"
        body = _call(cloud, "GET", url, token, azure.AUTHORIZATION_API_VERSION).json()
        return [action for entry in body["value"] for action in entry["actions"]]

    assert "Microsoft.Compute/virtualMachines/deallocate/action" in granted()
    cloud.azure.machine_login.read_only = True
    assert granted() == ["*/read"]
    assert _error(_power(cloud, token, "deallocate")) == (403, "AuthorizationFailed")
    assert _shop(cloud).vm_named("web-1").power == "running"


def test_switches_change_what_a_machine_reports(cloud):
    token = _machine_token(cloud)
    web_1 = _shop(cloud).vm_named("web-1")
    web_1.missing_vm_id, web_1.spot, web_1.scale_set = True, True, "workers"

    body = _vm(cloud, token).json()["properties"]
    row = next(r for r in _graph(cloud, token).json()["data"] if r["name"] == "web-1")

    assert "vmId" not in body and row["vmId"] == ""
    assert body["priority"] == row["priority"] == "Spot"
    assert row["scaleSet"].endswith("/virtualMachineScaleSets/workers")
    web_1.missing_vm_id = False
    web_1.recreate()
    assert _vm(cloud, token).json()["properties"]["vmId"] != azure.SHOP_WEB_1_ID


# ---------------------------------------------------------------------------
# Harness plumbing
# ---------------------------------------------------------------------------


@pytest.fixture
def az(cloud, journey, monkeypatch):
    """The fake ``az`` on PATH, with this process's sign-in kept local."""
    home = journey.new_sandbox().home
    for key, value in endpoints.azure_env(cloud, home).items():
        monkeypatch.setenv(key, value)
    azure_fleet.install_az(journey.shims)
    return journey.shims


def _sign_in_library(tenant: str = "") -> str:
    """Run the library in a child, so this process never imports it."""
    program = (
        "from azure.identity import DefaultAzureCredential\n"
        "credential = DefaultAzureCredential(exclude_interactive_browser_credential=True,"
        " exclude_broker_credential=True)\n"
        f"options = {{'tenant_id': {tenant!r}}} if {tenant!r} else {{}}\n"
        f"print(credential.get_token({azure.ARM_SCOPE!r}, **options).token)\n"
    )
    done = subprocess.run(
        [sys.executable, "-c", program], capture_output=True, text=True, timeout=60,
    )
    return done.stdout.strip() if done.returncode == 0 else done.stderr


def test_the_machine_login_of_the_library_is_the_fake_az(cloud, az):
    token = _sign_in_library()

    listed = _subscriptions(cloud, token).json()["value"]
    assert [s["displayName"] for s in listed] == ["shop", "lab"]
    [call] = az.calls("az")
    assert call.argv == [
        "account", "get-access-token", "--output", "json", "--resource", azure.ARM_RESOURCE,
    ]
    assert token not in az.log_path.read_text(encoding="utf-8")


def test_a_signed_out_machine_gets_no_token(cloud, az):
    cloud.azure.machine_login.logged_out = True

    failure = _sign_in_library()

    assert "az login" in failure and not cloud.azure.tokens


def test_the_child_environment_stays_local(providers, journey):
    from servonaut.utils.endpoints import validate_endpoint_url

    env = endpoints.azure_env(providers, journey.directory)

    for name in ("SERVONAUT_AZURE_API_URL", "SERVONAUT_AZURE_LOGIN_URL"):
        # The product accepts plain HTTP for a loopback host only.
        assert validate_endpoint_url(env[name], source=name) == env[name]
        assert env[name].startswith(providers.url)
    assert env["AZURE_TOKEN_CREDENTIALS"] == "azureclicredential"
    assert env["AZURE_CLIENT_SECRET"] == ""
    assert Path(env["AZURE_CONFIG_DIR"]).is_relative_to(journey.directory)


def test_every_process_starts_with_azure_refused(journey):
    env = journey.child_env(journey.new_sandbox())

    assert env["SERVONAUT_AZURE_API_URL"] == bootstrap.DEAD_HTTP_URL
    assert env["AZURE_TOKEN_CREDENTIALS"] == "azureclicredential"


def test_a_library_that_cannot_be_kept_local_is_refused(journey):
    package = journey.directory / "identity"
    credentials = package / "_credentials"
    credentials.mkdir(parents=True)
    assert "azure.identity" in bootstrap.REQUIRED_MODULES
    (credentials / "default.py").write_text("DefaultAzureCredential", encoding="utf-8")

    assert not bootstrap._narrows_credentials(package)
    assert not bootstrap._narrows_credentials(package / "absent")
    (credentials / "default.py").write_text("'azureclicredential'", encoding="utf-8")
    assert bootstrap._narrows_credentials(package)


def test_a_reset_forgets_logins_subscriptions_and_tokens(cloud):
    token = _machine_token(cloud)

    cloud.reset()

    assert list(cloud.azure.logins) == [azure.PRIMARY_LOGIN]
    assert cloud.azure.subscriptions == {} and cloud.azure.queries == []
    assert _subscriptions(cloud, token).status_code == 401


def test_the_accounts_of_a_journey_match_the_fake(cloud):
    from servonaut.config.schema import AppConfig
    from servonaut.config.azure_accounts import azure_accounts, sign_in_problem

    accounts = azure_accounts(AppConfig(azure=azure_fleet.azure_config()))

    assert [a.ref.label for a in accounts] == [azure_fleet.PRIMARY, azure_fleet.SECOND]
    assert [sign_in_problem(a) for a in accounts] == [None, None]
    named = [s for account in accounts for s in account.subscription_ids]
    assert sorted(named) == sorted(cloud.azure.subscriptions)


def test_the_qa_sandbox_scenario_seeds_five_servers(providers, journey):
    from unittest.mock import MagicMock

    from e2e.sandbox.scenarios import ScenarioSeeder
    from e2e.sandbox.state import AZURE, SCENARIOS

    seeder = ScenarioSeeder(
        home=journey.new_sandbox().home, moto=MagicMock(), cloudtrail=MagicMock(),
        providers=providers, world=MagicMock(), api_url="http://127.0.0.1:9",
    )

    entries = seeder._azure()

    assert AZURE in SCENARIOS and len(entries) == 5
    assert [e.instance_id for e in entries if e.ssh] == [azure_fleet.SHOP_WEB_1]
    assert {e.account for e in entries} == {azure_fleet.PRIMARY, azure_fleet.SECOND}


def test_permissions_on_a_group_that_does_not_exist(cloud):
    token = _machine_token(cloud)

    def ask(group: str) -> httpx.Response:
        url = (
            f"/subscriptions/{azure.SHOP_SUBSCRIPTION}/resourceGroups/{group}"
            "/providers/Microsoft.Authorization/permissions"
        )
        return _call(cloud, "GET", url, token, azure.AUTHORIZATION_API_VERSION)

    assert ask("SHOP-RG").status_code == 200
    assert _error(ask("no-such-rg")) == (404, "ResourceGroupNotFound")
    _shop(cloud).empty_groups.add("no-such-rg")
    assert ask("no-such-rg").status_code == 200
