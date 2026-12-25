"""Azure's addresses, and which of them may receive a token."""

from __future__ import annotations

import pytest

from servonaut.config.azure_accounts import azure_accounts
from servonaut.config.schema import AppConfig, AzureConfig
from servonaut.services.azure import endpoints
from servonaut.utils.endpoints import EndpointOverrideError

ARM = "https://management.azure.com"


@pytest.fixture(autouse=True)
def no_overrides(monkeypatch) -> None:
    monkeypatch.delenv(endpoints.API_URL_ENV, raising=False)
    monkeypatch.delenv(endpoints.LOGIN_URL_ENV, raising=False)


@pytest.mark.parametrize("name,arm,login", [
    ("public", ARM, "https://login.microsoftonline.com"),
    ("usgov", "https://management.usgovcloudapi.net", "https://login.microsoftonline.us"),
    ("china", "https://management.chinacloudapi.cn", "https://login.chinacloudapi.cn"),
])
def test_each_cloud_has_its_addresses(name, arm, login) -> None:
    assert endpoints.arm_url(name) == arm
    assert endpoints.login_url(name) == login
    assert endpoints.token_scope(name) == f"{arm}/.default"


@pytest.mark.parametrize("typo", ["chnia", "Public", "usgov ", " ", ""])
@pytest.mark.parametrize("function", ["cloud", "arm_url", "login_url", "token_scope"])
def test_a_typo_is_refused_rather_than_taken_for_the_public_cloud(
    monkeypatch, function, typo,
) -> None:
    # An override must not hide the mistake either.
    monkeypatch.setenv(endpoints.API_URL_ENV, "http://127.0.0.1:8123")
    monkeypatch.setenv(endpoints.LOGIN_URL_ENV, "http://127.0.0.1:8124")

    with pytest.raises(ValueError) as caught:
        getattr(endpoints, function)(typo)

    assert str(caught.value) == "The Azure cloud must be public, usgov or china."


@pytest.mark.parametrize("function", ["arm_url", "login_url", "token_scope"])
def test_a_mistyped_cloud_in_the_config_reaches_no_address(function) -> None:
    config = AppConfig(azure=AzureConfig(
        cloud="chnia", subscription_ids=["11111111-2222-3333-4444-555555555555"],  # leak-guard:allow, a made-up ID
    ))
    [settings] = azure_accounts(config)

    with pytest.raises(ValueError):
        getattr(endpoints, function)(settings.cloud)


def test_overrides_move_the_requests_but_never_the_scope(monkeypatch) -> None:
    monkeypatch.setenv(endpoints.API_URL_ENV, "http://127.0.0.1:8123/")
    monkeypatch.setenv(endpoints.LOGIN_URL_ENV, "http://127.0.0.1:8124")

    assert endpoints.arm_url("public") == "http://127.0.0.1:8123"
    assert endpoints.login_url("usgov") == "http://127.0.0.1:8124"
    assert endpoints.token_scope("public") == f"{ARM}/.default"


@pytest.mark.parametrize("variable,address", [
    (endpoints.API_URL_ENV, "arm_url"), (endpoints.LOGIN_URL_ENV, "login_url"),
])
def test_a_clear_text_override_to_another_machine_is_refused(
    monkeypatch, variable, address,
) -> None:
    monkeypatch.setenv(variable, "http://9.9.9.9")

    with pytest.raises(EndpointOverrideError, match=variable):
        getattr(endpoints, address)("public")


@pytest.mark.parametrize("url", [
    f"{ARM}/subscriptions?api-version=2022-12-01&$skiptoken=abc",
    "https://management.azure.com:443/operations/1",
    "HTTPS://Management.Azure.Com/operations/1",
])
def test_an_address_of_the_same_origin_is_followed(url) -> None:
    assert endpoints.same_origin(url, ARM)


@pytest.mark.parametrize("url", [
    "https://example.com/operations/1",
    "http://management.azure.com/operations/1",
    "https://management.azure.com:8443/operations/1",
    "https://management.azure.com.example.com/x",
    "https://management.azure.com./x",
    "https://management.azure.com@example.com/x",  # leak-guard:allow, a made-up address
    "https://user@management.azure.com/x",  # leak-guard:allow, a made-up address
    "https://example.com\\@management.azure.com/x",
    "https://example.com#@management.azure.com/x",
    "https://management.azure.com /x",
    "https://management.azure.com\r\n/x",
    "https://management.azure.com:port/x",
    "https://[management.azure.com/x",
    "//management.azure.com/x",
    "/subscriptions",
    "",
    None,
    7,
])
def test_any_other_address_is_not_followed(url) -> None:
    assert not endpoints.same_origin(url, ARM)


def test_an_unusable_base_matches_nothing() -> None:
    assert not endpoints.same_origin("nonsense", "nonsense")


def test_the_local_fake_is_its_own_origin() -> None:
    base = "http://127.0.0.1:8123"

    assert endpoints.same_origin(f"{base}/operations/1", base)
    assert not endpoints.same_origin("http://127.0.0.1:8124/operations/1", base)
