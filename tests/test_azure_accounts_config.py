"""Azure accounts: how the config's account shape is read, and its labels."""

from __future__ import annotations

import pytest

from servonaut.config.accounts import (
    AWS,
    AZURE,
    GCP,
    PROVIDER_TITLES,
    PROVIDERS,
    all_account_refs,
    primary_label,
)
from servonaut.config.azure_accounts import (
    RESOURCE_GROUP_RE,
    SIGN_IN_CLIENT_SECRET,
    SIGN_IN_MACHINE,
    SSH_USER_RE,
    TENANT_ID_RE,
    azure_accounts,
    configured_azure_accounts,
    identifying_values,
    resource_group_problem,
    sign_in_problem,
    subscription_problem,
)
from servonaut.config.schema import (
    AppConfig,
    AWSAccount,
    AzureAccount,
    AzureConfig,
    GCPAccount,
)

SUB_A = "11111111-aaaa-bbbb-cccc-111111111111"  # leak-guard:allow, a made-up ID
SUB_B = "22222222-aaaa-bbbb-cccc-222222222222"  # leak-guard:allow, a made-up ID
TENANT = "33333333-aaaa-bbbb-cccc-333333333333"  # leak-guard:allow, a made-up ID
CLIENT = "44444444-aaaa-bbbb-cccc-444444444444"  # leak-guard:allow, a made-up ID
SECRET = "not-a-real-secret-value"


def _config(**azure: object) -> AppConfig:
    return AppConfig(azure=AzureConfig(**azure))


def _app_registration(**overrides: object) -> AppConfig:
    values = dict(
        subscription_ids=[SUB_A], sign_in=SIGN_IN_CLIENT_SECRET,
        tenant_id=TENANT, client_id=CLIENT, client_secret=SECRET,
    )
    values.update(overrides)
    return _config(**values)


def test_the_first_account_does_not_exist_without_a_subscription() -> None:
    config = _config(enabled=True)
    assert azure_accounts(config) == []
    (first,) = configured_azure_accounts(config)
    assert (first.ref.provider, first.ref.label, first.ref.primary) == ("azure", "azure", True)


def test_an_extra_account_exists_without_a_subscription() -> None:
    config = _config(accounts=[AzureAccount(label="lab")])
    assert [account.ref.label for account in azure_accounts(config)] == ["lab"]


def test_ids_are_lower_cased_and_repeats_dropped() -> None:
    config = _config(
        subscription_ids=[f" {SUB_A.upper()} ", SUB_A, ""],
        resource_groups=["Web-RG", "web-rg", "db"],
        default_username=" deploy ",
    )
    (account,) = azure_accounts(config)
    assert account.subscription_ids == (SUB_A,)
    assert account.resource_groups == ("Web-RG", "db")
    assert (account.default_username, account.sign_in) == ("deploy", SIGN_IN_MACHINE)


@pytest.mark.parametrize("sign_in", ["client-secret", "Machine ", 5, ["machine"]])
def test_an_unknown_sign_in_never_becomes_the_machine_login(sign_in: object) -> None:
    (account,) = azure_accounts(_config(subscription_ids=[SUB_A], sign_in=sign_in))
    assert account.sign_in == SIGN_IN_CLIENT_SECRET
    assert sign_in_problem(account) is not None


def test_a_machine_sign_in_carries_no_secret() -> None:
    config = _config(subscription_ids=[SUB_A], sign_in=SIGN_IN_MACHINE, client_secret=SECRET)
    (account,) = azure_accounts(config)
    assert (account.sign_in, account.client_secret) == (SIGN_IN_MACHINE, "")


def test_every_account_uses_the_block_cloud() -> None:
    config = _config(cloud=" USGov ", accounts=[AzureAccount(label="lab")])
    assert [a.cloud for a in configured_azure_accounts(config)] == ["usgov", "usgov"]


def _both_sign_ins(cloud: object) -> list:
    """One machine sign-in and one app registration, both otherwise complete."""
    config = _app_registration(accounts=[
        AzureAccount(label="lab", subscription_ids=[SUB_B]),
    ])
    config.azure.cloud = cloud
    accounts = configured_azure_accounts(config)
    assert [a.sign_in for a in accounts] == [SIGN_IN_CLIENT_SECRET, SIGN_IN_MACHINE]
    return accounts


@pytest.mark.parametrize("cloud, read", [
    (None, "public"), ("", "public"), ("  ", "public"), ("USGov ", "usgov"),
])
def test_a_known_or_missing_cloud_is_no_problem(cloud: object, read: str) -> None:
    for account in _both_sign_ins(cloud):
        assert account.cloud == read
        assert sign_in_problem(account) is None


@pytest.mark.parametrize("cloud", ["usgovt", "azurepublic", 3, False, ["usgov"], {}])
def test_an_unknown_cloud_is_a_problem_and_never_public(cloud: object) -> None:
    for account in _both_sign_ins(cloud):
        assert account.cloud == ""
        assert sign_in_problem(account) == (
            "The Azure cloud in the config file is not known. Use public, usgov "
            "or china."
        )


@pytest.mark.parametrize("broken", [None, 5, "text", {"a": 1}])
def test_values_of_the_wrong_type_read_as_empty(broken: object) -> None:
    config = _config(
        subscription_ids=broken, resource_groups=broken, tenant_id=5, client_id=None,
        client_secret=["x"], default_username={}, label=7, accounts=broken,
    )
    (account,) = configured_azure_accounts(config)
    assert account.subscription_ids == account.resource_groups == ()
    assert account.tenant_id == account.client_id == account.client_secret == ""
    assert (account.default_username, account.ref.label) == ("", "azure")


def test_the_secret_is_in_no_repr() -> None:
    config = _app_registration(accounts=[AzureAccount(label="lab", client_secret=SECRET)])
    shown = [repr(config), repr(config.azure), repr(config.azure.accounts)]
    shown.append(repr(configured_azure_accounts(config)))
    assert all(SECRET not in text for text in shown)
    assert configured_azure_accounts(config)[0].client_secret == SECRET


@pytest.mark.parametrize("secret", ["$AZURE_SECRET", "file:~/secret"])
def test_a_secret_reference_stays_unresolved(secret: str) -> None:
    (account,) = azure_accounts(_app_registration(client_secret=secret))
    assert account.client_secret == secret
    assert sign_in_problem(account) is None


@pytest.mark.parametrize("missing, word", [
    ({"tenant_id": ""}, "tenant"),
    ({"client_id": ""}, "client"),
    ({"client_id": SECRET}, "client"),
    ({"client_secret": ""}, "secret"),
    ({"tenant_id": "a/b"}, "tenant"),
])
def test_an_incomplete_app_registration_is_a_problem(missing: dict, word: str) -> None:
    (account,) = azure_accounts(_app_registration(**missing))
    problem = sign_in_problem(account)
    assert problem is not None and word in problem
    assert SECRET not in problem


def test_a_machine_sign_in_needs_no_tenant_but_a_valid_one() -> None:
    (account,) = azure_accounts(_config(subscription_ids=[SUB_A]))
    assert sign_in_problem(account) is None
    (account,) = azure_accounts(_config(subscription_ids=[SUB_A], tenant_id="x y"))
    assert sign_in_problem(account) is not None


def test_subscription_ids_are_checked() -> None:
    assert subscription_problem(SUB_A.upper()) is None
    for bad in ("shop", SUB_A + "\n", SUB_A.replace("-", ""), 5):
        assert subscription_problem(bad) is not None, bad


def test_resource_group_names_are_checked() -> None:
    for good in ("web", "Web_RG-1.(eu)", "a" * 90):
        assert resource_group_problem(good) is None, good
    for bad in ("", "web.", "a b", "a'b", "a|b", "a" * 91, "web\n", None):
        assert resource_group_problem(bad) is not None, bad
    assert RESOURCE_GROUP_RE.fullmatch("web")


def test_tenant_and_user_name_rules() -> None:
    assert TENANT_ID_RE.fullmatch("example.onmicrosoft.com")
    for bad in ("..", ".", "a/b", "a" * 254):
        assert not TENANT_ID_RE.fullmatch(bad), bad
    assert SSH_USER_RE.fullmatch("azureuser")
    assert not SSH_USER_RE.fullmatch("-oProxyCommand")


def test_identifying_values_cover_every_account_and_no_secret() -> None:
    config = _app_registration(label="shop", resource_groups=["web-rg"], accounts=[
        AzureAccount(label="lab", subscription_ids=[SUB_B], default_username="deploy",
                     client_secret=SECRET, sign_in=SIGN_IN_CLIENT_SECRET),
    ])
    values = identifying_values(config)
    assert values == {
        "ids": (SUB_A, TENANT, CLIENT, SUB_B),
        "names": ("shop", "lab", "web-rg", "deploy"),
    }
    assert identifying_values(AppConfig()) == {"ids": (), "names": ()}


def test_the_first_account_is_called_azure_unless_named() -> None:
    config = AppConfig()
    assert primary_label(AZURE, config) == "azure"
    config.azure.label = " shop "
    assert primary_label(AZURE, config) == "shop"
    for unusable in ("a/b", "custom", "aws", "gcp", 7):
        config.azure.label = unusable
        assert primary_label(AZURE, config) == "azure", unusable


def test_the_first_account_never_takes_a_label_in_use() -> None:
    config = AppConfig()
    config.aws.label = "azure"
    assert primary_label(AWS, config) == "azure"
    assert primary_label(AZURE, config) == "azure-2"
    config.azure.accounts = [AzureAccount(label="Azure-2")]
    assert primary_label(AZURE, config) == "azure-3"

    config = AppConfig()
    config.aws.accounts = [AWSAccount(label="Shop", profile="shop")]
    config.azure.label = "shop"
    assert primary_label(AZURE, config) == "azure"


def test_google_cloud_labels_come_first() -> None:
    config = AppConfig()
    config.gcp.label = "azure"
    assert primary_label(GCP, config) == "azure"
    assert primary_label(AZURE, config) == "azure-2"

    config = AppConfig()
    config.gcp.accounts = [GCPAccount(label="azure")]
    assert primary_label(AZURE, config) == "azure-2"


def test_azure_labels_stay_out_of_the_built_in_account_lists() -> None:
    config = _config(enabled=True, subscription_ids=[SUB_A])
    assert AZURE not in PROVIDERS
    assert AZURE not in [ref.key for ref in all_account_refs(config)]
    assert PROVIDER_TITLES[AZURE] == "Azure"


def test_a_saved_secret_without_a_choice_never_uses_the_machine_login() -> None:
    (account,) = azure_accounts(_config(subscription_ids=[SUB_A], client_secret=SECRET))
    assert account.sign_in == "client_secret"
    assert "directory (tenant) ID" in (sign_in_problem(account) or "")


def test_a_problem_text_does_not_repeat_the_value() -> None:
    assert SECRET not in (subscription_problem(SECRET) or "")
    assert "a b" not in (resource_group_problem("a b") or "")
