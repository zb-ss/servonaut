"""The Google Cloud account list read from the config."""

from __future__ import annotations

import pytest

from servonaut.config.accounts import AccountRef
from servonaut.config.gcp_accounts import (
    SSH_USER_RE,
    GcpAccountSettings,
    configured_gcp_accounts,
    gcp_accounts,
    identifying_values,
    project_problem,
    projects_in_two_accounts,
)
from servonaut.config.schema import AppConfig, GCPAccount


def _config(*extras: GCPAccount, **first) -> AppConfig:
    config = AppConfig()
    for name, value in first.items():
        setattr(config.gcp, name, value)
    config.gcp.accounts = list(extras)
    return config


def test_the_block_is_the_first_account_and_extras_follow() -> None:
    config = _config(
        GCPAccount(label=" lab ", project_ids=["example-lab"],
                   credentials_path=" ~/keys/lab.json "),
        project_ids=[" example-shop ", "example-shop", "", "example-web"],
        zones=["europe-west1-b"],
        default_username=" deploy ",
    )
    assert gcp_accounts(config) == [
        GcpAccountSettings(
            ref=AccountRef("gcp", "gcp", True),
            project_ids=("example-shop", "example-web"),
            sign_in="machine", credentials_path="",
            zones=("europe-west1-b",), default_username="deploy",
        ),
        GcpAccountSettings(
            ref=AccountRef("gcp", "lab", False),
            project_ids=("example-lab",),
            sign_in="key_file", credentials_path="~/keys/lab.json",
            zones=(), default_username="",
        ),
    ]


def test_the_switch_does_not_change_the_list() -> None:
    config = _config(project_ids=["example-shop"])
    assert config.gcp.enabled is False
    assert [a.ref.label for a in gcp_accounts(config)] == ["gcp"]


def test_the_first_account_does_not_exist_without_a_project() -> None:
    config = _config(
        GCPAccount(label="lab"), enabled=True, credentials_path="~/keys/reader.json",
    )
    assert [a.ref.label for a in gcp_accounts(config)] == ["lab"]
    assert [a.ref.label for a in configured_gcp_accounts(config)] == ["gcp", "lab"]
    assert gcp_accounts(_config(enabled=True)) == []


@pytest.mark.parametrize(("chosen", "path", "sign_in", "used_path"), [
    ("", "", "machine", ""),
    ("", "k.json", "key_file", "k.json"),
    ("machine", "k.json", "machine", ""),
    ("key_file", "", "key_file", ""),
    ("key_file", "k.json", "key_file", "k.json"),
    ("something", "k.json", "key_file", "k.json"),
    (["key_file"], "", "machine", ""),
])
def test_the_sign_in_choice(chosen, path, sign_in, used_path) -> None:
    config = _config(
        GCPAccount(label="lab", sign_in=chosen, credentials_path=path),
        project_ids=["example-shop"], sign_in=chosen, credentials_path=path,
    )
    for account in gcp_accounts(config):
        assert (account.sign_in, account.credentials_path) == (sign_in, used_path)


def test_values_of_the_wrong_type_read_as_empty() -> None:
    config = _config(
        GCPAccount(label=None, project_ids="example-lab", zones=5,
                   credentials_path=["k.json"], default_username={}),
        project_ids=["example-shop", 7, None],
    )
    first, extra = gcp_accounts(config)
    assert first.project_ids == ("example-shop",)
    assert extra == GcpAccountSettings(
        ref=AccountRef("gcp", "", False), project_ids=(), sign_in="machine",
        credentials_path="", zones=(), default_username="",
    )
    config.gcp.accounts = "lab"
    config.gcp.project_ids = "example-shop"
    assert gcp_accounts(config) == []
    assert projects_in_two_accounts(config) == {}
    assert identifying_values(config) == ()


@pytest.mark.parametrize("project", [
    "example-shop", "shop-prod-1234", "example.com:shop-prod", "a23456",
])
def test_a_project_id_is_accepted(project) -> None:
    assert project_problem(project) is None


@pytest.mark.parametrize("project", [
    "", "shop", "Example Shop", "123456789012", "example-shop-", "example-shop\n",
    "a" * 31, "projects/example-shop", None,
])
def test_anything_else_is_not_a_project_id(project) -> None:
    assert "is not a project ID" in project_problem(project)


def test_a_rejected_project_id_is_not_repeated() -> None:
    secret = "Zz9~made.up-secret_value/not=an+id"

    assert secret not in project_problem(secret)


def test_the_ssh_user_rule_is_the_contracts_rule() -> None:
    from servonaut.providers.contract import _SSH_USERNAME_RE

    assert SSH_USER_RE == f"^{_SSH_USERNAME_RE.pattern}$"


def test_a_project_named_by_two_accounts_is_reported() -> None:
    config = _config(
        GCPAccount(label="lab", project_ids=["example-shop", "example-lab"]),
        GCPAccount(label="tools", project_ids=["example-lab", "example-shop"]),
        project_ids=["example-shop", "example-shop"],
    )
    assert projects_in_two_accounts(config) == {
        "example-shop": ("gcp", "lab"),
        "example-lab": ("lab", "tools"),
    }


def test_identifying_values_hold_every_project_and_identity() -> None:
    reader = "reader@example-shop.iam.gserviceaccount.com"  # leak-guard:allow
    config = _config(
        GCPAccount(label="lab", project_ids=["example-lab", "example-shop"]),
        project_ids=["example-shop"],
    )
    assert config.gcp.enabled is False
    assert identifying_values(config, [reader, "", reader]) == (
        "example-shop", "example-lab", reader,
    )
