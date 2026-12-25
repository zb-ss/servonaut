"""Environment variables that send a child process to the local fakes.

The journey fixtures (``e2e/conftest.py``) and the local QA sandbox
(``e2e/sandbox``) build child environments from these functions, so a child
reaches the same fakes the same way in both. Only the variables are built
here; redirecting the test process itself stays with the fixtures.

Import after the hermetic environment is in place (``fake_cloud_env`` and
``providers_env`` import ``servonaut``).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from e2e.harness import child_guard, provider_redirects

# Read by child_guard.py: module constants pointed at the fakes.
REDIRECTS_ENV = "SERVONAUT_E2E_REDIRECTS"
AWS_ENDPOINT_ENV = "AWS_ENDPOINT_URL"
CLOUDTRAIL_ENDPOINT_ENV = "AWS_ENDPOINT_URL_CLOUDTRAIL"


def fake_cloud_env(server: Any) -> dict[str, str]:
    """The Servonaut API, the hosted MCP endpoint and the package index on FakeCloud.

    The update check reads the package index URL from a module constant too,
    and the keys that verify team agent rules are a module constant: children
    get both redirected through :data:`REDIRECTS_ENV`.
    """
    from servonaut.services import team_policy_keys, update_service

    return {
        "SERVONAUT_API_URL": server.url,
        "SERVONAUT_MCP_URL": server.url,
        "SERVONAUT_PYPI_URL": server.pypi_json_url,
        REDIRECTS_ENV: json.dumps({
            update_service.__name__: {"PYPI_URL": server.pypi_json_url},
            team_policy_keys.__name__: {"TEAM_POLICY_KEYS": team_policy_trust(server)},
        }),
    }


def team_policy_trust(server: Any) -> dict[str, dict[str, str]]:
    """The key table that trusts FakeCloud's agent-rules key for FakeCloud's origin only."""
    from servonaut.services import team_policy_keys

    return server.agent_rules.trusted_keys(team_policy_keys.api_origin(server.url))


def moto_env(server: Any) -> dict[str, str]:
    """Every AWS service on the local moto endpoint."""
    return {AWS_ENDPOINT_ENV: server.url}


def cloudtrail_env(stub: Any) -> dict[str, str]:
    """CloudTrail on its own stub (moto does not implement ``LookupEvents``)."""
    return {CLOUDTRAIL_ENDPOINT_ENV: stub.url}


def product_reads_hetzner_endpoint_override() -> bool:
    """True once Servonaut passes ``SERVONAUT_HETZNER_API_URL`` to hcloud."""
    from servonaut.services import hetzner_service

    return hasattr(hetzner_service, "HETZNER_API_URL_ENV")


def providers_env(server: Any) -> dict[str, str]:
    """The Hetzner and OVH client libraries on the FakeProviders server.

    OVH service accounts fetch OAuth2 tokens from the fake over plain HTTP.
    Hetzner uses the product's own endpoint switch where it has one, and the
    library default (redirected in the child) otherwise.
    """
    from servonaut.services.hetzner_storage_box_api import STORAGE_BOX_ENDPOINT_ENV

    wanted: dict[str, Any] = {"ovh": server.ovh_url, "ovh_endpoints": server.ovh_endpoint_urls()}
    if not product_reads_hetzner_endpoint_override():
        wanted["hetzner"] = server.hetzner_url
    from servonaut.services.hetzner_robot_api import ROBOT_API_URL_ENV

    return {
        provider_redirects.OAUTH_INSECURE_TRANSPORT_ENV: "1",
        provider_redirects.HETZNER_URL_ENV: server.hetzner_url,
        STORAGE_BOX_ENDPOINT_ENV: server.hetzner_storage_box_url,
        ROBOT_API_URL_ENV: server.robot_url,
        provider_redirects.ENV_REDIRECTS: json.dumps(wanted),
    }


def gcp_env(server: Any, home: Path) -> dict[str, str]:
    """Google Cloud on the FakeProviders server, for a process living in *home*.

    The first two send the token and Compute calls to the fake. The other two
    keep the sign-in library local: no metadata server probe, and the gcloud
    login of the sandbox home only.
    """
    return {
        "SERVONAUT_GCP_API_URL": server.gcp_api_url,
        "SERVONAUT_GCP_TOKEN_URL": server.gcp_token_url,
        "NO_GCE_CHECK": "true",
        "CLOUDSDK_CONFIG": str(home / ".config" / "gcloud"),
    }


def azure_env(server: Any, home: Path) -> dict[str, str]:
    """Azure on the FakeProviders server, for a process living in *home*.

    The first two send the sign-in and management calls to the fake. The others
    keep the sign-in library local: of its sources only the ``az`` command,
    which the sandbox's PATH provides as a fake (or not at all), no
    environment credential, and no CLI settings but the sandbox home's.
    """
    return {
        "SERVONAUT_AZURE_API_URL": server.azure_api_url,
        "SERVONAUT_AZURE_LOGIN_URL": server.azure_login_url,
        "AZURE_TOKEN_CREDENTIALS": "azureclicredential",
        "AZURE_CONFIG_DIR": str(home / ".azure"),
        "AZURE_CLIENT_ID": "",
        "AZURE_CLIENT_SECRET": "",
        "AZURE_TENANT_ID": "",
    }


def contract_env(server: Any) -> dict[str, str]:
    """Register the fake contract provider with *server*'s accounts; {} without any."""
    accounts = [
        {"label": account.label, "token": account.token} for account in server.contract.all()
    ]
    if not accounts:
        return {}
    settings = {"url": server.contract_url, "accounts": accounts}
    return {child_guard.ENV_CONTRACT_PROVIDER: json.dumps(settings)}
