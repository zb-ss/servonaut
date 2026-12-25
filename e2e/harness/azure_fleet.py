"""Azure as a journey's user has it set up: two accounts and their sign-ins.

The servers are those of ``fake_providers.azure.seed_fleet``. The first account
signs in with the machine's Azure login (the fake ``az``, see
:func:`install_az`) and lists ``shop`` and ``lab``; the second, ``ops``, is an
app registration in another directory and lists ``tools``. Servers of ``shop``
and ``tools`` are reached over SSH through the sandbox bastion, by a connection
rule on their subscription. The journeys and the QA sandbox share this.

Imported only after the hermetic environment is in place (it imports
``servonaut``).
"""

from __future__ import annotations

from typing import Any

from e2e.harness import fleet, remote_fleet
from e2e.harness.bootstrap import HARNESS_DIR
from e2e.harness.fake_providers import azure

# How the first account is named when the settings give no label.
PRIMARY = azure.PRIMARY_LOGIN
SECOND = azure.SECOND_APP
TITLE = "Azure"
# The users the accounts suggest for SSH; the loopback server accepts both.
PRIMARY_SSH_USER = "deploy"
SECOND_SSH_USER = "ec2-user"
# The rows as the fleet table names them; both ``web-1`` share a name.
WEB_1 = f"{PRIMARY}/web-1"
DB_1 = f"{PRIMARY}/db-1"
BATCH_1 = f"{PRIMARY}/batch-1"
BUILD_1 = f"{SECOND}/build-1"
NAMES = sorted([WEB_1, WEB_1, DB_1, BATCH_1, BUILD_1])


def row_id(vm_id: str) -> str:
    """The fleet's id of the server whose Azure ``vmId`` is *vm_id*."""
    return f"azure-{vm_id.lower()}"


SHOP_WEB_1 = row_id(azure.SHOP_WEB_1_ID)
SHOP_DB_1 = row_id(azure.SHOP_DB_1_ID)
SHOP_BATCH_1 = row_id(azure.SHOP_BATCH_1_ID)
LAB_WEB_1 = row_id(azure.LAB_WEB_1_ID)
TOOLS_BUILD_1 = row_id(azure.TOOLS_BUILD_1_ID)


def install_az(shims: Any) -> None:
    """Put the fake ``az`` on the PATH of *shims*; it is the machine's login."""
    shims.install("az", HARNESS_DIR / "azure_cli_shim.py")


def second_account(**overrides: Any) -> Any:
    from servonaut.config.schema import AzureAccount

    values = dict(
        label=SECOND,
        subscription_ids=[azure.TOOLS_SUBSCRIPTION],
        sign_in="client_secret",
        tenant_id=azure.SECOND_TENANT,
        client_id=azure.SECOND_CLIENT_ID,
        client_secret=azure.secret_for(SECOND),
        default_username=SECOND_SSH_USER,
    )
    values.update(overrides)
    return AzureAccount(**values)


def azure_config(**overrides: Any) -> Any:
    """The ``azure`` block with both accounts, switched on."""
    from servonaut.config.schema import AzureConfig

    values: dict[str, Any] = dict(
        enabled=True,
        subscription_ids=[azure.SHOP_SUBSCRIPTION, azure.LAB_SUBSCRIPTION],
        sign_in="machine",
        tenant_id=azure.PRIMARY_TENANT,
        default_username=PRIMARY_SSH_USER,
        accounts=[second_account()],
    )
    values.update(overrides)
    return AzureConfig(**values)


def connection_rules() -> list[Any]:
    """Send the shop's and the tools subscription's servers through the bastion."""
    from servonaut.config.schema import ConnectionRule

    return [
        ConnectionRule(
            name=f"servers of {name}",
            match_conditions={"tag:azure-subscription": subscription},
            profile_name=fleet.BASTION_PROFILE,
        )
        for name, subscription in (
            ("shop", azure.SHOP_SUBSCRIPTION), ("tools", azure.TOOLS_SUBSCRIPTION),
        )
    ]


def instance_keys() -> dict[str, str]:
    """The SSH key of the servers a journey or a QA walk connects to."""
    return {SHOP_WEB_1: remote_fleet.WEB_1_KEY_PATH}


def ssh_config() -> dict[str, Any]:
    """The config fields that make :data:`SHOP_WEB_1` reachable over SSH."""
    settings = remote_fleet.bastion_config()
    settings["connection_rules"] = [*settings["connection_rules"], *connection_rules()]
    settings["instance_keys"] = instance_keys()
    return settings


def install_ssh(world: Any, home: Any) -> None:
    """Route the shop's ``web-1`` to the loopback server and give *home* its key."""
    world.route(azure.SHOP_WEB_1_PRIVATE_IP)
    world.install_client_key(home, remote_fleet.WEB_1_KEY)
