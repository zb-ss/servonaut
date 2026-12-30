"""Google Cloud as a journey's user has it set up: two accounts and their sign-ins.

The servers are those of ``fake_providers.gcp.seed_fleet``. The first account
signs in with the machine's Google login (the gcloud login file of the home,
where ``CLOUDSDK_CONFIG`` points) and lists ``example-shop`` and
``example-lab``; the second, ``lab``, names a key file and lists
``example-tools``. Servers of ``example-shop`` and ``example-tools`` are
reached over SSH through the sandbox bastion, by a connection rule on their
project. The journeys and the QA sandbox share this.

Imported only after the hermetic environment is in place (it imports
``servonaut``).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from e2e.harness import fleet, gcp_keys, remote_fleet
from e2e.harness.fake_providers import gcp

# How the first account is named when the settings give no label.
PRIMARY = gcp.PRIMARY_ACCOUNT
SECOND = gcp.SECOND_ACCOUNT
TITLE = "Google Cloud"
# The users the accounts suggest for SSH; the loopback server accepts both.
PRIMARY_SSH_USER = "deploy"
SECOND_SSH_USER = "ec2-user"
# A home-relative path, as a user would type it.
SECOND_KEY_FILE = "~/keys/lab-reader.json"
# The rows as the fleet table names them; both ``web-1`` share a name.
WEB_1 = f"{PRIMARY}/web-1"
DB_1 = f"{PRIMARY}/db-1"
BUILD_1 = f"{SECOND}/build-1"
NAMES = sorted([WEB_1, WEB_1, DB_1, BUILD_1])


def row_id(instance_id: str) -> str:
    """The fleet's id of the server Google calls *instance_id*."""
    return f"gcp-{instance_id}"


SHOP_WEB_1 = row_id(gcp.SHOP_WEB_1_ID)
SHOP_DB_1 = row_id(gcp.SHOP_DB_1_ID)
LAB_WEB_1 = row_id(gcp.LAB_WEB_1_ID)
TOOLS_BUILD_1 = row_id(gcp.TOOLS_BUILD_1_ID)


def write_machine_login(home: Path, providers: Any, account: str = gcp.PRIMARY_ACCOUNT) -> Path:
    """The gcloud login file of *home*, signing in as *account*."""
    path = home / ".config" / "gcloud" / "application_default_credentials.json"
    return gcp_keys.write_service_account_key(path, account, token_url=providers.gcp_token_url)


def write_key_file(home: Path, providers: Any, account: str = gcp.SECOND_ACCOUNT) -> Path:
    """The key file named by :data:`SECOND_KEY_FILE`, in *home*."""
    path = home / SECOND_KEY_FILE.removeprefix("~/")
    return gcp_keys.write_service_account_key(path, account, token_url=providers.gcp_token_url)


def install_sign_ins(home: Path, providers: Any) -> None:
    """Both sign-ins of :func:`gcp_config`."""
    write_machine_login(home, providers)
    write_key_file(home, providers)


def second_account(**overrides: Any) -> Any:
    from servonaut.config.schema import GCPAccount

    values = dict(
        label=SECOND,
        project_ids=[gcp.TOOLS_PROJECT],
        sign_in="key_file",
        credentials_path=SECOND_KEY_FILE,
        default_username=SECOND_SSH_USER,
    )
    values.update(overrides)
    return GCPAccount(**values)


def gcp_config(**overrides: Any) -> Any:
    """The ``gcp`` block with both accounts, switched on."""
    from servonaut.config.schema import GCPConfig

    values: dict[str, Any] = dict(
        enabled=True,
        project_ids=[gcp.SHOP_PROJECT, gcp.LAB_PROJECT],
        sign_in="machine",
        default_username=PRIMARY_SSH_USER,
        accounts=[second_account()],
    )
    values.update(overrides)
    return GCPConfig(**values)


def connection_rules() -> list[Any]:
    """Send the shop's and the tools project's servers through the bastion."""
    from servonaut.config.schema import ConnectionRule

    return [
        ConnectionRule(
            name=f"servers of {project}",
            match_conditions={"tag:gcp-project": project},
            profile_name=fleet.BASTION_PROFILE,
        )
        for project in (gcp.SHOP_PROJECT, gcp.TOOLS_PROJECT)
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


def install_ssh(world: Any, home: Path) -> None:
    """Route the shop's ``web-1`` to the loopback server and give *home* its key."""
    world.route(gcp.SHOP_WEB_1_PRIVATE_IP)
    world.install_client_key(home, remote_fleet.WEB_1_KEY)
