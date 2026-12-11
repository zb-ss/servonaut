"""Neutral Robot accounts, including a number/name collision with Cloud."""

from __future__ import annotations

from e2e.harness import fleet
from e2e.harness.fake_providers.hetzner_robot import SeedRobotServer, login_for
from servonaut.config.schema import HetznerRobotAccount, HetznerRobotConfig, MCPConfig


PRIMARY = "hetzner-robot"
STAGING = "robot-lab"
EMPTY = "robot-empty"
BAD_LOGIN = "robot-unavailable"
SHARED_NUMBER = fleet.HZ_WEB_1.server_id
HARDWARE_ONLY = 4310011
UNSUPPORTED = 4310012
STAGED_NUMBER = 4310021


def robot_account(seed, label: str, **settings) -> HetznerRobotAccount:
    login = login_for(label)
    seed.data_dir.mkdir(parents=True, exist_ok=True)
    filename = f"fixture-{label}.pw"
    path = seed.data_dir / filename
    path.write_text(login.password, encoding="ascii")
    path.chmod(0o600)
    return HetznerRobotAccount(
        label=label, username=login.username, password=f"file:~/.servonaut/{filename}", **settings,
    )


def seed_robot_settings(
    seed, providers, *, multi: bool, failure_accounts: bool = False,
    primary_settings: dict | None = None, staging_settings: dict | None = None,
) -> HetznerRobotConfig:
    """Add only Robot fixtures so callers can keep their other seeded settings."""
    primary = providers.robot_accounts.add(PRIMARY)
    primary.seed_servers([
        SeedRobotServer(SHARED_NUMBER, "web-1", "192.0.2.151", operating_status="off"),
        SeedRobotServer(HARDWARE_ONLY, "edge-1", "192.0.2.152", methods=("hw", "man")),
        SeedRobotServer(UNSUPPORTED, "store-1", "192.0.2.153", methods=()),
    ])
    main = robot_account(seed, PRIMARY, **(primary_settings or {}))
    extras = []
    if multi:
        staging = providers.robot_accounts.add(STAGING)
        staging.seed_servers([SeedRobotServer(STAGED_NUMBER, "web-1", "192.0.2.154")])
        extras.append(robot_account(seed, STAGING, **(staging_settings or {})))
    if failure_accounts:
        providers.robot_accounts.add(EMPTY)
        extras.extend((robot_account(seed, EMPTY), robot_account(seed, BAD_LOGIN)))
    return HetznerRobotConfig(
        enabled=True, label=main.label, username=main.username, password=main.password,
        default_local_ssh_key=main.default_local_ssh_key, default_username=main.default_username,
        accounts=extras,
    )


def seed_robot_projects(
    seed, providers, *, guard_level: str = "readonly", cloud: bool = True,
    primary_settings: dict | None = None, staging_settings: dict | None = None,
):
    if cloud:
        fleet.seed_provider_fleet(providers, ovh=False)
        providers.hetzner.seed_servers([fleet.HZ_WEB_1])
    robot = seed_robot_settings(
        seed, providers, multi=True, failure_accounts=True,
        primary_settings=primary_settings, staging_settings=staging_settings,
    )
    return seed.config(
        hetzner=seed.hetzner_config() if cloud else seed.hetzner_config(enabled=False),
        hetzner_robot=robot,
        mcp=MCPConfig(guard_level=guard_level),
    )
