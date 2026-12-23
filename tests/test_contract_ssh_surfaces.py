"""Every SSH surface honours a contract provider's connection hints.

The other providers' rows are pinned to the values each surface gave before
hints existed.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any, Optional

import pytest

import servonaut.screens.db_scan_roots as db_scan_roots
import servonaut.utils.ssh_utils as ssh_utils
import servonaut.widgets.remote_tree as remote_tree
from servonaut.config.schema import AppConfig, ConnectionProfile, ConnectionRule
from servonaut.screens.console import ConsoleScreen
from servonaut.screens.log_picker import BrowseRemoteScreen
from servonaut.services.connection_service import ConnectionService
from servonaut.services.log_viewer_service import LogViewerService
from servonaut.services.memory.service import MemoryService
from servonaut.services.memory.store import MemoryStore
from servonaut.services.remote_session import RemoteSession, resolve_login_username
from servonaut.services.scan_service import ScanService
from servonaut.services.transfer_commands import transfer_options

from .contract_fakes import registered_fake  # noqa: F401

DEFAULT_USER = "fallback"

ROWS = {
    "ec2": {
        "id": "i-0abc", "name": "web-1", "public_ip": "9.9.9.9",
        "private_ip": "10.0.0.1", "key_name": "",
    },
    "ovh": {
        "id": "vps-1", "name": "web-1", "provider": "ovh", "is_ovh": True,
        "provider_type": "vps", "public_ip": "9.9.9.9", "key_name": "",
    },
    "hetzner": {
        "id": "hetzner-5", "name": "web-1", "provider": "hetzner", "is_hetzner": True,
        "public_ip": "9.9.9.9", "username": "root", "ssh_key": "/keys/project",
        "key_name": "",
    },
    "robot": {
        "id": "hetzner-robot-7", "name": "web-1", "provider": "hetzner-robot",
        "is_hetzner_robot": True, "public_ip": "9.9.9.9", "username": "root",
        "ssh_key": "/keys/project", "key_name": "",
    },
    "custom": {
        "id": "custom-web-1", "name": "web-1", "provider": "Example Host",
        "is_custom": True, "public_ip": "9.9.9.9", "username": "operator",
        "port": 2200, "ssh_key": "/keys/own", "key_name": "",
    },
    "shared": {
        "id": "shared-1", "name": "web-1", "provider": "Team Ops", "is_shared": True,
        "public_ip": "9.9.9.9", "username": "teamuser", "port": 2201, "key_name": "",
    },
}

CONTRACT_ROW = {
    "id": "examplecloud-202", "native_id": "202", "name": "web-1",
    "provider": "examplecloud", "public_ip": None, "private_ip": None,
    "hostname": "web-1.lab.example", "username": "deploy", "port": 2222,
    "key_name": "",
}


class Keys:
    def __init__(self, config_manager: Any) -> None:
        self._config_manager = config_manager
        self.built: dict = {}

    def get_key_path(self, instance_id, account_default=None):
        return account_default or f"/keys/{instance_id}"

    def discover_key(self, key_name):
        return None

    def build_ssh_command(self, **kwargs):
        self.built = kwargs
        return ["ssh", "-V"]


class Env:
    """The real services a surface is given, with or without a connection rule."""

    def __init__(self, rule_user: Optional[str] = None) -> None:
        config = AppConfig()
        config.default_username = DEFAULT_USER
        if rule_user:
            config.connection_profiles = [
                ConnectionProfile(name="ops", username=rule_user),
            ]
            config.connection_rules = [ConnectionRule(
                name="all", match_conditions={"name_contains": "web"}, profile_name="ops",
            )]
        self.config_manager = SimpleNamespace(get=lambda: config)
        self.connections = ConnectionService.for_config(config)
        self.ssh = Keys(self.config_manager)
        self.app = SimpleNamespace(
            config_manager=self.config_manager, connection_service=self.connections,
            ssh_service=self.ssh, demo_mode=False, instances=[],
        )


# Each surface answers with what it would connect with: (host, user, port, key).


async def console(env: Env, row: dict, _patch, _tmp) -> tuple:
    screen = SimpleNamespace(app=env.app, _connection=None, _connection_instance=lambda: row)
    ConsoleScreen._prepare_connection(screen)
    return screen._host, screen._username, screen._port, screen._key_path


async def files_copy(env: Env, row: dict, _patch, _tmp) -> tuple:
    options = transfer_options(env.app, row).options
    return options["host"], options["username"], options["port"], options["key_path"]


def _tree(**kwargs: Any) -> None:
    raise _Tree(**kwargs)


def _session(env: Env, row: dict, username: str) -> tuple:
    session = RemoteSession(
        instance=row, ssh_service=env.ssh, connection_service=env.connections,
        username=username, app_getter=lambda: env.app,
    )
    return session.host, session.username, session.port, session.key_path


async def files_session(env: Env, row: dict, _patch, _tmp) -> tuple:
    return _session(env, row, resolve_login_username(env.app, row))


class _Tree(Exception):
    """Carries what a screen handed to the remote tree."""

    def __init__(self, **kwargs: Any) -> None:
        super().__init__()
        self.kwargs = kwargs


async def log_picker(env: Env, row: dict, patch, _tmp) -> tuple:
    patch.setattr(remote_tree, "RemoteTree", _tree)
    screen = SimpleNamespace(app=env.app, _instance=row)
    with pytest.raises(_Tree) as built:
        await BrowseRemoteScreen.on_mount(screen)
    return _session(env, row, built.value.kwargs["username"])


async def db_roots(env: Env, row: dict, patch, _tmp) -> tuple:
    patch.setattr(db_scan_roots, "RemoteTree", _tree)
    screen = SimpleNamespace(app=env.app, _instance=row)
    with pytest.raises(_Tree) as built:
        db_scan_roots.DbScanRootsScreen._build_tree(screen)
    return _session(env, row, built.value.kwargs["username"])


async def log_viewer(env: Env, row: dict, _patch, _tmp) -> tuple:
    conn = LogViewerService(env.config_manager)._resolve_connection(
        row, env.ssh, env.connections,
    )
    return conn["host"], conn["username"], conn["port"], conn["key_path"]


async def keyword_scan(env: Env, row: dict, _patch, _tmp) -> tuple:
    target = ScanService(env.config_manager)._resolve_target(row, env.ssh, env.connections)
    return target.host, target.username, target.port, target.key_path


async def memory_probe(env: Env, row: dict, patch, tmp_path) -> tuple:
    async def run(*_args, **_kwargs):
        return b"", b""

    patch.setattr(ssh_utils, "run_ssh_subprocess", run)
    service = MemoryService(
        store=MemoryStore(tmp_path), ssh_service=env.ssh,
        connection_service=env.connections,
    )
    runner = service._make_ssh_runner(row, connection_rows=([], None))
    await runner("uptime")
    built = env.ssh.built
    return built["host"], built["username"], built["port"], built["key_path"]


SURFACES = (
    console, files_copy, files_session, log_picker, db_roots, log_viewer,
    keyword_scan, memory_probe,
)

_PUBLIC = "9.9.9.9"


def _plain(row_id: str, port: Optional[int] = None, user: str = DEFAULT_USER) -> tuple:
    return _PUBLIC, user, port, f"/keys/{row_id}"


# What each surface connects with today, without a connection rule. A
# surface missing from a row's overrides gives the row's usual answer.
TODAY = {
    "ec2": (_plain("i-0abc"), {}),
    # The memory probe takes OVH's login from the OVH account's defaults.
    "ovh": (_plain("vps-1"), {"memory_probe": _plain("vps-1", user="ubuntu")}),
    "hetzner": (_plain("hetzner-5"), {}),
    "robot": (_plain("hetzner-robot-7"), {}),
    "custom": ((_PUBLIC, "operator", 2200, "/keys/own"), {}),
    "shared": (_plain("shared-1", 2201, "teamuser"), {}),
}


@pytest.mark.asyncio
@pytest.mark.parametrize("surface", SURFACES, ids=lambda s: s.__name__)
@pytest.mark.parametrize("kind", ROWS)
async def test_other_providers_connect_as_before(
    kind, surface, monkeypatch, tmp_path, registered_fake,  # noqa: F811
) -> None:
    usual, overrides = TODAY[kind]
    got = await surface(Env(), dict(ROWS[kind]), monkeypatch, tmp_path)
    assert got == overrides.get(surface.__name__, usual)


# The same with a connection rule that names a username. A custom server
# keeps its own login, so its answers are those above.
_RULED_SHARED = _plain("shared-1", 2201, "teamuser")
TODAY_RULED = {
    "ec2": (_plain("i-0abc", user="ruled"), {}),
    "ovh": (
        _plain("vps-1", user="ruled"),
        {"memory_probe": _plain("vps-1", user="ubuntu")},
    ),
    "hetzner": (_plain("hetzner-5", user="ruled"), {}),
    "robot": (_plain("hetzner-robot-7", user="ruled"), {}),
    "shared": (
        _plain("shared-1", 2201, "ruled"),
        {"log_viewer": _RULED_SHARED, "memory_probe": _RULED_SHARED},
    ),
}


@pytest.mark.asyncio
@pytest.mark.parametrize("surface", SURFACES, ids=lambda s: s.__name__)
@pytest.mark.parametrize("kind", ROWS)
async def test_other_providers_connect_as_before_under_a_rule(
    kind, surface, monkeypatch, tmp_path, registered_fake,  # noqa: F811
) -> None:
    usual, overrides = TODAY_RULED.get(kind) or TODAY[kind]
    got = await surface(Env("ruled"), dict(ROWS[kind]), monkeypatch, tmp_path)
    assert got == overrides.get(surface.__name__, usual)


@pytest.mark.asyncio
@pytest.mark.parametrize("surface", SURFACES, ids=lambda s: s.__name__)
async def test_hints_supply_host_user_and_port(
    surface, monkeypatch, tmp_path, registered_fake,  # noqa: F811
) -> None:
    got = await surface(Env(), dict(CONTRACT_ROW), monkeypatch, tmp_path)
    assert got == ("web-1.lab.example", "deploy", 2222, "/keys/examplecloud-202")


@pytest.mark.asyncio
@pytest.mark.parametrize("surface", SURFACES, ids=lambda s: s.__name__)
async def test_a_connection_rule_username_wins(
    surface, monkeypatch, tmp_path, registered_fake,  # noqa: F811
) -> None:
    got = await surface(Env("ruled"), dict(CONTRACT_ROW), monkeypatch, tmp_path)
    assert got == ("web-1.lab.example", "ruled", 2222, "/keys/examplecloud-202")
