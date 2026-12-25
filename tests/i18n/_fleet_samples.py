"""A small mixed fleet for the checks of the server list, server page and their neighbours.

``VALUES`` holds what comes from outside the app; it is shown as it is in every
language. ``SERVICE_WORDS`` are texts of the services, which stay English for now.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock, Mock, create_autospec

from servonaut.config.schema import AppConfig, ConnectionProfile, ConnectionRule, CustomServer
from servonaut.services.accounts.registry import AccountRegistry
from servonaut.services.command_history import CommandHistoryService
from servonaut.services.connection_service import ConnectionService
from servonaut.services.custom_server_service import CustomServerService
from servonaut.services.keyword_store import KeywordStore
from servonaut.services.log_viewer_service import LogViewerService
from servonaut.services.memory.service import MemoryService
from servonaut.services.redaction_service import RedactionService
from servonaut.services.ssh_service import SSHService
from servonaut.services.team_service import TeamService
from tests.i18n._crawl import QuietApp

STAMP = "2026-01-02T03:04:05+00:00"

AWS_ROW = {
    "id": "i-0123456789abcdef0", "name": "web-1", "type": "t3.micro", "state": "running", "public_ip": "9.9.9.9",
    "private_ip": "10.0.0.2", "region": "us-east-1", "key_name": "key-1", "provider": "AWS",
}
STOPPED_ROW = {**AWS_ROW, "id": "i-0123456789abcdef1", "name": "app-1", "state": "stopped", "public_ip": "8.8.8.8"}
HETZNER_ROW = {
    "id": "7", "name": "cache-1", "type": "cx22", "state": "running", "public_ip": "1.1.1.1", "private_ip": "10.0.0.3",
    "region": "fsn1", "key_name": "key-1", "provider": "Hetzner", "is_hetzner": True,
}
OVH_ROW = {
    "id": "vps-1.example.net", "name": "mail-1", "type": "vps-value", "state": "stopped", "provider_type": "vps",
    "public_ip": "8.8.4.4", "private_ip": "", "region": "GRA", "key_name": "", "provider": "OVH", "is_ovh": True,
}
CUSTOM_ROW = {
    "id": "custom-edge-1", "name": "edge-1", "type": "custom", "state": "unknown", "public_ip": "10.0.0.14",
    "private_ip": "", "region": "", "key_name": "", "provider": "custom", "is_custom": True, "group": "group-1",
    "port": 22, "username": "user-1",
}
TEAM_SERVER = {
    "id": "shared-1", "name": "db-1", "hostname": "10.0.0.13", "username": "user-1", "port": 2222,
    "region": "us-east-1", "status": "active",
}
TEAM = {"id": "team-id-1", "slug": "team-one", "name": "team-1", "role": "owner"}

VALUES = [
    "web-1", "app-1", "cache-1", "mail-1", "edge-1", "db-1", "web-2", "app-2", "team-1", "team-one", "group-1",
    "user-1", "key-1", "us-east-1", "eu-west-1", "fsn1", "GRA", "t3.micro", "cx22", "vps-value",
    "vps-1.example.net", "custom-edge-1", AWS_ROW["id"], STOPPED_ROW["id"], "profile-1", "bastion-1", "note-1",
    "rule-1", "keyword-1", "line-1", "line-2", "/srv/app/app.log", "/srv/app/old.log", "/var/log/app.log",
    "/srv/app/.config", "account-1", "account-2", "vault-1", "item-1", "SHA256:aaaa", "example.net",
    "https://example.net/verify", "CODE-1234", "owner@example.com", "report-1",
    "https://example.invalid/report/1", "finding-1", "detector-1", "rule-2", "uptime",
    # Products and protocols.
    "AWS", "OVH", "Hetzner", "EC2", "SSH", "MCP", "DNS", "Bitwarden", "Servonaut", "Servonaut Vault", "GitHub",
    "Anthropic", "OpenAI", "httpx", "CloudWatch", "CloudTrail", "Hetzner Robot", "Google Cloud", "Azure", "VPS",
    "shared-1",
    # Key names, markup of the icon rows, and the words to type before signing out.
    "Ctrl+O", "[bold]+[/bold]", "[bold]⚙[/bold]", "sign out", "/srv/app", STAMP, STAMP[:19],
    "finding-2", "finding-3", "finding-4", "finding-5", "uptime", "app.log", "· p", "· y", "· v", "· a",
]
# States and kinds that the services answer. A word the app translates somewhere does
# not belong here: it would hide a forgotten translation.
SERVICE_WORDS = ["running", "stopped", "unknown", "vps", "custom", "● running", "● stopped", "○ stopped", "○ unknown"]


def _service(cls: type, **answers: Any) -> Any:
    """A stand-in with the real method signatures; async methods are awaited."""
    service = create_autospec(cls, instance=True)
    for name, answer in answers.items():
        getattr(service, name).return_value = answer
    return service


class Inventory:
    """One provider's listing: fixed rows, or a fetch that never ends or fails."""

    def __init__(self, rows: list[dict], *, cached: list[dict] | None = None, mode: str = "ok") -> None:
        self.rows, self.cached, self.mode = rows, rows if cached is None else cached, mode
        self.last_fetch_error: str | None = None
        self.last_fetch_partial = False
        self.credentials_missing = False
        self.fresh = False

    async def fetch_instances_cached(self, force_refresh: bool = False) -> list[dict]:
        if self.mode == "hold":
            await asyncio.Event().wait()
        if self.mode == "fail":
            raise RuntimeError("note-1")
        if self.mode in ("stale", "partial"):
            self.last_fetch_error = "note-1"
            self.last_fetch_partial = self.mode == "partial"
        return [dict(row) for row in self.rows]

    def get_cached_instances(self) -> list[dict]:
        return [dict(row) for row in self.cached]

    def is_cache_fresh(self) -> bool:
        return self.fresh

    def progress(self) -> None:
        return None


def config() -> AppConfig:
    result = AppConfig()
    result.custom_servers = [CustomServer(name="edge-1", host="10.0.0.14", username="user-1", group="group-1")]
    result.connection_profiles = [ConnectionProfile(name="profile-1", bastion_host="bastion-1", bastion_user="user-1")]
    result.connection_rules = [
        ConnectionRule(name="rule-1", match_conditions={"name_contains": "web"}, profile_name="profile-1"),
    ]
    return result


def team_service(*, fail: bool = False) -> Any:
    service = _service(
        TeamService, list_teams=[TEAM], list_teams_or_raise=[TEAM], list_shared_servers=[TEAM_SERVER],
        check_permission=True, get_team={**TEAM, "members": []},
    )
    if fail:
        service.list_shared_servers.side_effect = RuntimeError("note-1")
    return service


class Host(QuietApp):
    """The app of a signed-in user with a server of each kind."""

    def __init__(self) -> None:
        super().__init__()
        self.config_manager = Mock()
        self.redaction_service = RedactionService()
        self.connection_service = ConnectionService(self.config_manager)
        self.accounts = Mock(spec=AccountRegistry)
        for name in ("accounts", "configured_accounts"):
            getattr(self.accounts, name).return_value = []
        self.accounts.is_multi.return_value = False
        self.accounts.fleet.return_value = None
        self.accounts.unavailable, self.accounts.problems = {}, []
        self.accounts.unavailable_reason.return_value = None
        self.inventories: dict[str, Inventory] = {}
        self.ready: set[str] = {"aws", "hetzner", "ovh"}
        self.start_over()

    def start_over(self) -> None:
        """Forget the notices and put every service back."""
        self.notices: list[str] = []
        self.config_manager.get.return_value = config()
        self.ssh_service = _service(SSHService, build_ssh_command=["true"], get_key_path=None, discover_key=None)
        self.auth_service = Mock()
        self.auth_service.is_authenticated = True
        self.auth_service.has_feature.return_value = True
        self.entitlement_guard = Mock()
        self.team_service = None
        self.team_policy = None
        self.vault_available, self.vault_command_service = False, None
        self.bw_ssh_config_service = self.bw_ssh_keys = self.vault_lease_cache = None
        self.findings_service = self.memory_service = self.relay_manager = None
        self.cache_service = SimpleNamespace(is_fresh=lambda: True, get_age=lambda: None, load_any=lambda: [])
        self.custom_server_service = _service(CustomServerService, list_as_instances=[dict(CUSTOM_ROW)])
        self.keyword_store = _service(
            KeywordStore, get_results=[],
        )
        match = {"server_id": "web-1", "source": "/srv/app/.config", "content": "keyword-1"}
        self.keyword_store.search.side_effect = lambda query: [match] if "keyword" in query else []
        self.command_history = _service(
            CommandHistoryService, get_global_history=["uptime"], get_saved_commands=[],
        )
        self.log_viewer_service = _service(
            LogViewerService, probe_log_paths=["/srv/app/app.log"], scan_log_directories=["/srv/app/old.log"],
            classify_log_file="rotated", get_custom_paths=["/var/log/app.log", "dir:/srv/app"],
            get_tail_command="true", get_read_command="true", add_custom_directory=["/srv/app/app.log"],
        )
        self.log_viewer_service.resolve_connection = AsyncMock(
            return_value={"host": "9.9.9.9", "username": "user-1", "key_path": None, "proxy_args": [], "port": None},
        )
        self.terminal_service = MagicMock(last_error=None)

    def provider_inventory(self, provider: str) -> Any:
        return self.inventories.get(provider)

    def provider_available(self, provider: str) -> bool:
        return provider in self.ready


def memory_service() -> Any:
    service = _service(MemoryService, is_memory_disabled=False, get_all_modules={}, list_all=[])
    service._store = MagicMock()
    return service
