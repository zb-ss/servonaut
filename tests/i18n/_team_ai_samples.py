"""One small team and a few saved chats for the checks of the team and AI screens.

``VALUES`` holds what comes from outside the app; it is shown as it is in every
language. ``SERVICE_WORDS`` are texts of the services, which stay English for now.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, Mock, create_autospec

from servonaut.config.schema import AppConfig, ConnectionProfile, ConnectionRule, CustomServer, ScanRule
from servonaut.services.accounts.registry import AccountRegistry
from servonaut.services.ai_analysis_service import AIAnalysisService
from servonaut.services.ai_conversations import AIConversationsClient, ConversationSummary
from servonaut.services.ai_quota import AIQuota
from servonaut.services.chat_service import ChatService
from servonaut.services.connection_service import ConnectionService
from servonaut.services.log_viewer_service import LogViewerService
from servonaut.services.redaction_service import RedactionService
from servonaut.services.ssh_service import SSHService
from servonaut.services.team_config_subset import build_shareable_subset
from servonaut.services.team_rules_view import TITLE, agent_rules_lines, agent_rules_view
from servonaut.services.team_service import FAILED, SHARED, ShareResult, TeamService
from tests.i18n._crawl import QuietApp

STAMP = "2026-01-02T03:04:05+00:00"
OWNED = {
    "id": "i-0123456789abcdef0", "name": "web-1", "type": "t3.micro", "state": "running", "public_ip": "9.9.9.9",
    "private_ip": "10.0.0.2", "region": "us-east-1", "key_name": "key-1", "provider": "AWS",
}
FLEET = [
    OWNED,
    {**OWNED, "id": "i-0123456789abcdef1", "name": "db-1", "public_ip": "1.1.1.1", "private_ip": ""},
    {**OWNED, "id": "i-0123456789abcdef2", "name": "batch-1", "public_ip": "", "private_ip": ""},
]
TEAMS = [
    {"id": "team-id-1", "slug": "team-one", "name": "team-1", "role": "owner", "member_count": 4, "server_count": 2},
    {"id": "team-id-2", "slug": "team-two", "name": "team-2", "role": "member", "member_count": 1, "server_count": 0},
]


def _member(number: int, role: str, **more: Any) -> dict:
    person = f"user-{number}"
    return {
        "id": f"member-{number}", "invitation_email": f"{person}@example.net", "role": role, "is_accepted": True,
        "user": {"id": number, "name": person, "email": f"{person}@example.net"}, **more,
    }


MEMBERS = [
    _member(1, "owner"),
    _member(2, "admin"),
    _member(3, "member", user=None, is_accepted=False, invitation_expires_at="2099-01-01T00:00:00+00:00",
            accept_url="https://example.net/invite/code-1"),
    _member(4, "viewer", user=None, is_accepted=False, invitation_expires_at="2020-01-01T00:00:00+00:00"),
]
SHARED_SERVERS = [
    {"id": "shared-1", "name": "web-1", "hostname": "9.9.9.9", "instance_id": OWNED["id"], "username": "user-1",
     "port": 2222, "region": "us-east-1", "status": "active"},
    {"id": "shared-2", "name": "app-1", "hostname": "8.8.4.4", "username": None, "status": "active",
     "credential_binding": {"source": "servonaut_vault", "key_name": "key-1"}},
    {"id": "shared-3", "name": "app-2", "hostname": "10.0.0.13", "ssh_ca": {"enrolled": True}},
]

VALUES = [
    "team-1", "team-2", "user-1", "user-2", "user-3", "user-4", "example.net", "https://example.net/invite/code-1",
    "web-1", "db-1", "app-1", "app-2", "us-east-1", "profile-1", "note-1", "chat-1", "chat-2", "chat-3", "model-1",
    # Products.
    "OpenAI", "Anthropic", "Gemini", "openai", "AWS", "OVH", "Hetzner", "CloudWatch", "CloudTrail", "SSH CA",
    # The word to type before a change, the same in every language.
    "REMOVE",
]
# Texts of the services, which stay English for now.
SERVICE_WORDS = [
    TITLE,
    *agent_rules_lines(agent_rules_view("team-one", None, SHARED_SERVERS, "owner")),
]


def _service(cls: type, **answers: Any) -> Any:
    """A stand-in with the real method signatures; async methods are awaited."""
    service = create_autospec(cls, instance=True)
    for name, answer in answers.items():
        getattr(service, name).return_value = answer
    return service


def _config() -> AppConfig:
    config = AppConfig()
    config.custom_servers = [
        CustomServer(name="edge-1", host="10.0.0.14", username="user-1"),
        CustomServer(name="app-2", host="10.0.0.13", username="user-1"),
    ]
    config.connection_profiles = [ConnectionProfile(name="profile-1", bastion_host="bastion-1", bastion_user="user-1")]
    config.connection_rules = [
        ConnectionRule(name="rule-1", match_conditions={"name_contains": "web"}, profile_name="profile-1"),
    ]
    config.scan_rules = [ScanRule(name="rule-1", match_conditions={"name_contains": "web"}, scan_paths=["/srv"])]
    config.ai_provider.provider, config.ai_provider.openai_api_key = "openai", "$EXAMPLE_KEY"
    config.ai_provider.model = "model-1"
    return config


def _teams() -> Any:
    team = {**TEAMS[0], "members": MEMBERS, "max_seats": 5}
    others = _config()
    others.custom_servers = [CustomServer(name="web-2", host="10.0.0.15", username="user-1")]
    others.connection_profiles = []
    pushed, _summary = build_shareable_subset(others, custom_servers=["web-2"])
    configs = [
        {"id": "config-1", "version": 2, "description": "note-1", "pushed_by": 2, "created_at": STAMP},
        {"id": "config-2", "version": 1, "description": None, "pushed_by": None, "created_at": STAMP},
    ]
    service = _service(
        TeamService, list_teams=TEAMS, list_teams_or_raise=TEAMS, get_team=team, list_shared_servers=SHARED_SERVERS,
        list_team_configs=configs, get_latest_team_config={**configs[0], "config_data": pushed},
        create_team={**TEAMS[0], "slug": "team-three", "name": "team-3"}, invite_member={"email_sent": True},
        resend_invite={"email_sent": False, "accept_url": "https://example.net/invite/code-1"}, remove_member={},
        update_role={}, push_server={"id": "shared-4"}, push_team_config={"version": 3}, remove_shared_server={},
        check_permission=True,
    )

    async def push_servers(_slug: str, payloads: list, *, on_progress: Any = None, **_options: Any) -> list:
        results = []
        for number, payload in enumerate(payloads, start=1):
            failed = number > 1
            results.append(ShareResult(payload, FAILED if failed else SHARED, error="note-1" if failed else ""))
            if on_progress is not None:
                on_progress(number, len(payloads), results[-1])
        return results

    service.push_servers.side_effect = push_servers
    return service


def _chats() -> list[ConversationSummary]:
    states = ("active", "archived", "deleted")
    return [
        ConversationSummary(f"chat-{number}", f"chat-{number}", state, STAMP, STAMP, number, "model-1" if number > 1 else "")
        for number, state in enumerate(states, start=1)
    ]


def _sessions() -> list[dict]:
    base = {"updated_at": STAMP, "created_at": STAMP, "message_count": 2}
    return [
        {**base, "id": "chat-1", "title": "chat-1", "last_provider": "openai", "remote_conversation_id": None},
        {**base, "id": "chat-2", "title": "", "last_provider": None, "remote_conversation_id": "chat-2"},
    ]


class Host(QuietApp):
    """The app of an owner of one team, with a few saved chats."""

    def __init__(self) -> None:
        super().__init__()
        self.config_manager = Mock()
        self.accounts = Mock(spec=AccountRegistry)
        self.accounts.accounts.return_value = self.accounts.configured_accounts.return_value = []
        self.accounts.is_multi.return_value = False
        self.connection_service = ConnectionService(self.config_manager)
        self.redaction_service = RedactionService()
        self.ssh_service = _service(SSHService, build_ssh_command=["true"])
        self.cache_service = SimpleNamespace(is_fresh=lambda: True, get_age=lambda: None, load_any=lambda: [])
        self.start_over()

    def start_over(self) -> None:
        """Forget the notices and what a page has changed."""
        self.notices = []
        self.config_manager.get.return_value = _config()
        self.auth_service = Mock()
        self.auth_service.is_authenticated, self.auth_service.has_feature.return_value = True, True
        self.auth_service.ai_quota = AIQuota(tokens_used=40_000, tokens_limit=100_000, resets_at=STAMP)
        self.entitlement_guard = Mock()
        self.team_service = _teams()
        self.team_policy = None
        self.vault_available, self.vault_command_service = False, None
        self.instances = [dict(row) for row in FLEET]
        self.ai_conversations_client = _service(
            AIConversationsClient, list=_chats(), delete=None, patch=None, export_md="/srv/app/chat-1.md",
        )
        self.chat_service = _service(ChatService, list_sessions=_sessions(), delete_session=True)
        self.ai_analysis_service = _service(
            AIAnalysisService, estimate_tokens=60_000, chunk_text=["line-1", "line-2"], is_available=True,
            analyze_text={
                "content": "answer-1", "tokens_used": 1200, "input_tokens": 1000, "output_tokens": 200, "estimated_cost": 0.01, "model": "model-1",
                "provider": "openai", "chunks": 2,
            },
        )
        self.log_viewer_service = _service(
            LogViewerService, probe_log_paths=["/srv/app/app.log"], scan_log_directories=["/srv/app/old.log"],
            classify_log_file="text", get_tail_command="true", get_read_command="true",
        )
        self.log_viewer_service.resolve_connection = AsyncMock(
            return_value={"host": "9.9.9.9", "username": "user-1", "key_path": None, "proxy_args": [], "port": None},
        )
