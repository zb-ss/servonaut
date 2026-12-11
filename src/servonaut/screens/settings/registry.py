"""Ordered catalog of settings panels (groups + search keywords + factory).

Each :class:`PanelSpec` factory LAZILY imports its panel class so importing
this module does not import every panel eagerly — a broken or not-yet-built
panel only fails when the shell actually instantiates it, and the shell wraps
that in a per-panel try/except.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, List

from servonaut.screens.settings.base import SettingsPanel


@dataclass(frozen=True)
class PanelSpec:
    """Static metadata for one settings panel.

    Attributes:
        id: Stable panel id (matches ``SettingsPanel.PANEL_ID`` and nav button
            id suffix ``navbtn_{id}``).
        title: Human-readable nav label / panel header.
        group: Section heading the nav button lives under.
        keywords: Extra search terms (besides the title) the search box matches.
        factory: Zero-arg callable returning the panel class. Imports lazily.
        preview: When True, the nav button gets a "· preview" tag — the feature
            is scaffolded but not yet live (its panel shows a preview banner).
    """

    id: str
    title: str
    group: str
    keywords: List[str] = field(default_factory=list)
    factory: Callable[[], type[SettingsPanel]] = None  # type: ignore[assignment]
    preview: bool = False


def _panel(module: str, cls: str) -> Callable[[], type[SettingsPanel]]:
    """Build a lazy factory importing *cls* from ``settings.panels.{module}``."""
    return lambda: getattr(
        __import__(
            f"servonaut.screens.settings.panels.{module}",
            fromlist=[cls],
        ),
        cls,
    )


# Ordered panel catalog grouped to match the primary navigation IA.
PANELS: List[PanelSpec] = [
    # ---------------------------------------------------------------- General
    PanelSpec(
        id="general",
        title="General",
        group="General",
        keywords=["username", "key", "cache", "ttl", "terminal"],
        factory=_panel("general", "GeneralPanel"),
    ),
    PanelSpec(
        id="appearance",
        title="Appearance",
        group="General",
        keywords=["theme", "colour", "color", "dark", "light", "toml", "contrast", "palette"],
        factory=_panel("appearance", "AppearancePanel"),
    ),
    PanelSpec(
        id="updates",
        title="Updates",
        group="General",
        keywords=[
            "update", "updates", "version", "channel", "release",
            "candidate", "rc", "stable", "postpone", "pipx",
        ],
        factory=_panel("updates", "UpdatesPanel"),
    ),
    PanelSpec(
        id="backups",
        title="Backups",
        group="General",
        keywords=["backups", "local", "restore"],
        factory=_panel("backups", "BackupsPanel"),
    ),
    PanelSpec(
        id="history_paths",
        title="History & paths",
        group="General",
        keywords=["keywords", "command", "history", "chat", "paths", "store"],
        factory=_panel("history_paths", "HistoryPathsPanel"),
    ),
    # ---------------------------------------------------- Access & connections
    PanelSpec(
        id="connections",
        title="Connections",
        group="Access & connections",
        keywords=["profiles", "rules", "bastion", "proxy", "ssh", "port"],
        factory=_panel("connections", "ConnectionsPanel"),
    ),
    PanelSpec(
        id="custom_servers",
        title="Custom servers",
        group="Access & connections",
        keywords=["custom", "servers", "non-aws", "hosts", "provider"],
        factory=_panel("custom_servers", "CustomServersPanel"),
    ),
    PanelSpec(
        id="ssh_keys",
        title="Local SSH keys",
        group="Access & connections",
        keywords=["ssh", "keys", "instance", "default", "key", "pem"],
        factory=_panel("ssh_keys", "SshKeysPanel"),
    ),
    PanelSpec(
        id='vault',
        title="Vault",
        group="Access & connections",
        keywords=["vault", "team", "team vault", "identity", "recovery", "grant", "verification", "ssh agent"],
        factory=_panel("vault", "VaultPanel"),
    ),
    PanelSpec(
        id="bw_ssh",
        title="Bitwarden SSH",
        group="Access & connections",
        keywords=["bitwarden", "ssh", "vault", "collection", "secrets"],
        factory=_panel("bw_ssh", "BwSshPanel"),
    ),
    # --------------------------------------------------------- Monitor & logs
    PanelSpec(
        id="memory",
        title="Memory",
        group="Monitor & logs",
        keywords=["memory", "redaction", "modules", "ttl", "findings", "snapshot"],
        factory=_panel("memory", "MemoryPanel"),
    ),
    PanelSpec(
        id="memory_sync",
        title="Memory Sync",
        group="Monitor & logs",
        keywords=["memory", "sync", "digest", "mercure", "consent", "cloud"],
        factory=_panel("memory_sync", "MemorySyncPanel"),
    ),
    PanelSpec(
        id="log_viewer",
        title="Console logs",
        group="Monitor & logs",
        keywords=["log", "viewer", "console", "paths", "tail", "lines", "scan", "depth"],
        factory=_panel("log_viewer", "LogViewerPanel"),
    ),
    PanelSpec(
        id="scan",
        title="Scan",
        group="Monitor & logs",
        keywords=["scan", "paths", "rules", "keyword", "commands"],
        factory=_panel("scan", "ScanPanel"),
    ),
    PanelSpec(
        id="cloudwatch",
        title="CloudWatch",
        group="Monitor & logs",
        keywords=["cloudwatch", "logs", "region", "events", "log group", "prefix"],
        factory=_panel("cloudwatch", "CloudwatchPanel"),
    ),
    PanelSpec(
        id="cloudtrail",
        title="CloudTrail",
        group="Monitor & logs",
        keywords=["cloudtrail", "region", "events", "lookback", "audit"],
        factory=_panel("cloudtrail", "CloudtrailPanel"),
    ),
    # --------------------------------------------------------- Cloud providers
    PanelSpec(
        id="aws",
        title="AWS",
        group="Cloud providers",
        keywords=["aws", "ec2", "region", "s3", "object", "storage",
                  "control-plane", "role", "arn"],
        factory=_panel("aws", "AwsPanel"),
    ),
    PanelSpec(
        id="ovh",
        title="OVHcloud",
        group="Cloud providers",
        keywords=["ovh", "ovhcloud", "cloud", "vps", "dedicated", "s3", "cost"],
        factory=_panel("ovh", "OvhPanel"),
    ),
    PanelSpec(
        id="hetzner",
        title="Hetzner",
        group="Cloud providers",
        keywords=["hetzner", "cloud", "server", "image", "location", "s3", "cost", "robot", "dedicated"],
        factory=_panel("hetzner", "HetznerPanel"),
    ),
    PanelSpec(
        id="gcp",
        title="Google Cloud",
        group="Cloud providers",
        keywords=["gcp", "google", "compute", "project", "zone", "credentials",
                  "preview"],
        factory=_panel("gcp", "GcpPanel"),
        preview=True,
    ),
    PanelSpec(
        id="azure",
        title="Azure",
        group="Cloud providers",
        keywords=["azure", "vm", "subscription", "resource", "group", "preview"],
        factory=_panel("azure", "AzurePanel"),
        preview=True,
    ),
    # -------------------------------------------------------------------- AI
    PanelSpec(
        id="ai_provider",
        title="AI provider",
        group="AI",
        keywords=["ai", "provider", "openai", "anthropic", "gemini", "ollama",
                  "model", "api key", "temperature"],
        factory=_panel("ai_provider", "AiProviderPanel"),
    ),
    PanelSpec(
        id="ai_chat",
        title="AI chat",
        group="AI",
        keywords=["ai", "chat", "prompt", "tool", "iterations", "guard", "memory"],
        factory=_panel("ai_chat", "AiChatPanel"),
    ),
    PanelSpec(
        id="voice",
        title="Voice input",
        group="AI",
        keywords=["voice", "speech", "microphone", "mic", "dictation", "stt",
                  "whisper", "transcribe", "audio", "tts", "speak", "spoken",
                  "read aloud", "replies", "conversation", "hands-free",
                  "vad", "barge-in", "headphones", "interrupt"],
        factory=_panel("voice", "VoicePanel"),
    ),
    PanelSpec(
        id="mcp",
        title="MCP server",
        group="AI",
        keywords=["mcp", "guard", "allowlist", "blocklist", "audit", "agents"],
        factory=_panel("mcp", "McpPanel"),
    ),
    PanelSpec(
        id="relay",
        title="Relay",
        group="AI",
        keywords=["relay", "mercure", "heartbeat", "listener", "auto-approve"],
        factory=_panel("relay", "RelayPanel"),
    ),
    # -------------------------------------------------------------- Security
    PanelSpec(
        id="ip_ban",
        title="IP ban",
        group="Security",
        keywords=["ip", "ban", "waf", "security", "group", "nacl", "block"],
        factory=_panel("ip_ban", "IpBanPanel"),
    ),
    PanelSpec(
        id="ip_lookup",
        title="IP lookup",
        group="Security",
        keywords=["abuseipdb", "ip", "lookup", "reputation", "geolocation", "abuse"],
        factory=_panel("ip_lookup", "IpLookupPanel"),
    ),
]
