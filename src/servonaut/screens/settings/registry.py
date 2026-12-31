"""Ordered catalog of settings panels (groups + search keywords + factory).

Each :class:`PanelSpec` factory LAZILY imports its panel class so importing
this module does not import every panel eagerly — a broken or not-yet-built
panel only fails when the shell actually instantiates it, and the shell wraps
that in a per-panel try/except.
"""

from __future__ import annotations

import functools
import logging
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Callable, Iterable, List, Optional

from servonaut.i18n import tr, trc
from servonaut.screens.settings.base import SettingsPanel

if TYPE_CHECKING:
    from servonaut.connectors.registration import Installed

logger = logging.getLogger(__name__)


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
        connector: For the page of an added connector, the entry it shows.
    """

    id: str
    title: str
    group: str
    keywords: List[str] = field(default_factory=list)
    factory: Callable[[], type[SettingsPanel]] = None  # type: ignore[assignment]
    preview: bool = False
    connector: Optional["Installed"] = None


def _panel(module: str, cls: str) -> Callable[[], type[SettingsPanel]]:
    """Build a lazy factory importing *cls* from ``settings.panels.{module}``."""
    return lambda: getattr(
        __import__(
            f"servonaut.screens.settings.panels.{module}",
            fromlist=[cls],
        ),
        cls,
    )


def _words(text: str) -> List[str]:
    """The search words of one panel, written as one comma-separated message."""
    return [word.strip() for word in text.split(",")]


# Ordered panel catalog grouped to match the primary navigation IA.
# The "search words" are what people may type to find a page. A translation adds
# its own words and keeps the ids and English terms (waf, s3, pipx, theme …).
PANELS: List[PanelSpec] = [
    # ---------------------------------------------------------------- General
    PanelSpec(
        id="general",
        title=tr("General"),
        group=tr("General"),
        keywords=_words(trc("search words", "username, key, cache, ttl, terminal")),
        factory=_panel("general", "GeneralPanel"),
    ),
    PanelSpec(
        id="appearance",
        title=tr("Appearance"),
        group=tr("General"),
        keywords=_words(trc("search words", "theme, colour, color, dark, light, toml, contrast, palette")),
        factory=_panel("appearance", "AppearancePanel"),
    ),
    PanelSpec(
        id="updates",
        title=tr("Updates"),
        group=tr("General"),
        keywords=_words(trc(
            "search words",
            "update, updates, version, channel, release, candidate, rc, stable, postpone, "
            "pipx"
        )),
        factory=_panel("updates", "UpdatesPanel"),
    ),
    PanelSpec(
        id="backups",
        title=tr("Backups"),
        group=tr("General"),
        keywords=_words(trc("search words", "backups, local, restore")),
        factory=_panel("backups", "BackupsPanel"),
    ),
    PanelSpec(
        id="history_paths",
        title=tr("History & paths"),
        group=tr("General"),
        keywords=_words(trc("search words", "keywords, command, history, chat, paths, store")),
        factory=_panel("history_paths", "HistoryPathsPanel"),
    ),
    # ---------------------------------------------------- Access & connections
    PanelSpec(
        id="connections",
        title=tr("Connections"),
        group=tr("Access & connections"),
        keywords=_words(trc("search words", "profiles, rules, bastion, proxy, ssh, port")),
        factory=_panel("connections", "ConnectionsPanel"),
    ),
    PanelSpec(
        id="custom_servers",
        title=tr("Custom servers"),
        group=tr("Access & connections"),
        keywords=_words(trc("search words", "custom, servers, non-aws, hosts, provider")),
        factory=_panel("custom_servers", "CustomServersPanel"),
    ),
    PanelSpec(
        id="ssh_keys",
        title=tr("Local SSH keys"),
        group=tr("Access & connections"),
        keywords=_words(trc("search words", "ssh, keys, instance, default, key, pem")),
        factory=_panel("ssh_keys", "SshKeysPanel"),
    ),
    PanelSpec(
        id='vault',
        title=tr("Vault"),
        group=tr("Access & connections"),
        keywords=_words(trc(
            "search words",
            "vault, team, team vault, identity, recovery, grant, verification, ssh agent"
        )),
        factory=_panel("vault", "VaultPanel"),
    ),
    PanelSpec(
        id="bw_ssh",
        title=tr("Bitwarden SSH"),
        group=tr("Access & connections"),
        keywords=_words(trc("search words", "bitwarden, ssh, vault, collection, secrets")),
        factory=_panel("bw_ssh", "BwSshPanel"),
    ),
    # --------------------------------------------------------- Monitor & logs
    PanelSpec(
        id="memory",
        title=tr("Memory"),
        group=tr("Monitor & logs"),
        keywords=_words(trc("search words", "memory, redaction, modules, ttl, findings, snapshot")),
        factory=_panel("memory", "MemoryPanel"),
    ),
    PanelSpec(
        id="memory_sync",
        title=tr("Memory Sync"),
        group=tr("Monitor & logs"),
        keywords=_words(trc("search words", "memory, sync, digest, mercure, consent, cloud")),
        factory=_panel("memory_sync", "MemorySyncPanel"),
    ),
    PanelSpec(
        id="log_viewer",
        title=tr("Console logs"),
        group=tr("Monitor & logs"),
        keywords=_words(trc("search words", "log, viewer, console, paths, tail, lines, scan, depth")),
        factory=_panel("log_viewer", "LogViewerPanel"),
    ),
    PanelSpec(
        id="scan",
        title=tr("Scan"),
        group=tr("Monitor & logs"),
        keywords=_words(trc("search words", "scan, paths, rules, keyword, commands")),
        factory=_panel("scan", "ScanPanel"),
    ),
    PanelSpec(
        id="cloudwatch",
        title="CloudWatch",  # not-ui: a product name
        group=tr("Monitor & logs"),
        keywords=_words(trc("search words", "cloudwatch, logs, region, events, log group, prefix")),
        factory=_panel("cloudwatch", "CloudwatchPanel"),
    ),
    PanelSpec(
        id="cloudtrail",
        title="CloudTrail",  # not-ui: a product name
        group=tr("Monitor & logs"),
        keywords=_words(trc("search words", "cloudtrail, region, events, lookback, audit")),
        factory=_panel("cloudtrail", "CloudtrailPanel"),
    ),
    # --------------------------------------------------------- Cloud providers
    PanelSpec(
        id="aws",
        title="AWS",  # not-ui: a product name
        group=tr("Cloud providers"),
        keywords=_words(trc("search words", "aws, ec2, region, s3, object, storage, control-plane, role, arn")),
        factory=_panel("aws", "AwsPanel"),
    ),
    PanelSpec(
        id="ovh",
        title="OVHcloud",  # not-ui: a product name
        group=tr("Cloud providers"),
        keywords=_words(trc("search words", "ovh, ovhcloud, cloud, vps, dedicated, s3, cost")),
        factory=_panel("ovh", "OvhPanel"),
    ),
    PanelSpec(
        id="hetzner",
        title="Hetzner",  # not-ui: a product name
        group=tr("Cloud providers"),
        keywords=_words(trc("search words", "hetzner, cloud, server, image, location, s3, cost, robot, dedicated")),
        factory=_panel("hetzner", "HetznerPanel"),
    ),
    PanelSpec(
        id="gcp",
        title="Google Cloud",  # not-ui: a product name
        group=tr("Cloud providers"),
        keywords=_words(trc("search words", "gcp, google, compute, project, zone, credentials, login, service account")),
        factory=_panel("gcp", "GcpPanel"),
    ),
    PanelSpec(
        id="azure",
        title="Azure",  # not-ui: a product name
        group=tr("Cloud providers"),
        keywords=_words(trc("search words", "azure, vm, subscription, resource, group, preview")),
        factory=_panel("azure", "AzurePanel"),
        preview=True,
    ),
    # -------------------------------------------------------------------- AI
    PanelSpec(
        id="ai_provider",
        title=tr("AI provider"),
        group=tr("AI"),
        keywords=_words(trc(
            "search words",
            "ai, provider, openai, anthropic, gemini, ollama, model, api key, temperature"
        )),
        factory=_panel("ai_provider", "AiProviderPanel"),
    ),
    PanelSpec(
        id="ai_chat",
        title=tr("AI chat"),
        group=tr("AI"),
        keywords=_words(trc("search words", "ai, chat, prompt, tool, iterations, guard, memory")),
        factory=_panel("ai_chat", "AiChatPanel"),
    ),
    PanelSpec(
        id="voice",
        title=tr("Voice input"),
        group=tr("AI"),
        keywords=_words(trc(
            "search words",
            "voice, speech, microphone, mic, dictation, stt, whisper, transcribe, audio, "
            "tts, speak, spoken, read aloud, replies, conversation, hands-free, vad, "
            "barge-in, headphones, interrupt"
        )),
        factory=_panel("voice", "VoicePanel"),
    ),
    PanelSpec(
        id="mcp",
        title=tr("MCP server"),
        group=tr("AI"),
        keywords=_words(trc("search words", "mcp, guard, allowlist, blocklist, audit, agents")),
        factory=_panel("mcp", "McpPanel"),
    ),
    PanelSpec(
        id="relay",
        title=tr("Relay"),
        group=tr("AI"),
        keywords=_words(trc("search words", "relay, mercure, heartbeat, listener, auto-approve")),
        factory=_panel("relay", "RelayPanel"),
    ),
    # -------------------------------------------------------------- Security
    PanelSpec(
        id="ip_ban",
        title=tr("IP ban"),
        group=tr("Security"),
        keywords=_words(trc("search words", "ip, ban, waf, security, group, nacl, block")),
        factory=_panel("ip_ban", "IpBanPanel"),
    ),
    PanelSpec(
        id="ip_lookup",
        title=tr("IP lookup"),
        group=tr("Security"),
        keywords=_words(trc("search words", "abuseipdb, ip, lookup, reputation, geolocation, abuse")),
        factory=_panel("ip_lookup", "IpLookupPanel"),
    ),
]


def _connector_pages(app: Any) -> List[PanelSpec]:
    """One page for each added connector, in the group of the providers."""
    from servonaut.connectors import registration

    manager = getattr(app, "config_manager", None)
    if manager is None:
        return []
    entries = registration.installed(manager.get())
    if not entries:
        return []
    from servonaut.screens.settings.panels.connector import (
        ConnectorPanel,
        panel_id,
        shown_name,
    )

    group = next(spec.group for spec in PANELS if spec.id == "aws")
    return [
        PanelSpec(
            id=panel_id(entry.record.family),
            title=shown_name(entry),
            group=group,
            keywords=[entry.record.family, *_words(trc("search words", "connector, accounts"))],
            factory=functools.partial(functools.partial, ConnectorPanel, entry),
            connector=entry,
        )
        for entry in entries
    ]


def with_connector_pages(specs: Iterable[PanelSpec], app: Any) -> List[PanelSpec]:
    """*specs* with a page per added connector after the built-in providers."""
    try:
        pages = _connector_pages(app)
    except Exception as exc:  # noqa: BLE001 - connectors never break Settings
        logger.warning("The connector pages could not be listed: %s", type(exc).__name__)
        pages = []
    specs = list(specs)
    if pages:
        end = max(
            (i for i, spec in enumerate(specs) if spec.group == pages[0].group),
            default=len(specs) - 1,
        )
        specs[end + 1:end + 1] = pages
    return specs
