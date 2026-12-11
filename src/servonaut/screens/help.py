"""Help screen for Servonaut v2.0.

The key tables are built from the screens' own ``BINDINGS``, so the help
always lists the keys that are really bound, in the case they are bound in.
A binding's ``tooltip`` (also shown when hovering its footer entry) is its
description here; without one, its footer label is.
"""

from __future__ import annotations

from typing import Any, Iterable, List, Optional, Sequence, Tuple

from textual.app import ComposeResult
from textual.binding import Binding, BindingType
from textual.containers import Container, Horizontal
from textual.css.query import NoMatches
from textual.keys import format_key
from textual.screen import Screen

from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen
from textual.widgets import Footer, Markdown, MarkdownViewer, Static, Tree
from textual.widgets._markdown import TrackedSlugs
from textual.widgets.markdown import MarkdownTableOfContents

# How the help writes named keys; any other key is shown as Textual shows it.
_KEY_NAMES = {
    "escape": "Esc",
    "enter": "Enter",
    "tab": "Tab",
    "up": "Up",
    "down": "Down",
    "left": "Left",
    "right": "Right",
    "space": "Space",
    "slash": "/",
    "question_mark": "?",
}
_MODIFIER_NAMES = {"ctrl": "Ctrl", "shift": "Shift", "alt": "Alt", "meta": "Meta"}

Row = Tuple[str, str]


def key_label(key: str) -> str:
    """One bound key as the help writes it, e.g. ``s``, ``D``, ``Ctrl+R``, ``F2``."""
    *modifiers, base = key.split("+")
    if len(base) == 1:
        # Alone, a letter's case matters (``d`` and ``D`` are different
        # keys); with Ctrl it does not, and a capital reads better.
        name = base.upper() if modifiers else base
    elif base in _KEY_NAMES:
        name = _KEY_NAMES[base]
    elif base[:1] == "f" and base[1:].isdigit():
        name = base.upper()
    else:
        name = format_key(base)
    return "+".join([*(_MODIFIER_NAMES.get(m, m.title()) for m in modifiers), name])


def binding_rows(bindings: Iterable[BindingType]) -> List[Row]:
    """(keys, description) rows for *bindings*, one per action, in binding order."""
    rows: dict = {}
    for binding in bindings:
        if not isinstance(binding, Binding):
            binding = Binding(*binding)
        for key in binding.key.split(","):
            label = f"`{key_label(key.strip())}`"
            keys, text = rows.get(binding.action, ([], binding.tooltip or binding.description))
            if label not in keys:
                keys.append(label)
            rows[binding.action] = (keys, text)
    return [(" / ".join(keys), text) for keys, text in rows.values()]


def _escape_cell(text: str) -> str:
    return text.replace("|", r"\|")


def key_table(rows: Sequence[Row], header: Row = ("Key", "Action")) -> str:
    """A Markdown table of *rows*."""
    lines = [f"| {header[0]} | {header[1]} |", "|-----|--------|"]
    # A "|" in a description would end its cell.
    lines += [f"| {keys} | {_escape_cell(text)} |" for keys, text in rows]
    return "\n".join(lines)


def build_help_text() -> str:
    """The help, with each key table taken from the bindings it describes."""
    from servonaut.app import ServonautApp
    from servonaut.screens.console import ConsoleScreen
    from servonaut.screens.files import FilesScreen
    from servonaut.screens.instance_list import InstanceListScreen
    from servonaut.screens.server_actions import ServerActionsScreen

    tables = {
        "<<fleet-keys>>": key_table(
            [("`Up` / `Down`", "Move between instances")]
            + binding_rows(InstanceListScreen.BINDINGS)
        ),
        "<<server-action-keys>>": key_table(binding_rows(ServerActionsScreen.BINDINGS)),
        "<<files-keys>>": key_table(binding_rows(FilesScreen.BINDINGS)),
        "<<console-keys>>": key_table(binding_rows(ConsoleScreen.BINDINGS)),
        "<<global-keys>>": key_table(
            binding_rows(ServonautApp.BINDINGS)
            + [
                ("`Ctrl+P`", "Command palette: every screen and command by name"),
                ("`Esc`", "Go back / navigate to instances"),
                ("`Tab` / `Shift+Tab`", "Next / previous widget"),
            ]
        ),
    }
    text = _HELP_TEMPLATE
    for marker, table in tables.items():
        text = text.replace(marker, table)
    return text


_HELP_TEMPLATE = """
# Servonaut — Help

## Navigation

Use the **sidebar** on the left to switch between views. The sidebar is
available on every screen. Hover over buttons for descriptions.

## Instance list

Keys are case-sensitive: `D` is Shift+d.

<<fleet-keys>>

The footer lists as many of these as fit the terminal's width. When the table
is wider than the window, `Left` / `Right` scroll it sideways.

The selected instance's full values show in the inspector beside the table, or
on a short line under the table when the inspector is hidden. Click a value to
copy it, or press `Y`, pick one with the arrow keys (`Left` / `Right` on the
line) and press `Enter`; `Esc` goes back to the table. `y` copies the whole
row. Highlighting part of a value with the mouse copies just that part.

## Server actions

<<server-action-keys>>

| Action | What it does |
|--------|-------------|
| **SSH Connect** | Opens a **new terminal window** with SSH session |
| **Files** | This computer and the server side by side, with copy, move and a transfer queue (`b`) |
| **Console** | Run commands and follow logs on the server (`c`; `l` follows a log) |
| **Open memory** | View, refresh, pin, or annotate this server's fact cache (`m`) |
| **Use vault key** | Attach a Servonaut Vault SSH key to this server (`u`) |
| **Bitwarden key** | Attach, edit, or remove a Bitwarden SSH item reference (`r` / `k`) |
| **Local key…** | Bind an existing key in `~/.ssh/` to this server |
| **Edit server…** | Edit custom server host, port, username, key, or options (`e`) |
| **Start** / **Stop** / **Reboot** | Control power state for AWS EC2 or Hetzner Cloud servers |
| **Follow log** | Follow a log file in Console via `tail -f` (`l`) |
| **AI log analysis** | Send logs to AI for analysis (`7`, requires `httpx`) |
| **Keyword scan** / **Scan DB** | Search configured log paths (`5`) or audit database credentials (`d`) |
| **Ban IP…** | Open the IP ban manager (`8`) to block an offending external IP |

## Vault & SSH certificates

End-to-end encrypted SSH keys and secrets stored locally and shared with teams:

- **Personal & team vaults:** Manage vaults, devices, recovery, and exposure
  rotation under **Vault & sync → Vault** (team owners/admins with SSH CA can
  import one emergency root **break-glass** key with source CIDR restrictions).
- **Server key binding:** Use `Use vault key` (`u`) on a server or
  `Auto-bind keys` across your fleet; host keys are pinned automatically on
  first verified session.
- **SSH certificates:** Sign short-lived host/user certificates under
  **Access → SSH certificates**, enroll servers, and deliver KRL
  updates.
- **Bitwarden Secrets:** Inspect and organize external SSH keys under
  **Access → Secrets** (`b` for **Bitwarden SSH vault**, or
  `Ctrl+P`) and **Secrets setup**.

## Teams & shared servers

Coordinate shared infrastructure between team members under **Team → Teams**:

- Create teams, invite or manage members, and inspect team vault grants.
- Share custom servers or fleet memory snapshots with a team from
  **Server actions**, **Fleet memory**, or **Custom servers**.
- Filter shared rows on **Instances** with the `Team` chip and bind team vault keys to shared hosts.

## Cloud providers

Provision and operate instances across AWS, OVHcloud, and Hetzner under
the **AWS**, **OVH**, and **Hetzner** sidebar groups:

- **Managers & wizards:** List every account's servers, launch new instances,
  and run `Start` / `Stop` / `Reboot` / `Terminate` (AWS) or `Delete`
  (OVH/Hetzner), or press `o` / `Enter` on any row to jump to **Server actions**.
- **Multi-account switching:** Configure additional AWS profiles, OVH
  accounts, and Hetzner projects in **Settings → Cloud providers**; servers
  display as `account/name`.
- **Project SSH keys:** Register Hetzner or OVH SSH keys directly from
  `~/.ssh/*.pub` or Vault while adding keys or provisioning servers.
- **Provider storage & networking:** Open S3 buckets, OVH DNS, IPs, snapshots,
  or firewall, and storage views from the **AWS**, **OVH**, and **Hetzner**
  sidebar groups.

## Server memory & fleet sync

Memory builds a structured, redactable snapshot of each server — OS,
runtimes, services, web stack, recent log paths, annotations — and stores
it locally under `~/.servonaut/memory/`. The **chat panel** and **MCP
agents** read this cache so common questions ("what's running on X?",
"which PHP version is installed?") answer instantly without an SSH
round-trip.

| Surface | How to use it |
|---------|---------------|
| **Monitor → Fleet memory** | Fleet-wide probes, drift checks (`o` server, `m` memory), and export presets (`7d`/`30d`/`90d`/`All time`). |
| **Vault & sync → Memory Sync** | Encrypted server-memory backup, vault key custody, and device sync status. |
| **Team sharing on Fleet memory** | Press `space` to mark a server (`m` marks all of yours) and `S` to share the marked servers. |
| **Instance list → `m`** | Opens the per-server Memory screen for the selected row. |
| **Server actions → `m`** | Same per-server view from the action stack; press `o` there to opt out or toggle inclusions. |
| **Findings inbox (`f`)** | Triage AI-authored and scan findings across servers, with direct jump-to-remediation links. |
| **MCP `get_server_memory` / `build_server_memory`** | Agents query cached facts first or probe on demand. |

Sensitive probe output is scrubbed automatically by the redaction service before
leaving the host. Configure memory defaults and opt-out overrides in
**Settings → Memory**.

## Custom servers

Add non-AWS servers from any provider (bare-metal, VPS, on-prem, etc.).
Custom servers appear alongside cloud instances with a **Provider** column.
All features work transparently: SSH, Files, Console, AI analysis.

Each custom server has: name, host, port, username, SSH key, provider label,
group, and tags. Edit or rename a custom server from **Fleet → Custom servers**
or `Edit server…` (`e`) inside **Server actions**.

## Files

Two flat panes side by side: **this computer** on the left, the **server** on
the right. Open it with `b` or `t` from the fleet list or the server page.
The server button in the pane header switches to another managed server, and
**Places** lists that server's scan paths. A narrow terminal shows only the
Name and Size columns.

Click a column header to sort by Name, Size or Modified, and click it again to
reverse the order; `s` and `S` do the same from the keyboard. Folders always
stay above files, and Servonaut remembers each side's order for next time.

<<files-keys>>

Marked entries (or the cursor row) are copied to the other pane with `F5` and
moved with `F6`. Copies run in a queue at the bottom of the screen and keep
going when you leave Files; other screens show a status line until they
finish, and quitting asks first. Copying onto existing files shows a
comparison and asks what to do. Deleting lists the exact paths and cannot be
undone. Pressing `Enter` on a file offers a small menu, including
**Follow in Console** for log files.

## Console

Run commands and follow logs on one server (`c` for the Run tab, `l` to pick a
log to follow). The **Run** tab is always first; each followed log gets its
own tab. Background tabs keep streaming and show a count of new lines.

<<console-keys>>

In the Run tab, `Enter` runs the command, `Up` / `Down` walk the history,
`Ctrl+R` opens the saved commands, `Ctrl+S` saves the typed command and
`Ctrl+T` runs it in its own tab (for commands that never end, such as
`journalctl -f`). `cd` changes the working folder and every command runs
there. Full-screen programs such as `vim` or `htop` are not run; use SSH
connect (`s`) for those. `Ctrl+O` opens Files at the working folder.

Copying text:

| Method | Where copy works |
|--------|---------------|
| **Mouse highlight** | Static text, detail panels, `TextArea` widgets |
| **`y` / `Y` keys** | Instance list (`y` row, `Y` pick field), Console tabs |
| **`v` key (Copy Mode)** | Console tabs open a selectable `TextArea` |

## CloudTrail event browser

Browse AWS CloudTrail events with filters for **Region**, **Time Range**,
**Event Name**, **Username**, and **Resource Type**, or open CloudWatch log
groups, top-IP insights, and CloudTrail from the **AWS** sidebar group.

Select an event row to view the full raw JSON detail.

## IP ban manager

Ban offending IPs using three AWS methods:

| Method | How it works |
|--------|-------------|
| **WAF** | Adds IP to a WAF IP set (requires `wafv2` permissions) |
| **Security Group** | Adds deny ingress rule tagged "servonaut-ban" |
| **NACL** | Creates DENY rule in Network ACL |

Configure ban targets in **Settings → IP ban**.
All ban/unban operations are logged to `~/.servonaut/ip_ban_audit.json`.

## AI chat & log analysis

- **Slide-out chat (`F2`):** Toggle the AI assistant from any screen with fleet memory, server summaries, and confirmation-gated tools.
- **Log analysis:** Send remote server logs to AI for focused triage (requires `httpx` via `pip install 'servonaut[ai]'`).
- **Configuration:** Choose OpenAI, Anthropic, Gemini, or Ollama providers and models in **Settings → AI**.
- **API key formats:** Key fields accept `$ENV_VAR`, `file:~/.secrets/key`, or plain text.
- **Startup env file:** `~/.secrets/servonaut.env` (`KEY=value` lines) loads at startup without overriding existing env vars.

## MCP server (for AI agents)

Expose Servonaut tools to AI agents like Claude Code, Codex, and Antigravity.

```
servonaut --mcp                  # Start MCP server (stdio)
servonaut --mcp-install [TARGET] # Auto-install for an agent client
servonaut --mcp-repair           # Repoint agents left on a removed install
```

**Tools:** `list_instances`, `run_command`, `get_logs`, `check_status`,
`get_server_info`, `transfer_file`, `fleet_health_snapshot`, `get_server_memory`,
and provider ops.

Configure guard levels (`readonly`, `standard`, `dangerous`) in **Settings → MCP server**.
Dangerous commands (`rm -rf`, `shutdown`, `reboot`, etc.) are **always blocked**, and operations log to `~/.servonaut/mcp_audit.jsonl`.

## Connection profiles & bastions

Configure bastion jump hosts and automatic instance match rules under **Settings → Connections**.

**Match conditions:** `name_contains`, `name_regex`, `region`, `id`,
`type_contains`, `has_public_ip`, `provider`, `account`, `group`, `tag:<key>`.

`account` matches a provider account label, so one account's servers can use their own bastion.

## SSH key management

Local private keys are auto-discovered in `~/.ssh/` by AWS key pair name
(e.g., `mykey`, `mykey.pem`, `id_rsa_mykey`). Bind per-instance keys or set
a default key in **Access → Local SSH keys** (or `Local key…` from **Server actions**).

To inject keys into new Hetzner or OVH projects when creating servers, add a
project key inline via **Pick from `~/.ssh/*.pub`** or
**Pick public key from vault**.

## Settings & config snapshots

- **Configuration:** Edit provider credentials, cache TTL (default 1 hour in
  `~/.servonaut/cache.json`), terminal emulator, theme (`Ctrl+P → Theme`), and
  scan defaults in **Settings**.
- **Sync:** `~/.servonaut/config.json` stays updated when settings change.
- **Encrypted backups:** Push or pull encrypted snapshots in **Vault & sync → Config sync** (or via **Account / login** and `Ctrl+P → Go to Config sync`); restore local backups in **Settings → Backups**.

## Logging & debugging

Logs: `~/.servonaut/logs/servonaut.log` (auto-rotated: 2 MB per file, 5 backups, max ~10 MB on disk).
Debug mode: `servonaut --debug`. SSH failures keep the terminal window **open** so you can read the error message.

## Global shortcuts

<<global-keys>>
"""


_SCREEN_TOPICS: dict[str, Optional[str]] = {
    "InstanceListScreen": None,
    "MainMenuScreen": None,
    "ServerActionsScreen": "server-actions",
    "FilesScreen": "files",
    "BrowseRemoteScreen": "server-actions",
    "ConsoleScreen": "console",
    "ScanResultsScreen": "server-actions",
    "DbCredentialScanScreen": "server-actions",
    "DbFleetScanScreen": "server-actions",
    "DbCoverageScreen": "server-actions",
    "DbScanRootsScreen": "server-actions",
    "OVHResizeScreen": "server-actions",
    "OVHSnapshotsScreen": "server-actions",
    "OVHFirewallScreen": "server-actions",
    "OVHReinstallScreen": "server-actions",
    "VaultScreen": "vault--ssh-certificates",
    "VaultAutoBindScreen": "vault--ssh-certificates",
    "CaScreen": "vault--ssh-certificates",
    "BwVaultManagerScreen": "vault--ssh-certificates",
    "SecretsScreen": "vault--ssh-certificates",
    "SecretsSetupScreen": "vault--ssh-certificates",
    "SecretsListScreen": "vault--ssh-certificates",
    "TeamManagementScreen": "teams--shared-servers",
    "ShareInstanceScreen": "teams--shared-servers",
    "BulkShareScreen": "teams--shared-servers",
    "MemberKeyChangeScreen": "teams--shared-servers",
    "AWSManagerScreen": "cloud-providers",
    "AWSCreateScreen": "cloud-providers",
    "OVHManagerScreen": "cloud-providers",
    "OVHCloudCreateScreen": "cloud-providers",
    "HetznerManagerScreen": "cloud-providers",
    "HetznerImagesScreen": "cloud-providers",
    "HetznerFloatingIPsScreen": "cloud-providers",
    "HetznerCreateScreen": "cloud-providers",
    "OVHSetupScreen": "cloud-providers",
    "HetznerSetupScreen": "cloud-providers",
    "ObjectStorageScreen": "cloud-providers",
    "OVHStorageScreen": "cloud-providers",
    "OVHDNSScreen": "cloud-providers",
    "OVHIPManagementScreen": "cloud-providers",
    "OVHBillingScreen": "cloud-providers",
    "SnapshotManagerScreen": "settings--config-snapshots",
    "MemoryScreen": "server-memory--fleet-sync",
    "FleetMemoryScreen": "server-memory--fleet-sync",
    "MemorySummaryScreen": "server-memory--fleet-sync",
    "MemorySyncSetupScreen": "server-memory--fleet-sync",
    "MemoryDriftScreen": "server-memory--fleet-sync",
    "MemoryExportScreen": "server-memory--fleet-sync",
    "MemoryFindingScreen": "server-memory--fleet-sync",
    "FindingsScreen": "server-memory--fleet-sync",
    "FindingDetailScreen": "server-memory--fleet-sync",
    "CustomServersScreen": "custom-servers",
    "CloudTrailBrowserScreen": "cloudtrail-event-browser",
    "CloudWatchBrowserScreen": "cloudtrail-event-browser",
    "IPBanScreen": "ip-ban-manager",
    "AIAnalysisScreen": "ai-chat--log-analysis",
    "AIConversationsScreen": "ai-chat--log-analysis",
    "KeyManagementScreen": "ssh-key-management",
    "HetznerSSHKeysScreen": "ssh-key-management",
    "OVHSSHKeysScreen": "ssh-key-management",
    "SettingsScreen": "settings--config-snapshots",
    "BackupRestoreScreen": "settings--config-snapshots",
    "LoginScreen": "settings--config-snapshots",
    "BugReportScreen": "settings--config-snapshots",
}


def topic_for_screen(screen: Optional[Screen]) -> Optional[str]:
    """Return the manual heading slug matching *screen*, or ``None`` for the top."""
    if screen is None:
        return None
    return _SCREEN_TOPICS.get(type(screen).__name__)


def _matching_header_id(
    table_of_contents: Sequence[tuple[int, str, str]],
    anchor: str,
) -> Optional[str]:
    slugs = TrackedSlugs()
    for _, title, header_id in table_of_contents:
        if slugs.slug(title) == anchor:
            return header_id
    return None


def _find_toc_node(node: Any, header_id: str) -> Any:
    if isinstance(getattr(node, "data", None), dict) and node.data.get("block_id") == header_id:
        return node
    for child in getattr(node, "children", ()):
        found = _find_toc_node(child, header_id)
        if found is not None:
            return found
    return None


class _HelpViewer(MarkdownViewer, can_focus=True):
    """Native topic navigation while retaining the manual's public widget ID."""

    def __init__(
        self,
        markdown: Optional[str] = None,
        *,
        topic: Optional[str] = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(markdown, **kwargs)
        self._initial_topic: Optional[str] = topic
        self._topic_applied: bool = topic is None

    def compose(self) -> ComposeResult:
        document = Markdown(id="help_content")
        document.can_focus = True
        yield document
        yield MarkdownTableOfContents(document, id="help_topics")

    def _on_markdown_table_of_contents_updated(
        self, message: Markdown.TableOfContentsUpdated,
    ) -> None:
        super()._on_markdown_table_of_contents_updated(message)
        if self._topic_applied or not self._initial_topic:
            return
        header_id = _matching_header_id(message.table_of_contents, self._initial_topic)
        if header_id is None:
            return
        self._topic_applied = True
        self.call_after_refresh(self._jump_to_header, header_id)

    def _jump_to_header(self, header_id: str) -> None:
        try:
            block = self.document.query_one(f"#{header_id}")
        except NoMatches:
            return
        self.scroll_to_widget(block, top=True, animate=False)
        try:
            toc = self.query_one(MarkdownTableOfContents)
            tree = toc.query_one(Tree)
        except NoMatches:
            return
        node = _find_toc_node(tree.root, header_id)
        if node is not None:
            with tree.prevent(Tree.NodeSelected):
                tree.move_cursor(node, animate=False)


class HelpScreen(WorkspaceScreen):
    """Help screen displaying the user manual."""

    AUTO_FOCUS = "#help_container"
    CHAT_REFLOW = True
    CHAT_MIN_CONTENT_WIDTH = 40
    CONTENT_NARROW_WIDTH = 100

    BINDINGS = [
        Binding("escape", "back", "Back", show=True),
        Binding("q", "back", "Close", show=False),
    ]

    def __init__(self, topic: Optional[str] = None) -> None:
        super().__init__()
        self._topic: Optional[str] = topic

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield WorkspaceControls("Help")
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            with Container(id="help_workspace", classes="workspace-content"):
                yield Static(
                    "Choose a topic or scroll the manual. Ctrl+P opens commands; Esc returns.",
                    id="help_navigation_hint",
                    classes="screen-description",
                    markup=False,
                )
                yield _HelpViewer(
                    build_help_text(),
                    topic=self._topic,
                    id="help_container",
                )
        yield Footer()

    def action_back(self) -> None:
        """Navigate back."""
        self.app.pop_screen()
