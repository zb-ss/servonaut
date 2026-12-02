# Servonaut

<!-- mcp-name: dev.servonaut/servonaut -->

**Your servers. Your terminal. Your AI agent. One TUI.**

Manage AWS, Hetzner, OVH, and custom servers from one terminal — with a built-in AI assistant and MCP server.

![Servonaut demo: one list for AWS, OVH, Hetzner and custom servers, web-1's files beside this computer's, a command in its Console, the AI assistant answering from Servonaut's tools, and the Agent activity log](https://github.com/zb-ss/servonaut/raw/master/docs/screenshots/demo.gif)

## Quick Install

**Linux / macOS:**

```bash
curl -fsSL https://github.com/zb-ss/servonaut/releases/latest/download/install.sh | bash
```

**Windows (PowerShell):**

```powershell
irm https://github.com/zb-ss/servonaut/releases/latest/download/install.ps1 | iex
```

The scripts come from the latest stable release and install Servonaut from
PyPI with pipx. Every [release](https://github.com/zb-ss/servonaut/releases)
carries them with `install-scripts_SHA256SUMS`, to check a downloaded copy
before you run it.

**Or install directly via pipx / pip:**

```bash
pipx install servonaut
```

**Desktop app (preview), Linux:** download the `.deb` from
[servonaut.dev/download](https://servonaut.dev/download), and see the
[Linux desktop preview](docs/release-candidates.md#linux-desktop-preview)
notes before you install it.

**Desktop app (preview), macOS 13 or later:** releases that carry it have a
signed and notarized disk image for Apple silicon (`macos-arm64.dmg`) and one
for Intel Macs (`macos-x64.dmg`) on the
[releases page](https://github.com/zb-ss/servonaut/releases); see the
[macOS desktop preview](docs/release-candidates.md#macos-desktop-preview)
notes. Both desktop previews tell you when a newer one is out, and never
install it by themselves.

### Try a release candidate

Each release is published as a release candidate (for example `2.28.0rc1`)
a few days before the stable release. Candidates are for people who want the
next release early and will report what goes wrong. pip and pipx install one
only when you ask for it.

```bash
# The newest candidate, with the install script
curl -fsSL https://github.com/zb-ss/servonaut/releases/latest/download/install.sh | bash -s -- --pre

# With pipx: a specific candidate, or the newest one
pipx install --force 'servonaut==2.28.0rc1'
pipx install --force 'servonaut>=0rc0'

# With pip
pip install --upgrade 'servonaut>=0rc0'

# Try one without changing your installation
pipx run --spec 'servonaut==2.28.0rc1' servonaut

# Go back to the newest stable release (your configuration is kept)
pipx install --force servonaut
```

On Windows, run `$env:SERVONAUT_PRE = "1"` before the PowerShell installer.
Avoid `pip install --pre` and `pipx install --pip-args=--pre`: they also
install pre-release versions of Servonaut's dependencies, and some of those
do not work with it.

While you run a candidate, the default update check offers newer candidates
and then the stable release. With pipx, you can also opt into candidates in
**Settings → Updates**. Please report problems in
[GitHub issues](https://github.com/zb-ss/servonaut/issues). Details:
[Release candidates](docs/release-candidates.md).

## Standalone CLI preview

Standalone console-only archives are being validated for Windows x64, macOS
Intel and Apple Silicon, and Ubuntu x64. They are not published or downloadable
yet. Until signed release installers are available, install Servonaut with pipx
or pip.

**Manual install from source:**

```bash
git clone https://github.com/zb-ss/servonaut.git
cd servonaut
pipx install .
```

### Set up with an AI agent

Prefer to let an AI agent do the whole thing? Paste this prompt into Claude Code, Cursor, or any coding assistant — it installs Servonaut, generates the config, and walks you through AWS / SSH / bastion / custom-server / AI-provider setup plus the MCP server.

<details>
<summary><b>Copy-paste setup prompt</b></summary>

```
Install and configure Servonaut, a TUI for managing servers (AWS EC2, OVHcloud, Hetzner Cloud, and custom SSH servers).

1. Install with all optional features: `pipx install 'servonaut[all]'`
   (bundles the MCP server + OVH/Hetzner SDKs + keyring; AI log analysis needs no extra. Use plain `pipx install servonaut` for a minimal install.)
2. Run `servonaut` once to generate ~/.servonaut/config.json
3. (Optional) If I have a Servonaut account, run `servonaut login` to unlock the hosted features: Servonaut AI (chat with my fleet, no local API key), config sync across machines, Memory Sync, and proactive monitoring (Findings). Servonaut works fully offline against my own credentials if I skip this.
4. Read ~/.servonaut/config.json and help me configure:
   - AWS regions to scan (default scans all, set `regions` array to limit)
   - Default SSH username (`default_username`, default "ec2-user")
   - Cache TTL (`cache_ttl_seconds`, default 3600)
   - Terminal emulator if not auto-detected (`terminal_emulator`)
5. If I use bastion/jump hosts, help me set up `connection_profiles` and `connection_rules`
6. If I have non-AWS servers, help me add them to `custom_servers`
7. If I use OVHcloud or Hetzner Cloud, help me add the API credentials so those instances merge into the fleet
8. For AI log analysis or chat with my own model (instead of Servonaut AI), help me configure `ai_provider` (openai/anthropic/gemini/ollama)
   - Each provider has its own key field (`openai_api_key`, `anthropic_api_key`, `gemini_api_key`, `ollama_api_key`); local Ollama needs none
   - Key fields support `$ENV_VAR` and `file:~/.secrets/key` syntax so secrets stay out of the config file
9. Install the MCP server into my coding agent: `servonaut --mcp-install claude` (or `cursor`, `windsurf`, `opencode`, `vscode`, `codex`, `agy`, `gemini`, `all`)
10. (Optional) To let AI agents/teammates reach this machine over the relay — and to run proactive Findings scans — start it with `servonaut connect`

After setup, launch with `servonaut` and walk me through the key features, including the Findings inbox if I enabled the hosted features.
```

</details>

## Screenshots

<details>
<summary><b>📸 More screenshots</b> — CloudWatch Top IPs, IP banning, AI chat, sidebar, instance list</summary>

![Instance List](docs/screenshots/instances.png)
*Instance list — AWS, Hetzner, OVH, and custom servers merged into one view*

![Sidebar with full feature set](docs/screenshots/instances-sidebar.png)
*Sidebar reveals Fleet, Access, Monitoring, Activity, and provider management for AWS, OVH, and Hetzner*

![AI Chat Assistant](docs/screenshots/instances-chat.png)
*Built-in AI assistant with MCP server integration — chat with local providers or hosted Servonaut AI*

![CloudWatch Logs Browser](docs/screenshots/cloudwatch.png)
*CloudWatch log browsing with Top IPs analysis, geolocation, and abuse scoring*

![IP Ban Manager](docs/screenshots/ip-ban-manager.png)
*Ban/unban IPs via WAF, Security Groups, or NACLs with audit trail*

All screenshots and the launch video were recorded with `--demo` active, which replaces real IPs, ARNs, paths, and secrets with safe fake equivalents. See [docs/demo-mode.md](docs/demo-mode.md) for what is redacted and how to use it.

</details>

## Features

*Badges: **Solo+** = included with paid Solo/Teams plans.*

### Core & connectivity

- **Interactive TUI** — mouse + keyboard, powered by [Textual](https://textual.textualize.io/).
- **Multi-provider fleet** — AWS EC2, OVHcloud (dedicated / VPS / Public Cloud), Hetzner Cloud, and custom servers from any provider (DigitalOcean, on-prem, …) — listed and searchable in one view across all regions.
- **Multiple accounts per provider** — several AWS accounts (named profiles), Hetzner projects and OVH accounts in the same fleet; servers show as `account/name` and every action runs in the server's own account. → [docs](docs/multiple-accounts.md)
- **Per-instance dashboard** — click a server for a Server Actions view: a **memory snapshot** (OS, disk, web stack, databases, runtimes, containers) plus an opt-in **live resource monitor** (`L` — CPU / RAM / load / disk / uptime, polled only while open).
- **SSH connect** — one-key SSH in a new terminal window (auto-detected emulator).
- **Files** — this computer and the server side by side in two flat panes. Mark entries and copy or move them in either direction; transfers run in a background queue with progress and speed, keep running when you leave the screen, and overwriting or deleting always asks first.
- **Console** — a Run tab with a working folder for commands (history, saved favorites, exit code and duration for each), plus one tab per followed log with filter, pause, copy and Send to AI.
- **Robust SSH** — bastion / jump-server (ProxyJump / ProxyCommand), keepalives on by default (tunable), per-host `extra_ssh_options` for legacy boxes, and key auto-discovery.
- **SSH host-key checking** — trust on first use: the first connection records a server's host key, and a later connection presenting a different key is refused, with the exact command that removes the old key once you have confirmed the change. → [docs](docs/configuration.md#ssh-host-key-verification)

### Cloud provider management

- **OVHcloud** — `OVH → ⚙ Manage`: create / start / stop / reboot / delete (Cloud / VPS / dedicated), a region-first create wizard with API-backed pricing, plus DNS, IP blocks & failover IPs, snapshots, block storage, and billing.
- **Hetzner Cloud** — `Hetzner → ⚙ Manage`: full lifecycle + project SSH-key registry, with an equivalent CLI (`servonaut hetzner …`). Auto-registers new servers. → [docs](docs/hetzner.md)

### Observability & security

- **Proactive monitoring — Findings** *(Solo+)* — cloud-side detectors surface fleet issues (disk, failed services, slow queries, credential-scanning cross-referenced with fail2ban, container health, TLS expiry, pending updates) as triageable cards, with **gated one-click remediation** (server-signed preview → human confirm → verb-allowlisted executor; block IP or renew a cert). → [guide](docs/proactive-monitoring.md)
- **CloudWatch Logs browser** — log groups with Top-IPs analysis, IP geolocation, and AbuseIPDB lookups.
- **CloudTrail browser** — AWS CloudTrail events with region / time / event / user filters.
- **IP ban manager** — ban IPs via AWS WAF, Security Groups, or NACLs, with an audit trail.
- **Keyword server scanning** — search file contents across instances.

### AI

- **Servonaut AI** *(Solo+)* — hosted AI gateway; chat with your fleet with no local API key. The model can tail logs, run commands (with confirmation), and triage incidents over the relay — credentials and SSH keys never leave the CLI. Quota inline / `servonaut ai quota`.
- **Bring your own key** — OpenAI / Anthropic / Gemini / Ollama keys configured per-provider in Settings → AI Provider (local Ollama needs none). All coexist with Servonaut AI, switchable per-session.
- **Built-in AI chat** — LLM assistant with tool-calling against your instances (the same MCP tool surface below).
- **AI log analysis** — analyze logs with OpenAI, Anthropic, Gemini, or Ollama, with cost estimation.
- **Voice** — dictate into the chat panel with `ctrl+t`, have replies read aloud, or go fully hands-free with conversation mode (`ctrl+n`): the mic stays open between turns and replies are spoken — with optional barge-in (headphones mode) to interrupt a reply by talking over it. Transcription and speech synthesis run entirely on your machine, so audio never leaves the workstation. Opt-in — nothing is downloaded until you enable it in Settings. → [docs](docs/voice.md)

### Memory & secrets

- **Server memory** — persistent per-server cache of OS / runtime / service / web-stack / log / database / container / git / disk facts; optional background fleet auto-scan. → [docs](docs/memory.md)
- **Memory Sync** *(Solo+)* — end-to-end-encrypted backup of fleet memory to servonaut.dev (X25519 + AES-256-GCM; the key is kept in your vault, so there is no passphrase when you have one), with drift detection, cross-device history, and optional auto-sync. Open **Vault & sync → Memory Sync**.
- **Database credential vault** *(Solo+)* — scan a server for the DB credentials its apps already use, store the password in your secret vault under a per-site label, and let the `db_*` tools resolve it by name — no password in config or agent context. → [docs](docs/db-credential-vault.md)

### Agents & automation (MCP)

- **MCP server** — ~80 tools for Claude Code, Cursor, Windsurf, etc.: instance ops, AWS / Hetzner / OVH lifecycle, S3, log analysis & IP banning, Docker inspection, system-health probes, SSH-key CRUD, memory queries, and an authenticated REST proxy — behind a three-tier guard (`readonly` / `standard` / `dangerous`) with a JSONL audit trail. → [details below](#mcp-server-for-ai-agents)
- **MCP relay** — `servonaut connect` (or TUI autostart) holds a Mercure SSE connection open so agents and team-mates can dispatch tool calls to this machine. Tokens never leave the CLI.
- **Team agent rules** *(Teams plan)* — team owners and admins decide what members' AI agents may do on the team's shared servers: a level per role and per server, allowed commands and blocked patterns. The rules are signed by servonaut.dev and checked by every member's Servonaut, for the AI chat with any provider, relayed Servonaut AI tool calls and every MCP agent; rules that cannot be checked leave the team's servers read-only. → [docs](docs/team-agent-rules.md)
- **Team vault keys** *(Teams plan)* — team owners and admins bind SSH keys from the team's vault to its shared servers, one server at a time or all at once with Auto-bind; members connect with them without holding the keys. → [docs](docs/team-vault-binding.md)
- **Servonaut Cloud account** — optional `servonaut login` unlocks config sync across machines and the MCP relay.
- **Config sync** — client-side-encrypted snapshots of your `config.json` synced via servonaut.dev. The key is kept in your vault when you have one, otherwise it is a passphrase you control.

### Convenience

- **Your own colour themes** — drop a small TOML file into `~/.servonaut/themes/` and pick it in Settings → Appearance, with a live readability check; `servonaut theme` lists, exports and validates themes. → [docs](docs/themes.md)
- **Instance caching** — stale-while-revalidate for fast startup.
- **Auto-update** — pipx installs prepare updates in the background and switch on a later launch. Manage the channel and postponements in Settings → Updates. [Updating Servonaut](docs/updates.md)
- **Terminal shortcut** — `servonaut --install-desktop` adds a launcher that opens the TUI in a terminal: **Servonaut (terminal)** on Linux, **Servonaut Terminal** in `~/Applications` on macOS.
- **Fully configurable** — everything in `~/.servonaut/config.json`.

## Prerequisites

- Python 3.10+
- AWS CLI configured (`~/.aws/credentials` and `~/.aws/config`)
- SSH client (standard on Linux/macOS, OpenSSH on Windows)
- `pipx` for isolated installation (recommended)

Your AWS credentials need `ec2:DescribeInstances` and `ec2:DescribeRegions` permissions. Additional permissions needed for optional features:

| Feature | Required Permissions |
|---------|---------------------|
| CloudTrail browser | `cloudtrail:LookupEvents` |
| IP ban (WAF) | `wafv2:GetIPSet`, `wafv2:UpdateIPSet` |
| IP ban (Security Groups) | `ec2:AuthorizeSecurityGroupIngress`, `ec2:RevokeSecurityGroupIngress`, `ec2:DescribeSecurityGroups` |
| IP ban (NACLs) | `ec2:CreateNetworkAclEntry`, `ec2:DeleteNetworkAclEntry`, `ec2:DescribeNetworkAcls` |
| CloudWatch Logs | `logs:DescribeLogGroups`, `logs:FilterLogEvents` |
| Verify host keys in Auto-bind | `ec2:GetConsoleOutput` |
| OVHcloud (optional) | OVH API credentials — 3-key (application key / secret / consumer key) or OAuth2. Set up via `servonaut --setup-ovh` or in Settings. |

## Getting Started

```bash
servonaut
```

That's the whole interface. The TUI is the primary and recommended way to
use Servonaut — every feature (fleet view, SSH, remote commands, logs,
IP banning, AI chat, server memory, provider management) is reachable from
the sidebar, with full mouse and keyboard support.

A few flags you may want on day one:

```bash
servonaut --update                # Check for an update and install it
servonaut --install-desktop       # Add a launcher that opens the TUI in a terminal (Linux/macOS)
servonaut --setup-ovh             # Guided OVHcloud credential setup
servonaut --debug                 # Verbose logging to stderr
```

**Headless & automation:** every major feature also has a scriptable CLI
(`servonaut connect`, `servonaut memory`, `servonaut ai`,
`servonaut hetzner`, `servonaut secrets`) for CI runners, cron jobs, and
boxes without an interactive session — see the
[CLI Reference](docs/cli-reference.md). Wiring up an AI agent instead?
Jump to [MCP Server for AI Agents](#mcp-server-for-ai-agents).

### Keyboard Shortcuts

| Context | Key | Action |
|---------|-----|--------|
| Main Menu | `U` | Update Servonaut (when update available) |
| Global | `Q` | Quit |
| Global | `?` | Help screen |
| Global | `Escape` | Go back / close |
| Global | `Ctrl+P` | Command palette — "Go to …" jumps to any sidebar section from the keyboard |
| Instance List | `/` | Focus search (name, ID, type, provider, public or private IP, custom server host) |
| Instance List | `R` | Force-refresh from AWS |
| Instance List | `S` | SSH to selected instance |
| Instance List | `B` / `T` | Open Files for the selected server |
| Instance List | `C` | Open Console (Run tab) |
| Instance List | `L` | Follow a log in Console |
| Instance List | `Y` | Copy IP to clipboard |
| Server Actions | `L` | Toggle the live resource monitor |
| Server Actions | `1`–`8` | Run the numbered action (`1` / `4` Files, `2` Console, `6` follow a log, …) |
| Server Actions | `Esc` | Go back |
| Global | `F2` | Toggle AI chat panel |
| Anywhere | Mouse drag | Select text (auto-copies to clipboard) |
| Anywhere | `Ctrl+C` | Copy selected text |
| Files | `Tab` | Switch pane |
| Files | `Space` | Mark / unmark and move down |
| Files | `Enter` / `Backspace` | Open folder / go up |
| Files | `F5` / `F6` | Copy / move marked entries (or the cursor row) to the other pane |
| Files | `F7` / `F2` / `F8` | New folder / rename / delete |
| Files | `s` / `S` | Sort by Name, Modified or Size in turn / reverse the order (clicking a column header sorts too) |
| Files | `/` | Filter the current pane |
| Files | `Ctrl+L` | Type a path to go to |
| Files | `R` | Refresh the folder |
| Files | `C` | Open Console in the server pane's folder |
| Files | `Esc` | Clear the filter, then go back (transfers keep running) |
| Console | `Enter` | Run the typed command |
| Console | `Up/Down` | Command history |
| Console | `Ctrl+R` / `Ctrl+S` | Command picker (saved + recent) / save command to favorites |
| Console | `Ctrl+T` | Run the typed command in its own tab (for commands that never end) |
| Console | `Ctrl+C` | Stop the running command or stream of this tab |
| Console | `L` | Follow a log in a new tab |
| Console | `/`, `N` / `Shift+N` | Filter the tab; next / previous match |
| Console | `P` | Pause/resume the tab's stream |
| Console | `Y` / `V` / `A` | Copy all / select (copy mode) / Send to AI |
| Console | `S` | SSH connect in a terminal window |
| Console | `Ctrl+Tab`, `Ctrl+W` | Next tab / close tab and stop its stream |
| Console | `Ctrl+O` | Open Files at the working folder |
| Console | `Esc` | Close the filter, leave the command input, or go back |

Letter keys in Console act when the output has focus; `Esc` moves focus there from the command input.

### What You Can Do

The TUI opens to a unified instance list (AWS + OVH + Hetzner + custom servers in one searchable table). The collapsible left sidebar groups workflows by purpose:

**Fleet**
- **📋 Instances** — search, filter, and SSH the unified fleet
- **💻 Custom servers** — add / edit / remove non-cloud SSH hosts
- **🛡 Teams** — shared server inventory, team configs, and team vault key binding (Teams)

**Vault & sync** *(entitled accounts)*
- **🔒 Vault** — native encrypted SSH key vaults and auto-bind (vault-entitled / team members)
- **🔄 Memory Sync** — end-to-end-encrypted server-memory backup *(Solo+)*
- **☁ Config sync** — encrypted configuration snapshots across machines *(Solo+)*

**Access**
- **🔑 Local SSH keys** — configure default and per-instance local SSH keys
- **📜 SSH certificates** — team SSH CA certificates (Vault + Teams SSH CA)
- **🗝 Secrets** — Bitwarden secret provider, DB credential vault, and BW SSH vault (`b`)

**Monitor**
- **🛡 Findings** — proactive-monitoring inbox across your fleet *(Solo+)*
- **🧠 Fleet memory** — workspace with **Fleet**, **Drift** *(Teams)*, and **Export** *(Teams)* tabs
- **📜 Agent activity** — read-only audit log of MCP, UI chat, relay, and proactive agent calls
- **☁ CloudWatch** — browse AWS log groups with Top IPs and IP geolocation
- **🔒 IP ban manager** — ban IPs via AWS WAF, Security Groups, or NACLs

**Activity**
- **🔍 CloudTrail** — audit AWS API activity with filters

**Cloud providers** (AWS, OVH, Hetzner — visible when configured)
- **AWS / OVH / Hetzner** — instance lifecycle, provider SSH keys, DNS zones, IP management, block storage, billing, and object storage

**Account & Settings**
- Account / Login (with encrypted **Config snapshots** for Solo+), Bug reports, and pinned **⚙ Settings** (including local **Backups** & **Bitwarden SSH**)

**Server Actions** — clicking any instance row opens a per-instance dashboard: the detail pane shows the server's identity, a memory snapshot, and an opt-in live resource monitor (`W`). The toolbar reads Fleet, Files, Console, SSH connect, and the action rail covers:

- SSH connect (`s`) · Files (`b` / `t`) · Console (`c`)
- Follow a log in Console (`l`) · AI log analysis (`7`) · Keyword scan (`5`) · Scan DB (`d`) · Ban IP (`8`)
- Use vault key (`u`) · Bitwarden key (`r`) · Local key… · Verify SSH (`v`)
- Edit server… (`e`, custom servers) · Open memory (`m`) · Findings (`f`) · Start / Stop / Reboot (AWS & Hetzner)

**Files** shows this computer on the left and the server on the right. Mark
entries with `Space` and press `F5` to copy (or `F6` to move) them to the other
pane, whichever way that points. Transfers run in a queue at the bottom with a
progress bar and speed per item; they continue when you leave Files, and other
screens show a short indicator until they finish. Quitting while transfers run
asks first. When the destination already has an entry of the same name, a
comparison shows size and date on both sides and offers Skip existing,
Overwrite all or Overwrite if newer (the default), with an option to reuse the
answer for the rest of the session. Deleting lists the full paths with folder
sizes, says it cannot be undone and starts on Cancel. Links inside copied
folders are followed.
Remote `~`, `$HOME` and `${HOME}` refer to the connected account's home;
use an absolute path instead of `~user` for another account's home.

The **Bitwarden key** editor pairs with a Bitwarden vault — pick an SSH key from a list instead of pasting a UUID, or import keys straight from `~/.ssh` (passphrase-protected included), so a machine with no local keys can still connect. The TUI, CLI, and MCP agents all resolve the key from your vault at connect time *(Solo+)*. → [docs](docs/bitwarden-ssh.md)

Command history persists across sessions — `Ctrl+R` to search history and saved commands, `Ctrl+S` to save favorites.

### Instance Caching

| Scenario | Behavior |
|----------|----------|
| First launch (no cache) | Fetches from AWS with progress indicator |
| Restart within TTL (default 1h) | Instant load from cache |
| Restart after TTL | Shows stale data immediately, refreshes in background |
| Press `R` | Force-refresh from AWS |

### Configuration

All configuration lives in `~/.servonaut/config.json`, created automatically on first run.

See [Configuration Guide](docs/configuration.md) for the full reference including connection profiles, custom servers, scan rules, and match conditions.

**SSH keepalives:** all connections send keepalives by default so long or idle agent-driven sessions don't get dropped. Tune globally via the `ssh` block in `config.json` (`server_alive_interval`, `server_alive_count_max`, `tcp_keepalive`, `connect_timeout`).

**Legacy / special-case SSH hosts:** connection profiles and custom servers both accept an `extra_ssh_options` array that appends arbitrary `-o KEY=VALUE` flags per host — use it to talk to ancient OpenSSH boxes (`HostKeyAlgorithms=+ssh-rsa`), override keepalives, or set connect timeouts without weakening your global SSH defaults. See [Per-host SSH tuning](docs/configuration.md#per-host-ssh-tuning).

**Secrets:** API keys in `config.json` support `$ENV_VAR` and `file:~/.secrets/key` syntax so the config file stays secret-free. You can also create `~/.secrets/servonaut.env` with `KEY=value` pairs — loaded automatically on startup.

### Optional Dependencies

```bash
# MCP server for AI agents (name any other extras you use, e.g. 'servonaut[mcp,ovh]')
pipx install --force 'servonaut[mcp]'
# or: pip install 'servonaut[mcp]'

# Hetzner Cloud / OVHcloud provider SDKs
pip install 'servonaut[hetzner]'
pip install 'servonaut[ovh]'

# Voice — all processed locally, nothing sent to a speech service
pip install 'servonaut[voice]'            # voice input, batch engine
pip install 'servonaut[voice-streaming]'  # voice input, live text as you speak
pip install 'servonaut[voice-output]'     # spoken replies / conversation mode

# Install everything
pip install 'servonaut[all]'
```

The batch voice engine (`servonaut[voice]`) needs Python 3.14 or earlier
for now: its speech runtime publishes no Python 3.15 build yet. On 3.15,
`servonaut[all]` installs everything else, including the streaming engine
and spoken replies.

Voice also needs the PortAudio system library (`sudo apt install
libportaudio2`, `brew install portaudio`) and one-time model downloads,
both surfaced in Settings → AI → Voice Input. See
[docs/voice.md](docs/voice.md).

AI log analysis (OpenAI, Anthropic, Gemini, Ollama) needs no extra install —
`httpx` ships as a base dependency.

### MCP Server for AI Agents

> This section is for wiring up AI agents (Claude Code, Cursor, Windsurf, …) —
> not day-to-day interactive use. If you're a human operating your fleet,
> the TUI above is the recommended interface.

Servonaut includes an integrated MCP server that exposes tools to AI agents like Claude Code:

```bash
# Auto-install into a coding agent
servonaut --mcp-install claude     # Claude Code
servonaut --mcp-install cursor     # Cursor
servonaut --mcp-install windsurf   # Windsurf
servonaut --mcp-install opencode   # OpenCode
servonaut --mcp-install vscode     # VS Code Copilot
servonaut --mcp-install codex      # Codex CLI
servonaut --mcp-install agy        # Antigravity CLI
servonaut --mcp-install gemini     # Gemini CLI
servonaut --mcp-install all        # All of the above

# Run MCP server manually (stdio transport)
servonaut --mcp
```

Re-running an installer updates only Servonaut's launch command and required
environment forwarding. Other MCP servers and user-owned settings such as
timeouts, trust, tool filters, and custom environment entries are preserved.
Secret values are never copied into agent configuration: supported clients use
references, variable-name allowlists, or inherited environment to supply
SSH/Bitwarden state, AWS credentials, Servonaut endpoints, and `$ENV_VAR`
references found in the local Servonaut config. Invalid agent JSON is refused
instead of overwritten, and config writes are atomic without replacing
symlinked dotfiles.

If you change how Servonaut is installed (for example from pipx to the desktop
app) and remove the old copy, the TUI and desktop app point agent entries that
still name the removed command at the running installation when they start,
and tell you which agents to restart. `servonaut --mcp-repair` runs the same
check from the command line. On macOS the desktop app also links
`~/.local/bin/servonaut` to itself when that path is unused. See
[Switching how Servonaut is installed](docs/mcp-tools.md#switching-how-servonaut-is-installed).

SSH-backed MCP tools first use the configured local or vault key. If that key
cannot authenticate and `SSH_AUTH_SOCK` was forwarded, Servonaut retries once
using the agent without forcing the configured identity. Authentication
failures are returned and audited as failures, never as successful tool calls.

#### Agent-only / headless install

You don't need the TUI to use Servonaut as an agent toolbox. The MCP server
runs fully headless — `servonaut --mcp` never loads the terminal UI (this is
enforced by a regression test), so you can install it on a server or CI box
purely as an MCP backend for your coding agent:

```bash
pipx install 'servonaut[mcp]'
servonaut --mcp-install claude   # or cursor, windsurf, opencode, vscode, codex, agy, gemini, all
```

Configure credentials and servers the same way as a TUI install (
`~/.servonaut/config.json`, `$ENV_VAR` / `file:` secret syntax — see
[Configuration Guide](docs/configuration.md)). For Servonaut Cloud features
(relay, config sync, hosted AI), `servonaut login` runs the device-flow
sign-in fully headless — approve from a browser on any device. Everything an
agent does goes through the same guard levels and is logged to
`~/.servonaut/mcp_audit.jsonl`.

**SSH keys from Bitwarden (no keys on the box).** If your instances have a
[Bitwarden SSH ref](docs/bitwarden-ssh.md) saved, the SSH-backed tools
(`run_command`, `get_logs`, `transfer_file`, …) resolve the private key from
your vault at connect time instead of needing it in `~/.ssh` — so an agent on a
fresh server or CI box can connect with no local keys at all. Because a headless
process can't prompt for your master password, unlock the vault once and export
the session into the environment the MCP server (or `servonaut connect`) runs
in:

```bash
export BW_SESSION=$(bw unlock --raw)   # unlock once; stays valid until you `bw lock` or the shell exits
servonaut --mcp                         # child inherits BW_SESSION
```

The key is written to a private, `0600` temporary file only for the duration of
each command and deleted immediately after. If the vault is locked or `bw` isn't
installed, the tools fall back to local keys — a working local setup is never
affected.

**Available tools:**

| Category | Tools |
|----------|-------|
| Instance ops | `list_instances`, `check_status`, `get_server_info`, `run_command`, `get_logs`, `transfer_file` |
| AWS observability & security | `cloudwatch_list_log_groups`, `cloudwatch_get_log_events`, `cloudwatch_top_ips`, `cloudtrail_lookup_events`, `ip_ban_list_configs`, `ip_ban_list_banned`, `ip_ban_set` |
| Server memory | `get_server_memory`, `list_server_memories`, `build_server_memory`, `refresh_server_memory` |
| Session / backend | `whoami`, `api_request` |
| Relay | `relay_status`, `relay_reconnect`, `mcp_tool_call` |
| Hetzner Cloud | `hetzner_list_servers`, `hetzner_list_server_types`, `hetzner_list_ssh_keys`, `hetzner_create_ssh_key`, `hetzner_delete_ssh_key`, `hetzner_create_server`, `hetzner_delete_server`, `hetzner_power_on`, `hetzner_power_off`, `hetzner_shutdown`, `hetzner_reboot` |
| OVHcloud | `ovh_list_ips`, `ovh_firewall_rules`, `ovh_ssh_keys`, `ovh_snapshots`, `ovh_dns_records`, `ovh_billing`, `ovh_invoices`, `ovh_create_instance`, `ovh_delete_instance`, `ovh_start_instance`, `ovh_stop_instance`, `ovh_reboot_instance` |
| AWS EC2 | `aws_list_regions`, `aws_list_amis`, `aws_list_instance_types`, `aws_list_key_pairs`, `aws_list_subnets`, `aws_list_security_groups`, `aws_start_instance`, `aws_stop_instance`, `aws_reboot_instance`, `aws_terminate_instance`, `aws_run_instances` |
| S3 / Object Storage | `s3_list_buckets`, `s3_list_objects`, `s3_get_bucket_policy`, `s3_get_public_object_url`, `s3_download_object`, `s3_create_bucket`, `s3_delete_bucket`, `s3_upload_object`, `s3_delete_object`, `s3_copy_object`, `s3_move_object`, `s3_generate_presigned_url`, `s3_set_bucket_policy` |

The tool list is filtered to what's actually usable: OVH and Hetzner tools appear only when those providers are configured, the `ip_ban_*` tools only when at least one IP-ban target is defined, and the `*_server_memory*` tools only when the memory subsystem is enabled. CloudWatch/CloudTrail and the core instance tools are always available (AWS is the base provider).

- `cloudwatch_top_ips` parses WAF/ALB structured logs to rank client IPs with allowed/blocked counts — pair it with `cloudtrail_lookup_events` to corroborate, then `ip_ban_set` to block via WAF, a security group, or a NACL.
- `whoami` returns session metadata — the OAuth bearer is never exposed.
- `api_request` lets an agent make authenticated REST calls against servonaut.dev with automatic 401 refresh and a CLI-side rate limit (30/min). The bearer stays on the CLI.
- `mcp_tool_call` wraps a JSON-RPC 2.0 `tools/call` envelope against the hosted MCP at `mcp.servonaut.dev` — used for premium tools when your plan includes them.
- `get_server_memory(id)` returns the cached fact snapshot — agents call this BEFORE any SSH round-trip so they answer most OS / runtime / service questions without `run_command`. Pass `format='context_block'` to get back a `<CONTEXT>` envelope for direct prompt injection.

**Guard levels:** `readonly` (list/status/introspection only — includes CloudWatch/CloudTrail, `ip_ban_list_*` queries, S3 bucket policy reads and unsigned public object URLs), `standard` (read + safe commands + authenticated REST + power management — start / stop / reboot / shutdown + S3 download), `dangerous` (everything, including `create_server` / `delete_server` / `transfer_file` / `ip_ban_set` / `aws_terminate_instance` / `aws_run_instances` / S3 mutations (`s3_create_bucket`, `s3_delete_bucket`, `s3_upload_object`, `s3_delete_object`, `s3_copy_object`, `s3_move_object`, `s3_generate_presigned_url`, `s3_set_bucket_policy`)). Dangerous shell commands (`rm -rf`, `shutdown`, `reboot`, etc.) are always blocked regardless of guard level. Mutating tools carry an explicit "confirm with the user before calling" cue in their descriptions; the top-level MCP instructions document the three-step protocol (summarise → state args → wait for affirmative reply). All operations are logged to `~/.servonaut/mcp_audit.jsonl`.

## Servonaut Cloud account

Optional — Servonaut works fully offline against your own AWS / OVH
credentials. Signing in at [servonaut.dev](https://servonaut.dev) unlocks:

- **Config sync** — push/pull an encrypted snapshot of your
  `config.json` between machines. The key (kept in your vault, or a
  passphrase you choose) never leaves your client; the server only sees
  ciphertext. Open **Vault & sync → Config sync**, **Account → Manage
  config snapshots**, or **Go to Config sync** in the command palette for Pull
  Latest / Push New / Restore / Rename / Delete.
- **MCP relay** — a Mercure SSE channel that lets AI agents and
  team-mates dispatch MCP tool calls to this machine. While the relay
  is connected, `https://servonaut.dev/account` reports your CLI as
  online, and hosted agents can reach it.
- **Memory Sync (Solo+)** — encrypted fleet memory backup with drift
  detection. Open **Vault & sync → Memory Sync**, click *Set up
  Memory Sync* (or *Unlock Memory Sync*). With a vault, the key is kept
  there: no passphrase, and unlocking the vault unlocks Memory Sync. Without
  one, you enter a passphrase and your private key is wrapped with it
  locally, so the server never sees it. An existing passphrase account can
  switch with *Move key to vault* or `servonaut memory move-key-to-vault`
  (see [docs](docs/memory.md#memory-sync)); the vault recovery key is then the
  only recovery path.
  After unlock, click *Sync now* to push every cached server's memory
  modules as encrypted envelopes, or flip on **auto-sync** to drain the
  queue in the background so the server-side copy (and weekly digests)
  stay current. Unlock **survives restarts**: tick *Remember on this
  device* to silently re-unlock from your OS keychain on the next launch
  (re-prompted after 30 days, or *Forget on this device* to clear it). If
  you decline, Memory Sync stays dormant until you next open a memory
  section. Per-feature settings (digest cadence, Mercure push, AI consent)
  live at the bottom of the Settings panel and are stored on your
  servonaut.dev account.

Sign in from the TUI's Account / Login screen. After a successful
device-flow authentication, the TUI auto-starts an in-process relay
listener and the sidebar indicator flips to `● connected`.

The listener is tied to the TUI window — closing the TUI drops the
connection after ~60 s. For always-on reachability (CI runners,
headless boxes), use `servonaut connect --bg` instead; the CLI and
TUI cooperate over `~/.servonaut/relay.lock` so they can't run at the
same time. The TUI shows `external listener (PID N)` when a `--bg`
listener is holding the connection.

```bash
servonaut connect                 # Foreground relay (Ctrl+C to stop)
servonaut connect --bg            # Detach; writes ~/.servonaut/relay.pid
servonaut connect --status        # Local + backend view with divergence warning
servonaut connect --stop          # SIGTERM the background listener
servonaut connect --reconnect     # Heal a stale SSE socket (stop+start)
servonaut connect --force-bg      # Take over from a TUI's in-process listener
```

See [CLI Reference → servonaut connect](docs/cli-reference.md) for full flags.

Tokens are stored at `~/.servonaut/auth.json` with mode `0600`, written
atomically via tmp + `os.replace()`. If an older build left the file
world-readable, the next run auto-fixes it.

**Plans and team coverage.** A team on the Teams plan covers its members
whatever their own plan is. The Account screen shows it, for example
"Solo, plus Teams through Ops", and offers **Open billing** when your team
already covers everything in your own Solo plan.

## Proactive monitoring — Findings (Solo+)

Server-side detectors scan your fleet for problems and post each one as a
triageable **finding card**: severity, description, evidence, and
remediation options. Detection runs in the Servonaut cloud; this client
only runs **read-only** probes over your relay connection and renders the
results — nothing is analysed or decided locally.

- **Fleet inbox / per-instance** — `🛡 Findings` in the sidebar for the
  whole fleet, `F` (Monitoring) on any server for that instance.
- **Scan now** (`s`) — dispatches read-only probes over the relay
  (`servonaut connect` or the TUI autostart must be running); inapplicable
  detectors report the reason instead of failing silently.
- **Triage** — acknowledge (`a`), resolve (`r`), or suppress (`x`); status
  syncs server-side.
- **Gated one-click remediation** — automatable fixes run only on an
  explicit click, from a **server-signed preview**, through a
  **verb-allowlisted executor** (typed confirmation for state changes,
  dry-run first, fully audited). Fixes today: block a source IP (AWS
  WAF / Security Group / NACL, or the box's own firewall —
  nftables / ufw / firewalld) and renew a TLS certificate.

**[→ Full guide: docs/proactive-monitoring.md](docs/proactive-monitoring.md)** —
detectors, the detection/probe/remediation model, and the safety &
privacy design. Included with Solo and Teams (monitored-instance
allowance); Free shows an upgrade card.

## Secrets management (Solo+)

Centralise SSH keys + other named secrets behind a pluggable provider
backend. Day-to-day this is invisible: once configured, SSH key
resolution checks your provider automatically on every connect — you
keep clicking *SSH* in the TUI and it just works. The commands below
are one-time setup. MVP supports two backends:

- **LocalProvider** — keys live in `~/.servonaut/secrets.json`
  (mode 0600, atomic write, same trust model as `auth.json`). Always
  available on Solo and Teams plans.
- **BitwardenProvider (`bws`)** — keys live in your team's Bitwarden
  Secrets Manager project. Team admin configures the project from
  `https://servonaut.dev/account/teams/<slug>/secrets`; CLI fetches
  the metadata and reads/writes through the local `bws` binary using
  your own access token. The token never leaves your machine —
  servonaut.dev only stores the project ID and the name of the env
  var holding the token.

To use Bitwarden as your team's backend:

```bash
# 1. Install the bws CLI (one-time)
servonaut secrets install bws         # macOS: brew · Linux: cargo
# Windows / other → prints upstream install URL.

# 2. Mint a BWS access token (https://bitwarden.com/help/personal-access-tokens/)
#    and export it
export BWS_ACCESS_TOKEN=<your-token>

# 3. Verify wiring
servonaut secrets status              # your plan and where secrets are kept (--json for scripts)

# That's it — SSH key resolution now checks Bitwarden first, ~/.ssh as
# fallback. Push a key into BWS with `bws secret create`:
bws secret create "$(basename ~/.ssh/prod-server)" \
                  "$(cat ~/.ssh/prod-server)" \
                  --project-id <project-uuid-from-status>
```

Key resolution order on every SSH connect:
1. Active provider (Bitwarden, if configured) looked up by key name.
2. `~/.ssh` discovery (existing patterns + fuzzy match).
3. The path stored in `config.json::instance_keys[<id>]` or
   `config.default_key`.

Free-tier users get the legacy `~/.ssh`-only flow with zero behaviour
change. Provider-supplied keys land in `~/.servonaut/keys/<name>` at
mode 0600.

Threat-model + design notes are pinned in the codebase via inline
docstrings on `services/secret_provider.py`,
`services/bitwarden_provider.py`, and
`services/secret_provider_resolver.py`.

### Database credential vault

The same secret store also backs a **database credential vault**: scan a server
for the DB credentials its apps already use — `.env` / `DATABASE_URL` (including
`DATABASE_URL_PROD` / `_STAGING` variants), `wp-config.php`, `configuration.php`,
Magento `env.php`, and `docker-compose` `environment:` blocks, with a read-only
`sudo -n` fallback so root-owned files and containerized stacks are covered.
Store the password under a per-site label and the `db_processlist` /
`db_top_queries` tools resolve it by name — the password never lands in your
config or in an AI agent's context. A **Secrets → DB coverage** view lists which
instances are covered per site, with in-place label and remove.
[Full docs](docs/db-credential-vault.md)

## Development

```bash
# Run directly (primary dev workflow)
PYTHONPATH=src python3 -m servonaut.main

# Run with debug logging
PYTHONPATH=src python3 -m servonaut.main --debug

# Install editable
pip install -e .

# Update pipx installation after changes
pipx install . --force
```

```bash
# Run tests
pip install -e ".[test]"
pytest
```

See [Architecture](docs/architecture.md) for codebase structure and design patterns.

## Troubleshooting

See [Troubleshooting Guide](docs/troubleshooting.md) for help with SSH connections, changed host keys, bastion hosts, key management, AWS credentials, and going back from a release candidate.

## Runtime Files

All runtime files are under `~/.servonaut/`:

| Path | Purpose |
|------|---------|
| `config.json` | Main configuration |
| `backups/` | Configuration backups: the last 5 saved versions, and the last 3 copies taken before an upgrade to a newer configuration format. List and restore them with `servonaut --list-backups` and `servonaut --restore-backup` |
| `cache.json` | Cached AWS instance list |
| `ovh_cache.json`, `hetzner_cache.json` | Cached OVHcloud and Hetzner Cloud server lists (when configured) |
| `keywords.json` | Scan results store |
| `command_history.json` | Saved commands and command history |
| `chats/` | AI chat conversation history |
| `known_hosts` | SSH host keys recorded on first connect (see [SSH host-key verification](docs/configuration.md#ssh-host-key-verification)) |
| `keys/` | Private SSH keys fetched from your secrets backend (for example Bitwarden Secrets Manager) so SSH can use them, mode `0600` |
| `tmp/` | Short-lived private key files for a single SSH connection (for example a key read from Bitwarden), removed after use |
| `auth.json` | OAuth tokens for servonaut.dev, mode `0600`, atomic writes |
| `secrets.json` | Local secret store, mode `0600` (the default secrets backend) |
| `bw_ssh_refs.json` | Saved Bitwarden SSH key references: item IDs only, never key material |
| `sync_key_probe.json` | Check value that confirms your config-sync passphrase (passphrase accounts only); holds neither the passphrase nor the key |
| `ip_ban_audit.json` | IP ban audit trail |
| `mcp_audit.jsonl` | MCP server audit trail |
| `aws_audit.jsonl`, `hetzner_audit.jsonl`, `ovh_audit.json` | Audit trails of server lifecycle actions (create, start, stop, delete, …) per provider |
| `audit_queue.json` | Team audit events waiting to be sent to servonaut.dev |
| `team_policy.json` | The last verified agent rules of each of your teams, mode `0600`, checked again whenever they are read (see [Team agent rules](docs/team-agent-rules.md)) |
| `memory/` | Server-memory store: `<provider>/<instance_id>/<module>.json` per probed server, plus `index.json` |
| `memory/sync_queue.jsonl` | Pre-encryption envelopes waiting to be pushed to servonaut.dev. Replayed on next bootstrap; deleted after a successful drain. Only present while Memory Sync has unsent work. |
| `memory/keys.json` | Memory Sync keypair for an account that keeps its key under a passphrase; the private key is stored encrypted with your passphrase. Not used once the key is kept in your vault |
| `memory_scan_state.json` | When the background fleet memory scan last ran |
| `exports/` | Signed server-memory exports |
| `transfers/` | Local side of relay file transfers: the relay reads and writes local files only here |
| `voice_models/` | Downloaded voice models (the batch speech model uses the Hugging Face cache instead) |
| `relay.pid` | Background `servonaut connect --bg` PID (when running) |
| `relay.lock` | Advisory flock shared between the TUI's in-process listener and `--bg`, carries `{pid, mode, acquired_at}` |
| `relay-control.json` | How to reach the TUI's relay listener, so `servonaut connect --force-bg` can take it over |
| `logs/servonaut.log` | Application log, rotated at 2 MB with 5 older files kept |
| `logs/relay.log` | Relay lifecycle events (one JSON line per event, secrets redacted) |
| `logs/native_stderr.log` | Messages that native libraries (audio, speech) print directly, kept out of the TUI |
| `logs/servonaut_*.sh` | Temporary wrapper scripts for SSH sessions opened in a new terminal window |

## Logging

Logs are always written to `~/.servonaut/logs/servonaut.log`. Use `--debug` for verbose stderr output.

When SSH fails, the terminal window stays open showing the error and exit code.

## Listed on

[![servonaut MCP server](https://glama.ai/mcp/servers/zb-ss/servonaut/badges/card.svg)](https://glama.ai/mcp/servers/zb-ss/servonaut)

Also published to the official [MCP Registry](https://registry.modelcontextprotocol.io) as `dev.servonaut/servonaut`.

## License

This project is licensed under the MIT License — see the [LICENSE](LICENSE) file for details.
