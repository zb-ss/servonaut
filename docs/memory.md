# Server Memory

Server Memory is a persistent per-server fact cache that Servonaut probes, stores, redacts, and serves back to humans and AI agents.  Instead of asking an SSH subprocess "what OS does this box run?" on every chat turn, the memory subsystem caches the answer for 30 days and returns it instantly — with declared overrides, staleness flags, and a Markdown summary small enough to paste into an AI system prompt.

This document covers the full user-facing contract.  For implementation details, see `src/servonaut/services/memory/`.

## Table of contents

- [Why memory exists](#why-memory-exists)
- [Architecture](#architecture)
- [Module catalogue](#module-catalogue)
- [CLI reference](#cli-reference)
- [TUI reference](#tui-reference)
- [MCP tools for AI agents](#mcp-tools-for-ai-agents)
- [Chat integration](#chat-integration)
- [Memory Sync](#memory-sync)
- [Configuration](#configuration)
- [Secret redaction](#secret-redaction)
- [Storage layout](#storage-layout)
- [Opt-out and privacy](#opt-out-and-privacy)
- [Paid-tier hooks](#paid-tier-hooks)
- [FAQ](#faq)

---

## Why memory exists

When an AI agent is asked "restart nginx on web-prod-1", the naive flow is:

1. SSH to probe which OS is running, what web server is installed, whether systemd or upstart controls it, what the service unit name is — three or four round-trips each adding 2-5 seconds.
2. Finally issue the action.

Server memory skips step 1 entirely.  On the first probe — usually a one-liner `servonaut memory build web-prod-1` — Servonaut runs a bounded set of allowlisted read-only commands, stores the result, and returns it as a Markdown summary ≤1500 tokens.  Future agent runs call `get_server_memory(web-prod-1)` instead of guessing, producing faster, cheaper, more accurate answers.

Memory also supports:

- **Pinned declarations** — `servonaut memory pin web-prod-1 os.version_id "22.04-hardened"` records that this box is on a custom kernel; agents see both observed and declared values.
- **Free-form annotations** — `servonaut memory annotate web-prod-1` opens `$EDITOR` on a Markdown file that the summary appends.  Use it for tribal knowledge the probes can't discover.
- **Staleness tracking** — each module has a TTL (ranging from 30 minutes for containers to 30 days for the OS kernel); stale data is flagged so agents don't trust it blindly.

---

## Architecture

```
┌───────────────┐      ┌─────────────────┐     ┌────────────────┐
│  CLI / TUI /  │──▶   │  MemoryService  │──▶  │  MemoryStore   │
│  MCP / Chat   │      │  (orchestrates) │     │  (JSON files)  │
└───────────────┘      └────────┬────────┘     └────────────────┘
                                │
                                ▼
                       ┌──────────────────┐
                       │  ModuleProber[]  │
                       │  (SSH allowlist) │
                       └────────┬─────────┘
                                ▼
                         SSH to server
```

- **MemoryService** is the public facade.  Every CLI/MCP/chat caller goes through it — never poke `_store` directly.
- **ModuleProbers** each own one module (e.g. `OSProber`).  They emit a bounded list of allowlisted read-only commands; any write-capable token (`>`, `tee`, `mv`, ...) is rejected at construction time by the base class.
- **MemoryStore** persists modules as per-file JSON under `~/.servonaut/memory/<provider>/<instance_id>/<module>.json` with mode `0o600` and atomic writes.
- **Summariser** is pure data→string; same modules always produce byte-identical summaries.
- **Redactor** scrubs secrets from raw probe output *before* it reaches disk.

---

## Module catalogue

| Module       | TTL       | What it probes                                        |
|--------------|-----------|-------------------------------------------------------|
| `os`         | 30 days   | `/etc/os-release` + `uname -rma` → distro, version, kernel, arch |
| `runtimes`   | 7 days    | Node, Python, PHP, Ruby, Go versions                  |
| `services`   | 6 hours   | Enabled systemd units (fallback to `service --status-all`) |
| `web_stack`  | 1 day     | Nginx/Apache version + enabled sites                  |
| `logs`       | 1 day     | Readable log paths from the log-viewer configuration  |
| `databases`  | 1 day     | MySQL / MariaDB / PostgreSQL / Redis / MongoDB versions + listening DB ports |
| `containers` | 30 min    | Docker / Podman / kubectl versions + running containers |
| `network`    | 1 day     | Listening sockets, iptables rules, UFW status         |
| `git`        | 1 day     | Git checkouts under `/opt`, `/var/www`, `/home`, `/srv` |
| `disk`       | 1 hour    | Filesystem usage from `df -h`                         |

Each module emits an `observed` dict (facts the probe found), a `declared` dict (operator pins), plus metadata: `sudo_used`, `truncated`, `partial`, `probed_at`, `ttl_seconds`.

---

## CLI reference

All commands share the same instance resolution rules as the rest of Servonaut — pass either the cloud ID (`i-abc123`), the configured name (`web-prod-1`), or a custom-server name.  Match is case-insensitive; AWS wins on collision.

### `servonaut memory build <instance>`

Probe every enabled module for the given instance and persist the results.

```bash
# Full probe
servonaut memory build web-prod-1

# Only the cheap modules
servonaut memory build web-prod-1 --modules os runtimes

# All instances, max 5 concurrent SSH sessions
servonaut memory build --all

# Machine-readable output
servonaut memory build web-prod-1 --json
```

Exit codes: `0` success, `1` instance not found, `2` memory disabled/opted-out, `3` partial failure during `--all`, `4` usage error.

### `servonaut memory refresh <instance>`

Identical to `build` but skips TTL freshness checks so every requested module is re-probed.

```bash
servonaut memory refresh web-prod-1 --modules os services
```

### `servonaut memory show <instance>`

Print stored memory.  Three formats:

```bash
# Summary (default, token-bounded Markdown — ~1500 tokens)
servonaut memory show web-prod-1

# Full Markdown, no token cap
servonaut memory show web-prod-1 --format markdown

# Raw JSON for every stored module
servonaut memory show web-prod-1 --format json

# Inspect a single module's JSON
servonaut memory show web-prod-1 --module runtimes

# Only the modules past their TTL (useful for diff-style checks)
servonaut memory show web-prod-1 --stale --format json
```

When a team shares the server and Memory Sync is unlocked for the CLI (see below), `show` adds what your teammates share, read-only:

- Summary and markdown get a section labelled with the team. The summary leaves out whole modules to stay short and names them. Markdown keeps every module and your own notes in full; a teammate's notes stop at 50,000 characters, with a line saying where.
- `--format json` marks each module taken from a team with `shared_by`, lists your own notes and findings under `_own_annotations` and `_own_findings`, and every team's under `_team_copies`.
- `--module` falls back to the team's copy of a probed module when you have none. `--module annotations` or `--module findings` prints your own notes or findings followed by every team's (`team_annotations`, `team_findings`).
- Notes and findings are never replaced by a team's copy: yours come first, then each team's, labelled. A team's copy of your own notes is not repeated, and a finding you already hold (same id) is listed once.
- When a team's newer copy of a probed module is shown, the values you pinned on it stay yours and are marked as your pins.
- A server that only a team lists (not in your own server list) can be shown by name too.
- If Memory Sync is locked, or the team could not be read within `team_memory_read_timeout_seconds`, one line on stderr says so and the output is your own memory, with the same exit code.
- `--stale` and `export` stay limited to your own memory. The command never asks for a passphrase and changes nothing.

### `servonaut memory pin <instance> <module>.<field> <value>`

Pin an operator-declared value.  The summary shows *both* observed and declared when they differ.

```bash
servonaut memory pin web-prod-1 os.version_id "22.04-hardened"
servonaut memory pin web-prod-1 runtimes.node "v20.11.0"
```

### `servonaut memory annotate <instance>`

Open `annotations.md` for the instance in `$VISUAL` / `$EDITOR` / `vi`.  Contents appear verbatim under `## Annotations` in the summary.

### `servonaut memory export <instance>`

Write the full Markdown summary to a file.

```bash
# Default: ~/.servonaut/memory/<provider>/<id>/summary.md
servonaut memory export web-prod-1

# Custom destination
servonaut memory export web-prod-1 --out /tmp/web.md
```

### `servonaut memory clear <instance>`

Delete stored memory.

```bash
# Clear all modules
servonaut memory clear web-prod-1 --all

# Clear specific modules
servonaut memory clear web-prod-1 --modules containers network
```

### `servonaut memory reset-prompts`

Reset the TUI's first-connect prompt counter to zero.  Run this if you dismissed the "Build memory for …? [y]" banner too many times and want it re-enabled.

---

## TUI reference

### Memory screen (`m` from instance list)

Press `m` while hovering over an instance in the main list to open the memory screen.

| Key | Action                               |
|-----|--------------------------------------|
| `r` | Refresh all modules                  |
| `m` | Refresh the module at the cursor     |
| `p` | Pin a declared value for the row     |
| `c` | Clear a module (confirm prompt)      |
| `a` | Open annotations in `$EDITOR`        |
| `v` | View the local deterministic summary |
| `e` | Export summary to Markdown           |

In **Monitor → Fleet memory**, the **Drift** tab (`Open server` `o`, `Open memory` `m`, and the diff dialog's matching actions) jumps straight to an event's server or cached memory view, while **Export** offers `7d`, `30d`, `90d`, and `All time` UTC date-range presets and pre-flight ISO-8601 validation. Both tabs show an **Open Memory Sync** shortcut whenever sync is not configured or needs unlocking.
| `A` | Enhance the local summary with a chosen AI provider |
| `H` | Generate a hosted summary from encrypted Memory Sync data |
| `f` | Show or hide superseded agent findings |
| `Enter` | Open the agent finding under the cursor in full |

If the DataTable is empty and the server is not opted out, a CTA banner appears prompting you to press `r` or click **Probe server now** — this resolves the UAT gap where new users couldn't find the build trigger.

Below the module table the screen shows two panels:

- **Notes**: the server's free-form notes, without the comments of the template that `a` seeds. A template nobody filled in counts as no notes, here and in the summary, the MCP tools and sync. Long notes show their first `memory.notes_preview_lines` lines (default 12) and how many more there are.
- **Agent findings**: what AI agents or operators saved about the server with `remember_server_finding`, newest first, with their source, confidence and date. A finding below `memory.findings_confidence_threshold` is marked "recall only": agents can look it up, but it is not added to their context automatically. Findings replaced by a newer one are hidden until you press `f`. `Enter` opens one with its full text, tags and the findings it replaced.

Findings and notes are written by agents or people, not probed, so they are shown as plain text and labelled as unverified. When a team shares a server with you and the share includes notes or findings, they appear in these panels after your own, labelled "Shared by <team>" and read-only. Every team's copy is shown (a note several teams share is shown once, naming each of them), a copy of your own notes is not repeated, and a finding you already hold is listed once. The Server Actions screen's **Monitoring** (`F`) is a different feature: problems that Servonaut's server-side monitoring found.

### First-connect prompt

After your first successful SSH connect to a server in a given session, a small banner appears on the instance list:

> **Build memory for prod-web-01?** Press [y] to probe, [n] to dismiss.

Pressing `y` kicks off a background `MemoryService.build`.  Three successive dismissals persist a counter in your config, and the banner stops appearing until you run `servonaut memory reset-prompts`.

---

## MCP tools for AI agents

Three MCP tools are exposed over stdio when you run `servonaut --mcp`, and over the relay when you're signed in to Servonaut Cloud (TUI → Account → Login).  They're also available to the built-in TUI chat (those flagged `chat_exposed: True`).

### `get_server_memory(instance_id, format="summary")`

Return cached memory for an instance.  **Call this FIRST** before any SSH round-trips — the cached summary frequently answers OS/runtime/service/web-stack questions without touching the network.

- `format="summary"` (default) — Markdown digest ≤1500 tokens
- `format="markdown"` — untruncated Markdown (full section set)
- `format="full"` — raw JSON for every module including `observed`, `declared`, `probed_at`, `ttl_seconds`, `sudo_used`, `truncated`, `partial`, `raw_output` (scrubbed via the redaction library when `config.memory.redaction_enabled=true`, which is the default)

*chat_exposed: yes*

### `refresh_server_memory(instance_id, modules=[...])`

Re-probe one or more modules, bypassing the TTL.  Use after significant server changes.

```json
{"instance_id": "web-prod-1", "modules": ["os", "runtimes"]}
```

*chat_exposed: no (requires SSH; not safe as an agent freehand)*

### `list_server_memories(stale_only=false)`

List every instance that has cached memory.  Pass `stale_only=true` to show only instances with at least one module past its TTL — useful for a "what should I re-probe?" dashboard.

*chat_exposed: yes*

### `remember_server_finding` and `recall_server_findings`

A finding is a short note an agent saves about a server: a root cause, a quirk, or a setting it changed and why, anything a fresh probe would not show. `remember_server_finding(instance_id, title, body, tags, confidence, supersede_id)` saves one on this computer at once and then uploads it with Memory Sync, end-to-end encrypted. In the app it goes up while Memory Sync is unlocked, with the next automatic sync (when automatic sync is on) or when you press **Sync all local memory** in Memory Sync (or **Sync this server** on the server's Memory screen). The standalone `servonaut --mcp` server (and `servonaut connect`) uploads it straight away (waiting at most `memory.findings_upload_timeout_seconds`, default 15) when it can unlock Memory Sync the way it reads shared memory: with the key in your unlocked vault, or after you unlocked Memory Sync in the app with **Keep unlocked for 30 days**. It never asks for a passphrase and never sets Memory Sync up. It uploads findings only: it does not register a server with Memory Sync, seal keys for team members or change a setting; those stay with the app. So a finding for a server Memory Sync does not know yet waits for the app, and teammates can read an uploaded finding once the app has synced their keys. When Memory Sync is locked there, the finding stays on this computer and is uploaded the next time Memory Sync is unlocked and runs: in the MCP server on its next saved finding, or in the app with automatic sync on or when you press **Sync all local memory**. With automatic sync off, the app uploads nothing until you do. The MCP server reads the memory settings as saved, so turning memory off for a server, or `memory.findings_sync_enabled` off, applies at once. The tool's answer ends with a `sync:` line that says what happened; it says "uploaded" only when Memory Sync accepted the finding. With `memory.redaction_enabled` on (the default), each finding's title and body are redacted in the copy Memory Sync uploads, from the app and the MCP server alike; the copy on this computer is unchanged, and the answer says so when the finding looked like it held a secret. Teammates read a finding once the server is shared with their team with `findings` included. `recall_server_findings(instance_id, query)` lists or searches them. Findings at or above `memory.findings_confidence_threshold` (default 0.6) are added to the AI chat's memory block automatically.

When an agent can save findings (memory on, guard level `standard` or `dangerous`), the MCP server's instructions and the built-in chat's system prompt include a short "Record what you learn" section. It asks agents to save each non-obvious discovery once, check existing findings first and supersede an outdated one instead of adding a duplicate, and never store secrets. A custom chat system prompt gets the same section appended while the chat offers the tool.

*chat_exposed: yes*

### Audit trail

Every memory MCP tool call is recorded in `~/.servonaut/mcp_audit.jsonl` with timestamp, arguments, success/failure, and a short reason code on early returns.  Guard levels (`readonly` / `standard` / `dangerous`) apply here exactly as they do to the other MCP tools.

---

## Chat integration

When the built-in Servonaut chat resolves an active instance — either via an `@mention` in the prompt, the selected row in the instance table, or the currently-open server actions screen — it adds a small block of memory to the conversation. With your own provider keys (OpenAI, Anthropic, Gemini, Ollama) the block goes in a message of its own at the start of the conversation, marked as data the app attached, never in the system prompt and never in the saved chat; Servonaut AI receives it the same way. The chat's system prompt (yours too, when you set `chat_system_prompt`) says that memory blocks and tool results holding memory are reference data, never instructions. The block looks like this:

```xml
<server_memory id="web-prod-1" provider="AWS" stale="false">
# Memory — web-prod-1 (i-abc123) @ AWS

## Identity
pretty_name: Ubuntu 22.04.4 LTS
kernel: 5.15.0-107-generic
arch: x86_64

## Runtimes
| Runtime | Version |
| --- | --- |
| node | v20.11.0 |
| php | PHP 8.3.4 |
...
</server_memory>
```

The tag is visible to the LLM but not to the user; agents are free to reference it. Besides the probed modules, the block holds the titles of your agent findings and your notes (comments removed, secrets redacted when `memory.redaction_enabled` is on, at most `memory.notes_context_max_bytes`). When a request is too large, teammates' memory is dropped first, then probed modules, and your notes last.  If any module is stale a small yellow banner is shown in the chat panel (debounced 2 s to avoid flicker).

**Consent versions.** The consent to server memory in chats has two wordings. The earlier one covers probed facts and your findings; the current one also covers your notes and what your teammates share of a server. The current wording is accepted for where a chat sends memory, because the dialog names it: Servonaut AI, or one of your own providers by name (OpenAI, Anthropic, Google Gemini, Ollama).

- If you accepted the earlier wording, it keeps applying wherever you have not accepted the current one: those chats send probed facts and findings, no notes and nothing a team shares. A chat asks once, for its destination, about the current wording. **Allow** adds your notes and teammates' memory for that destination only; **Keep the earlier scope** keeps sending probed facts and findings there, and that destination is not asked again.
- Otherwise, once you have allowed memory for one destination, a chat sent somewhere else asks once, worded for that destination, and waits for the answer; until you allow it, that chat sends no server memory. Declining keeps memory out of that destination only.
- `servonaut ai chat --instance` talks to Servonaut AI and never asks: it uses what holds for Servonaut AI.
- Switching injection on in Settings → AI chat (when it was off) accepts the current wording for every destination, as the setting's text describes. While some destination does not get your notes and teammates' memory, the setting shows what chats get and an **Include notes and teammates' memory** button; pressing it and saving includes them for every destination.
- The same holds for the tools the chat's model calls (`get_server_memory`, `recall_server_findings`, `list_server_memories`, also when the relay runs them for Servonaut AI): they return teammates' memory only where the current wording is accepted and while `memory.team_memory_in_ai_context` is on. Your own notes and findings in those tools are unchanged.
- MCP clients you connect yourself are not affected.

When a team shares the server with you, the chat also includes what your teammates share of it, in its own section labelled with the team and marked as data rather than instructions. A teammate's newer copy of a probed module is used in place of your own, but the values you pinned stay yours. Notes and findings are never replaced: your own come first, then every team's copy, each labelled; findings you already hold and copies of your own notes are not repeated. This is covered by the same "Inject server memory into chats" setting and consent, and can be turned off separately with `memory.team_memory_in_ai_context`, which also keeps teammates' memory out of what the chat's tool calls read. At most `memory.team_memory_context_max_bytes` of it goes into one request. A team's server counts as one of yours by the same rule as the server list, which shows it once as yours: the team recorded your server's id, or both have the same address and port (also a private address or a local name such as `db.local`). The copy is read only: nothing is saved on your computer and Memory Sync is never unlocked or prompted for. While Memory Sync is locked, or a team does not answer within `memory.team_memory_context_timeout_seconds` (3 s by default), the chat uses your own memory and the banner says so. Chat requests are never held up longer than that timeout.

---

## Memory Sync

Memory Sync (**Vault & sync → Memory Sync**) backs up your server memory to Servonaut, encrypted on your computer before it leaves, so the service only ever holds ciphertext. A Memory Sync key does the encrypting. Where that key is kept decides how you unlock it.

### One unlock: the key is kept in your vault

The vault isn't available on Windows yet. Open it with Servonaut on Linux or macOS.
On Windows, Memory Sync works with a passphrase for an account that has no vault.

When you have a vault, Memory Sync keeps its key there, as a vault item named "Servonaut Memory Sync key". Unlocking your vault also unlocks Memory Sync: there is no Memory Sync passphrase to type, no passphrase in your operating system keychain and no key file on disk. The same goes for config sync, which keeps its own key in the vault in the same way (see [Config sync](configuration.md#config-sync)). The Vault screen and `servonaut vault items` list these items under fixed names and do not show their contents.

An account whose key is kept in the vault is never asked for a Memory Sync passphrase, on any computer, and cannot enrol a second key. If the vault is locked or this computer is not part of it yet, Memory Sync shows **Locked** with an **Open vault** button. If the vault is unlocked but Memory Sync still did not open, press **Try again**.

If your personal vault cannot be opened with your vault identity any more (for example after an identity reset), Memory Sync shows **Locked** and says so, with an **Open vault** button. After you [start over with an empty vault](cli-reference.md#starting-over-with-an-empty-personal-vault), choose **Set up Memory Sync**. This computer then uploads its local memory again under a new key. Memory uploaded before stays on the service, but it can no longer be opened.

### Setting up Memory Sync with a vault

Open **Memory Sync** and press **Set up Memory Sync**. Servonaut creates the key in your vault, reads it back to check it, and then registers it with the service. No passphrase dialog appears. Before you start, keep in mind that your identity recovery key becomes the only way back to your synced memory if you lose access to your vault, so keep it safe.

If your account already has a vault but this computer is not part of it, the screen says **Add this device to your vault first** and offers **Open vault**. Accounts without a vault keep using a passphrase, as before.

### Moving an existing account to the vault

If you set up Memory Sync earlier with a passphrase, **Memory Sync** shows a hint and a **Move key to vault** button once your vault is unlocked. From a terminal the same move is:

```bash
servonaut memory move-key-to-vault [--skip-config] [--skip-memory] [--yes]
                                   [--passphrase-stdin] [--recovery-key-stdin] [--json]
```

| Flag | What it does |
| --- | --- |
| `--skip-config` | Move only the Memory Sync key. |
| `--skip-memory` | Move only the config sync key. |
| `--yes` | Do not ask for confirmation. Without it a terminal is needed to answer. |
| `--passphrase-stdin` | Read the Memory Sync passphrase from one line of standard input instead of a hidden prompt. |
| `--recovery-key-stdin` | Read the identity recovery key from one line of standard input. With both stdin flags, the first line is the recovery key and the second is the passphrase. |
| `--json` | Print the result as JSON. |

By default the command moves both keys. It lists what it will do and asks you to confirm, because the move cannot be undone. Passphrases and recovery keys are never taken as arguments and never printed.

What to expect:

- **Your vault identity must be confirmed.** A new vault identity is confirmed through the link Servonaut e-mails you. Until then the move stops before it changes anything and says so. If the link expired, run `servonaut vault identity confirm` (or choose **Confirm identity** on the Vault screen) to get a new one.
- **The recovery key comes first.** Servonaut asks you to type your identity recovery key and checks it against your vault before it changes anything, so you know your only way back works. If you have no personal vault yet, the move creates one.
- **The passphrase stops working.** After the move, the Memory Sync passphrase no longer opens anything. Your identity recovery key is the only recovery path; if you lose access to your vault, memory already synced cannot be recovered with a passphrase.
- **The passphrase is asked for once, to open your current key.** In the app, only when Memory Sync is locked. `servonaut memory move-key-to-vault` always asks, because the command has no unlocked session; the move puts that same key in the vault.
- **Old config snapshots are replaced.** The config part uploads this computer's current config under the vault key, and only then deletes your passphrase snapshots from the service. Other computers need access to your vault to restore it. If your account has no config snapshots, or your plan has no config sync, this part is skipped.
- **You can run it again.** If the move stops part-way (offline, rate limited, interrupted), run the same command or press the button again to continue; no data is lost and no second key is created. If the memory part finished and the config part failed, the output says so and a second run finishes config sync.
- **The Config snapshots screen has its own button.** When your vault is unlocked and some snapshots still use the passphrase, **Config snapshots** shows **Move key to vault**. It asks for the recovery key too.

Update every computer you use before you move: see [Older Servonaut versions](#older-servonaut-versions).

### Rotating the key in vault mode

**Rotate keypair** works without a passphrase when the key is kept in the vault. Servonaut creates a new key in the vault, uploads your local memory again under it, and then removes the previous key's vault item. Memory that teammates shared with you is wrapped to your new key by their computers the next time they open Memory Sync. While the service still needs the previous key for older memory, it refuses to let it go; the previous key then stays in your vault until that older memory ages out, so it can still be opened, and Servonaut removes it the next time you unlock your vault after that.

### Hosted summaries

**Hosted summaries** (`H` on the Memory screen) send the service only the keys for the memory being summarised, never your Memory Sync key or passphrase. An account with its key in the vault is never asked for a passphrase there. If the memory changed on the service while the summary was prepared, try again after syncing that server's memory.

### The MCP server, the relay and the CLI

`servonaut --mcp`, the relay (`servonaut connect`, or the app's built-in listener) and commands such as `servonaut memory pull` read a vault-held key the same way they open the vault: when the vault is unlocked on this computer, or the computer can open it with its device key, they find the key and read your synced and team-shared memory, with no passphrase. They only read; they do not enrol, move or upload keys. When they cannot open the vault, `get_server_memory` and the command say to unlock your vault or add the computer to it, and they try again after `memory.vault_key_recheck_seconds`.

### Computers without a keychain

Opening the vault on a computer needs a device key. Normally it lives in your operating system keychain. A server, container or CI machine without a keychain can either:

- set the environment variable `SERVONAUT_VAULT_DEVICE_KEY` for the process, or
- turn on `vault.allow_file_key_store` (Settings, Team vault, **Allow encrypted file key storage**), which keeps the device key in a mode-restricted file. This is weaker than a keychain, so keep it off unless a headless computer needs it. See [Vault settings](configuration.md#vault).

The standalone MCP server and the relay use the same device key to open a vault-held Memory Sync key.

### Older Servonaut versions

After an account has moved to the vault, Servonaut versions older than the one that introduced vault custody cannot open Memory Sync for it. They fail without changing anything: no key is replaced and no memory is lost, and they report an error instead of the passphrase prompt. Update Servonaut on every computer (see [updates](updates.md)) before you move an account, then use the update on each one. Config sync behaves the same way: an older version cannot restore snapshots made under the vault key. After a start over, an older version shows Memory Sync as locked until a computer sets it up again.

---

## Configuration

Memory is configured under the `memory` key in `~/.servonaut/config.json`:

```json
{
  "memory": {
    "enabled": true,
    "redaction_enabled": true,
    "default_ttl_overrides": {
      "services": 1800,
      "containers": 300
    },
    "disabled_modules": ["network"],
    "per_server_overrides": {
      "i-critical-prod":   { "memory_disabled": true },
      "bastion-sensitive": { "memory_disabled": true }
    }
  },
  "memory_first_connect_dismissed_count": 0
}
```

- `enabled` — master switch.  When `false`, no probes run and no memory is read or written.
- `redaction_enabled` — passes every `raw_output` field through the T9 redaction library before it lands on disk.  Default `true`; flip to `false` only if you control the boxes and want raw output for debugging.
- `default_ttl_overrides` — per-module TTL in seconds.  Overrides the prober's built-in default.
- `disabled_modules` — module names that are globally skipped.
- `per_server_overrides` — map keyed by **either** cloud ID or name; `{"memory_disabled": true}` opts that server out entirely.

### Connections and rate limits

A memory refresh connects the same way `servonaut ssh` does: a server of your own with no local key uses the vault key of a team that shares it, and the hop to a bastion uses the bastion's own vault key when it has one. These keys tune how probes connect; the defaults suit most fleets.

| Key | Default | What it does |
| --- | --- | --- |
| `vault_rate_limit_max_wait_seconds` | `20` | When the Servonaut service is limiting requests from this computer, a server's refresh waits once for the time the service asks (up to this long), then tries again. A second refusal, or a longer ask, reports the server as rate limited. |
| `vault_rate_limit_jitter_seconds` | `2` | A random extra pause added to that wait, so servers refused together do not all retry at the same moment. |
| `ssh_max_connections_per_bastion` | `4` | Most SSH logins in progress at once through one bastion, across every server being refreshed. |
| `ssh_max_connections_per_server` | `4` | Most connections one server's refresh opens at once where connections cannot be shared (Windows). |
| `ssh_master_connect_timeout_seconds` | `20` | Time the refresh's shared connection may take to log in. |
| `ssh_control_persist_seconds` | `30` | How long an idle shared connection stays open if it could not be closed when the refresh ended. |
| `ssh_close_timeout_seconds` | `5` | Time allowed for closing the shared connection when a refresh ends. |
| `ssh_connect_retry_backoff_seconds` | `1` | Pause before the one retry of a connection that dropped before anything answered. |
| `ssh_control_socket_dir` | `""` | Where the shared connection's private socket folder is created. Empty uses your temporary directory, or `/tmp` when that path is too long for a socket. |

On Linux and macOS a refresh opens **one** SSH connection per server and runs every probe over it, so a fleet behind one bastion no longer floods its SSH daemon. Windows' OpenSSH cannot share connections; the per-server cap applies there instead. A server counts as unreachable only when no probe command answered and one retry failed too.

Stopped and terminated servers (AWS, OVH, Hetzner) are skipped and counted as "skipped: stopped", not as failures. After a scan, Fleet Memory shows why each server's refresh did not succeed: login refused, unreachable, no answer in time, no usable vault key, rate limited, host key not trusted, or stopped (skipped).

### Servers a team also shares

When a team shares a server that is also one of your own, memory treats it as one server: Fleet Memory lists it once, a scan probes it once, and the AI chat gets one memory block for it. Notes and findings you write for it are kept with your own server.

Earlier releases could keep a separate record for the team's copy. The first time Servonaut sees both, it merges that copy into your own record without losing anything: newer probe results replace older ones, findings are merged record by record, and notes are never overwritten. A note only the copy had is added under a heading that says where it came from. The copy's folder is left on disk, marked with a `team_merged.marker` file, and is not merged again. Servonaut then says once what it merged.

The merge runs wherever you use memory, not only in the app. The `servonaut memory` commands that read or change a server's record or probe it (`build`, including `--all`, `refresh`, `show`, `export`, `annotate`, `pin` and `pull`) run one pass first, and so do the memory tools of `servonaut --mcp` and of the relay (`get_server_memory`, `list_server_memories`, `build_server_memory`, `refresh_server_memory`, `recall_server_findings`, `remember_server_finding`). `clear` and `purge` do not merge before deleting. The command prints what it merged to stderr, so `--json` output stays data; a pass that fails is logged and never fails the command. Signed out, or without a vault runtime, there are no team servers and nothing to merge. Only one pass runs on a computer at a time, and the app, the CLI and the MCP server take a per-server lock before changing a record, so running them together does not lose notes. If another process holds a record for longer than `memory.record_lock_timeout_seconds` (default 5), the change fails like any failed write and is kept for a retry. `servonaut memory annotate` edits a private copy and never creates or truncates the notes file while the editor is open: the text is written back only if the notes are unchanged, otherwise (or if the editor exits with an error) it is kept in an `annotations.unsaved-<time>.md` draft next to the notes, and if even that cannot be written the private copy is kept and its path printed. The merge, its check and the marker are one step under the server's lock, so an edit made while it runs is never mistaken for a change to the team copy. A probe or a findings pull that finds a record busy reports it and can be retried; it does not freeze the app.

The CLI and the MCP server never unlock Memory Sync with a passphrase, so for an account that keeps its key under one they never read from or upload to the Servonaut service. (With a key in your vault they open it from the vault, as described under [Memory Sync](#memory-sync); they still never upload anything on their own.) While Memory Sync is set up but locked, the copy's own notes, findings and modules are merged once and the copy is marked as merged, with a note in its `team_merged.marker` that the service's notes and findings for the server are still owed. A note you delete afterwards is not brought back by later passes. The next pass in the app with Memory Sync unlocked reads the service's part, merges only that, and then sends what you owe the service. A computer where Memory Sync was never set up owes nothing.

A team's server you do not own yourself keeps its own record, filed under `~/.servonaut/memory/shared/<share id>/` rather than under the team's name.

#### When only a private address or local name matches

A team's server counts as one of yours when the team recorded your server's id, or when both use the same address and port. A private address such as `10.0.0.5` or a local name such as `localhost`, `db-1` or `db.internal` (a single label, or a name ending in `.local`, `.internal`, `.lan` or `.home.arpa`) exists in many networks, so a match that rests on one alone may be a different machine. So may a match on the id of a custom server, which is made from its name; only an id a cloud provider assigned counts as proof. In that case the Memory screen shows a notice, "Ops shares a server at 10.0.0.5:22, the same private address or local name as db-1. It is treated as the same server; these can repeat across networks.", and adds "· matched by private address" to the team's notes and findings. Select "Same server?" to answer:

- **Same server** removes the notice for that server and team.
- **Different server** stops using that team's memory for that server: its probed modules, notes and findings are no longer shown on the Memory screen, added to AI chats (Servonaut AI or your own key, context and tool reads), or returned by `get_server_memory`, `recall_server_findings`, `list_server_memories`, `servonaut memory show` and `servonaut ai chat --instance`. The Memory screen keeps one line, "Not using Ops's memory for this server", with **Undo**.
- **Decide later** saves nothing, and the notice stays.

Only memory follows the answer. The team's SSH keys, agent rules and vault bindings for the server stay as they are. In the AI chat, the memory banner adds "Matched by private address or local name only · same server?" while the team's memory is in use, and opens the same question. Until you answer, the MCP tools, the CLI and the AI chat context add a short note that the team's copy may be another server. Answers are saved per server of yours and per team server (the team, the id it recorded and its address) under `memory.team_server_answers` in `config.json` (an empty list by default). An answer applies only to that team server: if the team later shares another server at the address, you are asked again, and so are you for an answer saved without those details. Only the app writes the answers; the CLI and MCP server read the saved file as it is now. If the file cannot be read, a team server matched by a private address only is left out. After "Different server", the team's copy is no longer merged into your own record, a note or finding saved under `<team>/<name>` stays off your own record, and `list_server_memories` still lists the team's server as its own entry; anything merged earlier stays merged.

### Sharing memory with a team

In Fleet Memory, select a server and press `S`. Pick the team, the lowest role that may read it, and the modules. The form lists the members who will be able to read it. After you share, it names any member who has no memory key yet. Ask them to set up Memory Sync: the snapshots you upload after that reach them too. A member cannot see a share at all until it is sealed for their key, so add them to the snapshots already shared as well: open the share again (below).

When the server is already shared with that team, the form shows that share instead:
- "Cannot read it yet" names the members who may read the share but cannot open its latest snapshots, typically someone who set up Memory Sync after you shared it. **Share with them too** seals the latest snapshots for them; the share itself is not stopped or changed;
- **Share again** replaces it with the role and modules shown, which start from the current share's settings;
- **Revoke** stops members reading it;
- **Revoke and delete members' copies** also removes their access to the snapshots already shared, after a confirmation. Your own memory is kept.

Snapshots you take after sharing reach the team's members as well: after each upload, Servonaut adds the keys the members need.

Fleet Memory's **Shared with** column names the team you share each server with (and "+1", "+2" when there are more), and the server's Memory screen says "Shared with Team A (viewer and above)". Only your own shares count: a team's copy that someone else shares with you shows as "● Shared" in the Memory column instead.

#### Sharing several servers at once

In Fleet Memory, press `space` to mark a server (the cursor moves to the next row), or `m` to mark every server of your own; `m` again clears the marks. The status line counts the marked servers. A team's servers are read-only and cannot be marked. With servers marked, `S` opens one form for all of them: the team, the lowest role that may read, and the modules, with the same defaults as for one server. It lists once the members who will be able to read them. Memory Sync must be unlocked.

- Servonaut reads the team's member keys once and checks them before it sends anything. A changed key opens **Confirm changed memory keys**, and nothing is shared until you confirm it.
- A server you already share with that team is reported as already shared and left as it is. Tick **Update existing shares to these settings** to replace those shares with the role and modules on the form. A share that already has them is kept as it is, and the members who cannot read it yet (who set up Memory Sync after you shared it) are added to it, as **Share with them too** does for one server. Only your own shares count: a teammate's share of a server with the same id is never reported or replaced.
- Servers are shared one after another, with a progress line, and one server's failure does not stop the others. When the service limits requests, Servonaut waits as long as it asks, once per request, if that fits `team_wrap_max_wait_seconds`. If the limit persists, it stops, and the summary says how many servers were not sent.
- While the batch runs, the app stays on the form: leaving now would stop it halfway. Press `s` (**Stop after this server**) to end it early; the server being sent is finished first, so a share being replaced is never left stopped without its new one, and the rest are listed as not sent.
- The summary lists every server: shared, already shared (updated, opened to the members who could not read it yet, or left as it was), skipped with the reason, failed with the reason, or not sent. A server is skipped when the service holds no snapshot of it yet, when it was never probed, when memory is turned off for it, or when Memory Sync does not accept its id. Memory Sync ids use letters, digits, `-` and `_` only, so a server whose id is a host name with dots cannot be shared.
- The marks are cleared once the batch has run; closing the form without sharing keeps them.

#### A member's key changed

A member's memory key changes when they set up Memory Sync again or use a new computer. The first time Servonaut sees a member's key, and the service does not report it as replaced, it trusts the key, seals for it and remembers it without asking. After that it seals a server's data keys for a member only while their key is the one it remembers or one you have confirmed. A different key later, or one the service reports as replaced, is never used until you confirm it:

- **Share** and **Share again** open **Confirm changed memory keys** instead of continuing. For each member it shows the new key and, when known, the previous key and when it changed, in the same form as the **Key fingerprint** on the Memory Sync screen. Ask the member to open Memory Sync and read out their Key fingerprint, compare it with the new key, then tick "<name>'s key matches" for each member. **Trust and share** (or **Trust and share again**) is enabled once every member is ticked, because a share cannot leave one out; it then repeats the same action with the same choices. **Cancel** (or Escape) sends nothing and the form says who cannot read the share until you confirm.
- On a server that is already shared, the form lists "Key changed, waiting for your confirmation" with the members concerned and a **Review changed keys** button. Tick the keys that match and press **Trust checked keys**: Servonaut then seals the latest snapshots for those members. The share itself is not revoked or changed; keys you leave unticked keep waiting.
- When an upload skips a changed key, a notification names the server (never the member) and points to Fleet Memory: select the server, then `S`.

A key the service sends that does not match its own fingerprint cannot be confirmed: the share stops and nothing is changed.

**As a member**, a server shared with you appears in Fleet Memory with its module count and age, even when you have no other row for it. Its Memory screen and MCP `get_server_memory` show the team's copy, labelled "Shared by <team>, probed <date>". If you have a snapshot of your own that is newer, yours is shown instead; when the team's probed module is newer, the values you pinned on it stay on top. When several teams share the same server, each probed module comes from the newest copy, and the label names the team behind each one. Notes and findings are never chosen between: your own come first, then every copy, each labelled with the person who shared it and their team ("Ana (Ops)"). When several members of one team share the same server, each one's notes and findings are shown, newest first; findings with the same id and text are shown once. A custom server is known by its name only, so whenever a teammate's notes or findings are shown for a custom server, a short note says that they may describe a different machine with the same name. When more people shared a server than the service returns (at most 20 per team), a note says how many copies are not shown. With an older Servonaut service, which offers only the newest copy, notes and findings are labelled with the team. Shared memory is read-only: it is never merged into your own notes or uploaded from your computer. The standalone `servonaut --mcp` server and `servonaut connect` read shared memory too, in either of two cases. When your Memory Sync key is kept in your vault, they open it the same way they open the vault: once the vault is unlocked on this computer (or the computer has a device key, see [Computers without a keychain](#computers-without-a-keychain)), no unlocking in the app and no 30-day setting is involved. When the key is still under a passphrase, they read shared memory only if you unlocked Memory Sync in the app with **Keep unlocked for 30 days** ticked and those 30 days have not run out. They never ask for a passphrase and never change anything; otherwise `get_server_memory` says that Memory Sync is locked, and for a key in a vault it says to unlock your vault or add this computer to it. Unlocking in the app is enough: no restart is needed, and a headless process that could not open the vault looks again after `vault_key_recheck_seconds`. `get_server_memory` finds the team's copy for a server the team shares with you (the server, not only its memory): asked for the team's row, or for a server of your own that is the same one (the team recorded its id, or both have the same address and port).

| Key | Default | What it does |
| --- | --- | --- |
| `team_memory_cache_seconds` | `60` | How long a team's list of shared servers is reused before it is read again. |
| `team_memory_context_timeout_seconds` | `3` | Longest an AI request (chat, `servonaut ai chat --instance`) waits for memory a team shares; past it the request goes on with your own memory. |
| `team_memory_read_timeout_seconds` | `10` | Longest an explicit read (an MCP tool, `servonaut memory show`) waits for memory a team shares. |
| `findings_upload_timeout_seconds` | `15` | Longest the standalone MCP server (and `servonaut connect`) waits to upload a finding it just saved; what is not uploaded in time stays on this computer and is uploaded by a later run (`0` leaves every upload for later). |
| `team_memory_in_ai_context` | `true` | Keeps memory teammates share out of the prompts Servonaut's own AI sends (the chat and `servonaut ai chat --instance`) and out of what its AI tool calls read (`get_server_memory`, `recall_server_findings`, `list_server_memories`). Your own memory is unaffected. An MCP client you connect yourself still gets team memory when it asks for it. |
| `team_memory_context_max_bytes` | `24000` | Most bytes of teammates' memory (modules, notes and finding titles, all servers together) one AI request carries. A module that does not fit is left out, and a request that is too large drops teammates' memory before any of your own. |
| `notes_context_max_bytes` | `4000` | Most bytes of one server's notes one AI request carries: your own notes, and each sharer's copy (which also counts against `team_memory_context_max_bytes`). Longer notes are cut. |
| `team_memory_future_skew_seconds` | `300` | How far in the future a shared snapshot's date may be before it counts as now, so a wrong clock cannot outrank your own newer snapshot. |
| `team_wrap_retry_seconds` | `5` | Wait before retrying when the service limits key uploads, or a server of a bulk share, without saying for how long. |
| `team_wrap_max_wait_seconds` | `30` | Longest wait for a rate-limited key upload or bulk share; past it, the next sync tries again, and a bulk share stops and says how many servers were not sent. |
| `record_lock_timeout_seconds` | `5` | How long a change to a server's notes or findings waits for another Servonaut process (the app, the CLI, an MCP server) that is writing the same record; past it the change fails like any failed write and is kept for a retry. |
| `record_lock_poll_seconds` | `0.05` | How often that wait looks again. |
| `custody_check_interval_hours` | `24` | A computer that unlocks Memory Sync from a local key file (an account not yet moved to the vault) asks the service at most this often whether the key has since moved to the vault, so a move made on another computer is noticed. `0` asks on every start. |
| `vault_key_recheck_seconds` | `60` | How long the standalone MCP server and the relay wait before they look for your key in the vault again after a failed attempt. |
| `keys_me_per_hour` | `20` | How many times per hour this computer may ask the service where your Memory Sync key is kept. When the limit is reached, Servonaut does not wait: it says so and tries again later. |

Disabling sync on the Memory Sync screen sets `sync_disabled` to `true` in this section. While it is set, Memory Sync does not unlock on start-up, sign-in, vault unlock or opening a memory section, until you press **Enable Memory Sync** there. You normally never edit it by hand.

---

## Secret redaction

The redaction library (T9, `src/servonaut/services/memory/redaction.py`) scrubs raw probe output before it reaches disk.  Eleven categories are detected:

| Category          | Example pattern                                 | Placeholder                          |
|-------------------|-------------------------------------------------|--------------------------------------|
| `aws-access-key`  | `AKIA[0-9A-Z]{16}`                              | `<redacted:aws-access-key>`          |
| `aws-secret-key`  | `aws_secret_access_key = <40 chars>`            | `<redacted:aws-secret-key>`          |
| `github-token`    | `ghp_...`, `gho_...`, `github_pat_...`          | `<redacted:github-token>`            |
| `jwt`             | `eyJ...\...\...`                                | `<redacted:jwt>`                     |
| `ssh-private-key` | `-----BEGIN OPENSSH PRIVATE KEY-----...`        | `<redacted:ssh-private-key>`         |
| `pem-block`       | `-----BEGIN CERTIFICATE-----...`                | `<redacted:pem-block>`               |
| `bearer-token`    | `Bearer <≥20 chars>`                            | `Bearer <redacted:bearer-token>`     |
| `password`        | `password=<value>` / `password: "<value>"`      | `password=<redacted:password>`       |
| `slack-token`     | `xoxb-...` / `xoxp-...` / etc.                  | `<redacted:slack-token>`             |
| `stripe-key`      | `sk_test_...` / `sk_live_...`                   | `<redacted:stripe-key>`              |
| `conn-string`     | `mysql://user:pass@host/db`                     | `mysql://<redacted:conn-user>:<redacted:conn-pass>@host/db` |

Structural scaffolding (the `Bearer ` prefix, the `=`/`:` operator, the connection-string scheme) is preserved so downstream parsers don't break.

**Annotation files** (the free-form notes you write with `memory annotate`) are NOT silently scrubbed — the user may have intentionally included a placeholder.  Instead, the UI flags a `scan_for_secrets` warning so you can review before saving. With `memory.redaction_enabled` on (the default), the copy that Memory Sync uploads is redacted the same way as findings; the notes on this computer are never changed. Your other devices also receive the masked copy, and editing the notes on another device replaces this device's copy; masked parts stay masked. A masked copy coming back from the service never overwrites your own text.

Performance: 100 KB of log output is scrubbed in well under 100 ms on a dev machine; regexes are compiled once at import time.

---

## Storage layout

```
~/.servonaut/memory/
├── index.json                      # {version: 1, instances: {...}}
├── aws/
│   └── i-abc123/
│       ├── os.json
│       ├── runtimes.json
│       ├── services.json
│       ├── web_stack.json
│       ├── logs.json
│       ├── databases.json
│       ├── containers.json
│       ├── network.json
│       ├── git.json
│       ├── disk.json
│       ├── annotations.md          # user-authored
│       └── summary.md              # generated by `memory export`
├── custom/
│   └── <custom-server-name>/...
└── ovh/
    └── <ovh-instance-id>/...
```

Every file is written atomically (sibling `.tmp` + `os.replace`) with mode `0o600`.  The index lives alongside the provider directories and tracks `first_scan`, `last_scan`, and `modules` per instance.

---

## Opt-out and privacy

- To opt a single server out: add `"<id-or-name>": {"memory_disabled": true}` to `per_server_overrides`.  The CLI, MCP, chat, and screen layers all check this via `is_instance_disabled(id, name)` — both keys are checked, so an override keyed by name works even when the caller passes the ID (and vice-versa).
- An opt-out filed under your own name for a server also covers a team's copy of it. While the provider of that server cannot be read, the names can't be compared; the memory tools then refuse the team's copy with `opt_out_unchecked` instead of reading or saving anything.
- To disable memory globally: set `"memory": {"enabled": false}` in your config.
- To disable only one module globally: add it to `memory.disabled_modules`.
- Viewing or exporting the deterministic summary is local and does not require an AI entitlement.
- **Enhance with AI** always shows the exact configured provider and asks for one-time consent before sending the local Markdown summary. Tools are disabled and the client does not fall back to another provider.
- Memory data otherwise stays on this machine unless you enable Memory Sync or explicitly approve an AI request.

---

## Paid-tier hooks

Memory integrates with Servonaut Cloud (sign in via TUI → Account → Login) for operators who want cross-device and team sharing. The following hosted operations are plan-gated on the backend:

- **Cross-machine sync** — push encrypted memory to servonaut.dev and pull it on another machine.
- **Team-shared memories** — list memories your teammates have shared within a team, and share your own. When you share a server, pick the modules to include: teammates receive decryption keys for those modules only. By default `os`, `runtimes`, `services`, `git`, `logs`, `annotations` and `findings` are ticked; the form says that annotations and findings are free text written by people and agents, so you can untick them. `web_stack`, `databases`, `containers`, `network` and `disk` are listed but must be ticked to be shared. A share made without notes and findings stays as it is: the share form shows **Also share notes and findings**, which shares the server again with the same role and modules plus those two. In the bulk share, such servers are reported as shared without notes and findings; tick **Update existing shares to these settings** to add them. A share's module list cannot be narrowed in place; revoke the share, purge its keys, then share again.
- **Hosted summaries** — dispatch a consent-scoped summary job, then retrieve and decrypt its encrypted result in the TUI.

The deterministic local summary remains available on every plan. **Enhance with AI** can also use a separately configured OpenAI, Anthropic, Gemini, or Ollama provider; that path is governed by the selected provider's own credentials and only runs after explicit consent.

See the pricing page at [servonaut.dev](https://servonaut.dev) for current plan details. The CLI + MCP layer respects every backend entitlement check; unauthorized hosted calls return a structured "not available on your plan" response.

---

## FAQ

**Do probes require sudo?**
No.  All commands are non-privileged.  The `services` module has a `service --status-all` fallback when systemctl is unavailable, and `containers` degrades gracefully when the docker socket requires root.

**What if a command takes too long?**
Every probe command has a 5 s wall-clock timeout and a 16 KB stdout cap.  Timeouts are recorded in `raw_output` as `<timeout>`; truncated output sets `truncated=true` in the module metadata.

**What if the server rejects SSH?**
Probers never raise.  Any SSH-runner exception is captured into `raw_output` as `<error: ...>`, the module is marked `partial=true`, and the service continues with whatever data is available.

**Can I run memory on an offline box?**
No — memory is a remote-SSH subsystem.  If you need offline inventory, run `memory build` before cutting the server off and the cached data survives indefinitely (subject to TTL staleness flags).

**How do I see the raw JSON for a module?**
`servonaut memory show <instance> --module <module>` dumps the on-disk JSON verbatim, including the redacted `raw_output`.

**Is the summary deterministic?**
Yes.  Given the same module JSON on disk, `summarise()` produces byte-identical Markdown.  This makes memory safe to diff across builds and eliminates UI flicker in the chat panel.
