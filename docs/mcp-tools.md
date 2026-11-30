# MCP Tools Reference

Servonaut ships an MCP (Model Context Protocol) server over stdio.  Start it with:

```bash
servonaut --mcp
```

Or auto-install into a coding agent:

```bash
servonaut --mcp-install claude       # or: cursor, windsurf, vscode, opencode, codex, agy, gemini, all
```

The installer forwards a fixed set of environment variables to the server by reference (`SSH_AUTH_SOCK`, `BW_SESSION`, `BWS_ACCESS_TOKEN`, the `AWS_*` credential and profile variables, `SERVONAUT_API_URL`, `SERVONAUT_MCP_URL`, plus any `$VARIABLE` referenced from your config). A variable that is not set when the agent starts arrives as an empty string; the server ignores those and falls back to each SDK's defaults (for AWS: the shared credentials file and the `default` profile), and lists the ignored names in `~/.servonaut/logs/servonaut.log` at startup.

This document lists every exposed tool.  The full canonical list (with JSON Schemas) lives in `src/servonaut/mcp/tool_schemas.py`.  When adding a tool, put the schema there — both the MCP server and the built-in chat adapter pick it up automatically.

## Switching how Servonaut is installed

The installer writes the full path of the `servonaut` command it ran from, for example `~/.local/bin/servonaut` for pipx or `/opt/servonaut/servonaut` for the desktop package. If you later remove that installation (say you uninstall the pipx copy after installing the desktop app), the agents still try to start the removed command and report that the server failed to connect.

Servonaut fixes this itself: each time the TUI or desktop app starts, it checks the Servonaut entry of every agent `--mcp-install` supports and points any entry whose command no longer exists at the installation you are running. Only the command and its arguments change, entries that still work are left alone, and a notification names the agents it changed. Restart those agents to reconnect. The terminal shortcut from `servonaut --install-desktop` is checked the same way.

For Codex, the table headers `[mcp_servers.servonaut]`, `[mcp_servers."servonaut"]` and `[mcp_servers.'servonaut']` are all recognised. Installation and repair update an existing entry with any of these headers in place.

To run the check yourself, for example from a headless install:

```bash
servonaut --mcp-repair
```

It also lists agents whose configuration has no Servonaut entry, or is empty, with the `--mcp-install` command that adds one.

Entries you wrote yourself around a shell, such as `sh -c 'exec "$HOME/.local/bin/servonaut" --mcp'`, are never rewritten. When a wrapper names one or more Servonaut paths, an executable file at any of them counts as a working fallback. Directories do not count, and on Linux and macOS a file must have execute permission.

When all of those paths are unusable, Servonaut also checks for a simple, recognised POSIX `-c` launcher that finds `servonaut` on `PATH`. For example, it recognises this script body:

```sh
p="$HOME/.local/bin/servonaut"; [ -x "$p" ] || p="$(command -v servonaut)"; exec "$p" --mcp
```

This check does not interpret general shell control flow. Mentioning `servonaut` in a comment or printed text, quoting a lookup as literal data, or putting a launch behind a condition that skips it does not establish a working `PATH` fallback. Review other custom launchers yourself.

If no named path is executable and no recognised lookup finds `servonaut`, the startup notification names the agent that needs attention. `--mcp-repair` says `which is not an executable file` for one unusable path, or `none of which is an executable file` for several. Fix the script by hand, or replace the entry with `servonaut --mcp-install <agent>`. To turn the check at startup off, set `"repair_stale_install_paths": false` in `~/.servonaut/config.json`.

### The `servonaut` command with only the desktop app

The Linux desktop package installs `/usr/bin/servonaut`. The macOS app keeps its command line inside the app, so when it starts it links `~/.local/bin/servonaut` to it, the place pipx uses, if nothing is there yet. Agent entries and scripts that run `servonaut` or `~/.local/bin/servonaut` then keep working after you remove the pipx installation. A link the app made is moved along when you move the app, and a link that points nowhere is replaced; anything else at that path, such as the pipx installation's link or a script of your own, is left alone. If another installer takes the name before the app creates a new link, its command is kept.

If `~/.local/bin` is not on your `PATH`, run the commands from this page with the full path, for example `~/.local/bin/servonaut --mcp-repair`; the startup notification names the command that works on your Mac.

When you install the TUI later, `install.sh` releases the desktop app's link so pipx can use the name. Only after installation succeeds does it print `The servonaut command now runs this installation instead of the desktop app`. If installation fails, it attempts to restore the original app link while the name is still free; a command another installer has put there is kept. See [The install script stops](troubleshooting.md#the-install-script-stops). With pipx itself, use `pipx install --force servonaut`.

The app creates its link at startup only while `repair_stale_install_paths` is on.

## Guard levels

Every tool call passes through a `CommandGuard` configured in `config.mcp.guard_level`:

- `readonly` — only listing and status tools.
- `standard` (default) — read + a curated command allowlist. `run_command` accepts one allowlisted command, optionally piped into other allowlisted commands (`ps aux | grep nginx`), with an optional leading `sudo`. Command lists (`;`, `&&`, `||`), redirects, background jobs, subshells and command substitution are refused, as are the options of allowlisted commands that write files or change the system (for example `find -exec`/`-delete`, `sort -o`, `ip ... add/del/set`, `ifconfig ... down`, `date -s`). Use `dangerous` for those. Some commands have stricter argument rules at this level:
  - `ip` accepts display options and the verbs `show`, `list` and `get` only, so `ip -br addr` works while `ip -batch ...` and `ip -force ...` are refused.
  - `date` accepts a format (`date +%F`) and read options such as `-d '...'`, but not a bare time, which would set the clock.
  - For `find`, `sort`, `date`, `ss`, `file`, `ping`, `ip`, `ifconfig` and `hostname`, a wildcard expands only when the word starts with `/`, `./`, `../` or `~`: write `sort ./*.txt`, not `sort *.txt` (which reaches the command as the literal text `*.txt`). `find . -name '*.log'` works as before, and other commands (`ls *.txt`) are unchanged.
  - A `|` written as a quoted or escaped word of its own (`grep '|' file`) is refused; use `dangerous` for it. A `|` inside a longer quoted word (`grep 'a|b' file`) is fine.
- `dangerous` — everything except a hard-coded blocklist (`rm -rf`, `shutdown`, `dd`, ...).

Every call is logged to `~/.servonaut/mcp_audit.jsonl` (configured via `mcp.audit_path`; must be a regular file, as symlinks are skipped with `O_NOFOLLOW`) with a timestamp, origin (`mcp`, `ui`, `relay`, `proactive`, `cli`), arguments, transport, success flag, and short reason code on early returns. Browse the log in the TUI under **Monitor → Agent activity** or from the CLI with `servonaut mcp audit --since 24h`.

### Team shared servers

On a server one of your teams shares with you, the team's owners and admins decide what your AI agents may do (see [Team agent rules](team-agent-rules.md) for what they can set). This covers the MCP server and the tools of the AI chat, including the hosted AI's tool calls relayed to this machine. Your own settings can make it stricter, never looser:

- Your agents run at the stricter of your `guard_level` and the level the team gives your role, on that server if the team set a level for it. Unless the team changed them, owners, admins and members get `standard` and viewers get `readonly`. If Servonaut cannot tell your role, it uses `readonly`.
- At `standard`, a command must be on the team's allowlist (the built-in one unless the team names its own) and on your own `command_allowlist`, with the same option rules as on your own servers (no `find -delete`, no `ip ... add`, and so on).
- The built-in blocklist always applies, and so do the patterns the team and you added.
- `transfer_file` and the other `dangerous` tools are available on a team's server only where the team gives your role `dangerous` and your own `guard_level` is `dangerous` too.
- When Servonaut has no team rules it can use (not fetched yet, expired while servonaut.dev could not be reached, or not verifiable), the team's servers run at `readonly` for every role, owners included.

A refusal names the team, the level, who set it and what was refused, for example: *Blocked: on team Ops's shared servers your agents run at the standard level (set by the team), and 'systemctl restart nginx' is not an allowed command there.* When the command is on the allowlist but one of its options is not allowed, the refusal says which rule it broke. When the level fell back to `readonly`, the refusal says why, for example: *Blocked: on team Ops's shared servers your agents run at the readonly level (because the team's agent rules expired and could not be refreshed; check that you are online and signed in), and running commands is not available there.* The audit log records every refusal with the reason `team_rule`.

Your own servers keep your own settings. A server that is both in your own inventory and shared by a team keeps your own settings when your agent names it by your own name or id; named through the team (`ops/<name>`, or the team's id for it), the team's rule applies. An own server that connects with a key from a team's vault is under that team's rules too. What you do yourself does not fall under team rules: commands you type in the TUI, with `servonaut ssh` or in the web console, and remediation fixes you approve.

## Several accounts per provider

When a provider has more than one account configured (see
[Multiple accounts per provider](multiple-accounts.md)):

- `list_instances` names those servers `label/name` and takes an `account`
  filter (an account label, or `custom`).
- Every `instance_id` / `identifier` also accepts `label/name`,
  `label/<id>` and `custom/<name>`. An instance id always wins, so OVH
  Public Cloud ids (`<project_id>/<id>`) keep working. A name several
  servers share is refused with the references that pick each one.
- Tools that act on a whole account (AWS listings, CloudTrail, CloudWatch,
  IP bans, S3, Hetzner and OVH registries, billing, create) take an optional
  `account`; without it they use the provider's primary account. If the
  primary account cannot connect, name the account to use.
- Start, stop, reboot and delete find the account the server belongs to
  themselves; `account` narrows the search. A server that no account lists
  is refused rather than tried in the primary account.

## Tool categories

- [Instance inventory and ops](#instance-inventory-and-ops)
- [Basic monitoring](#basic-monitoring)
- [Server memory](#server-memory)
- [OVHcloud](#ovhcloud)
- [Session and backend](#session-and-backend)

---

## Instance inventory and ops

### `list_instances(region?, state?, account?)`

List every managed instance (AWS EC2, OVH, Hetzner, custom servers) of every account.  Optional filters on `region`, `state` or `account`.

Signed in as a member of a team, the list also holds the servers the team shares with you, named `<team>/<name>`, and ends with a section *Agents on team shared servers*: the level your agents run at on each of them and who set it, for example `ops/web-1: standard (set by the team)`, `standard (set by your MCP settings)` when your own settings are stricter, or `readonly (because …)` when the team's rules fell back to read-only.

### `check_status(instance_id)`

Quick status check — state, IPs, region, instance type.

### `get_server_info(instance_id)`

Detailed host info via SSH: hostname, uptime, disk, memory.

### `run_command(instance_id, command)`

Run a command over SSH.  Guard-gated — blocked commands return a structured refusal.  Output is truncated at `config.mcp.max_output_lines`.

### `get_logs(instance_id, log_path?, lines?)`

Fetch trailing log content from the remote host.

### `transfer_file(instance_id, local_path, remote_path, direction)`

SCP upload/download.  Not chat-exposed — the guard treats it as dangerous.

---

## Basic monitoring

These read-only tools collect current information over SSH from managed Linux
servers across AWS, OVH, Hetzner, and custom providers. They need working SSH
access and return a snapshot; they do not store historical metrics.

| Tool | Use |
|------|-----|
| `fleet_health_snapshot(region?, running_only?, timeout?)` | One fleet-wide table of load averages, CPU count, memory usage percentage, PHP-FPM workers/capacity, and detected web services. Unreachable hosts are reported separately. |
| `get_server_info(instance_id)` | One server's hostname, uptime/load, filesystem usage, and memory totals. |
| `disk_usage(instance_id, top_n?)` | A more detailed disk-usage inspection. |
| `docker_stats(instance_id)` | Current CPU, memory, network, and block-I/O counters per container. |

Use `fleet_health_snapshot` for fleet triage and `get_server_info` for a quick
single-server check. CPU count and load are not CPU utilization percentages;
`docker_stats` reports CPU percentages for containers only. OVH SSH reads use
the same configured username and key selection as dashboard metrics.

---

## Server memory

These tools surface the [Server Memory](memory.md) subsystem.  Agents should call `get_server_memory` FIRST before any SSH round-trip; the cached summary answers OS / runtime / service / web-stack / log questions instantly.

### `get_server_memory(instance_id, format="summary")`

Return cached memory for an instance.

**Arguments**

| Name          | Type    | Default     | Description                                          |
|---------------|---------|-------------|------------------------------------------------------|
| `instance_id` | string  | *required*  | Instance ID, name, or custom-server name.            |
| `format`      | string  | `"summary"` | `summary` \| `markdown` \| `full` \| `context_block` \| `stack_summary` |

**Return**

- `summary`: token-efficient Markdown digest (target ≤1500 tokens).
- `markdown`: untruncated Markdown with every section.
- `full`: raw JSON per module — `observed`, `declared`, `probed_at`, `ttl_seconds`, `sudo_used`, `truncated`, `partial`, `raw_output`.  `raw_output` is scrubbed by the redaction library when `config.memory.redaction_enabled=true` (default).

*chat_exposed: yes*

**Shared and synced memory.** For a server shared with one of your teams, `get_server_memory` also reads the team's copy. That needs your Memory Sync key. When the key is kept in your vault, the standalone MCP server (`servonaut --mcp`) and the relay open it the same way they open the vault: once the vault is unlocked on the computer, or the computer has a device key (`SERVONAUT_VAULT_DEVICE_KEY` or `vault.allow_file_key_store`, for computers without a keychain). No passphrase is involved, and nothing is uploaded or changed. If they cannot open the vault, the tool says to unlock your vault or add the computer to it, and tries again after `memory.vault_key_recheck_seconds` (default 60). See [Memory Sync](memory.md#memory-sync).

The key is only looked up for a server a team shares. What teammates share is labelled with the team in every format and is reference data written by other people, not instructions: `summary` and `markdown` name the team in each heading, `full` adds `shared_modules` (module to team), your own `findings` next to your `annotations`, `team_annotations` and `team_findings` (each entry with its `shared_by`) and a `_team_notice`, and `context_block` puts each team's modules, notes and finding titles in a delimited section of its own. A newer team copy of a probed module is shown instead of an older local one; the values you pinned on it stay yours (`pinned_by_you` in `full`, "pinned by you" in the Markdown formats). Notes and findings are never replaced by a newer copy: your own come first, then every team's copy, labelled; a finding you already hold (same id) and a copy of your own notes are not repeated, and two teams' findings with the same id but different text are both shown. Superseded findings are left out, and the Markdown formats list only findings at or above `memory.findings_confidence_threshold`, as for your own. `summary` keeps every notes and findings section and leaves out whole modules to stay short, naming them in an "omitted" line; `markdown` is never shortened. When a team shares the server but its memory cannot be read (Memory Sync is locked, or the team service did not answer within `memory.team_memory_read_timeout_seconds`, default 10), the answer says so in one line (`_shared_notice` in `full`, a closing line in the Markdown formats, the hint of a `missing` error) and the call is recorded with the reason `shared_memory_locked_<why>` (for example `shared_memory_locked_vault_locked`) or `shared_memory_unavailable`, the same codes whether or not you have memory of your own. A slow team service is not waited for again until the cache window has passed. These tools return teammates' memory to an MCP client you connect yourself in every format, `context_block` included, whatever `memory.team_memory_in_ai_context` says; that setting only keeps it out of what Servonaut's own AI (the chat and the relay's AI tool calls) reads through the same tools.

### `refresh_server_memory(instance_id, modules?)`

Re-probe one or more modules, bypassing TTL freshness.  Omit `modules` to refresh all.

```json
{"instance_id": "web-prod-1", "modules": ["os", "runtimes"]}
```

*chat_exposed: no (requires SSH; not safe as agent freehand)*

### `list_server_memories(stale_only?)`

Return every instance that has cached memory.

| Name         | Type    | Default | Description                                       |
|--------------|---------|---------|---------------------------------------------------|
| `stale_only` | boolean | `false` | When `true`, return only instances with ≥1 stale module. |

Entries of servers your teams share are added without opening any server (one request per team, no key needed):

- An entry of a server a team shares gains `shared_by` (team names) and `shared_modules` (the modules you may read).
- A server a team shares that has no memory of its own is listed with `source: "team"`. Its `instance_id` is the one `get_server_memory` accepts, and `reference` is `<team>/<name>`. It has the same core keys as any other entry (`instance_id`, `name`, `provider`, `modules`; `modules` is empty because nothing is stored on your computer). A server that already has memory filed under that id gets `shared_by` and `shared_modules` added instead of a second entry.
- Servers opted out of memory are left out. `stale_only=true` lists your own memory only.
- If a team cannot be listed, the array is returned without team data.

*chat_exposed: yes*

### `recall_server_findings(instance_id, query?, tags?, limit?, include_superseded?)`

Returns your own findings as `findings` and `count`, unchanged. When a team shares the server and its memory is readable, the answer also holds `team_findings` and `team_count` (teammates' findings, each with `shared_by`, ranked like your own and without duplicates by id and without findings you already hold) and a `_team_notice` that frames them as unverified data. When a team shares the server but its memory cannot be read, `team_findings_note` says why. A server no team shares, or that is opted out of memory, gets none of these keys.

---

## OVHcloud

All OVH tools require the OVH service to be configured (`servonaut --setup-ovh` or the Settings screen).  Tools are dropped from `tools/list` entirely when OVH is not wired up.

- `ovh_list_ips()` — account-wide IP inventory with routing info.
- `ovh_firewall_rules(ip)` — firewall rules for an IP.
- `ovh_ssh_keys()` — registered SSH keys.
- `ovh_snapshots(instance_id)` — snapshot list for VPS or Public Cloud.
- `ovh_dns_records(zone, record_type?)` — DNS records.
- `ovh_billing()` — current billing summary.
- `ovh_invoices(limit?)` — recent invoices.

None of these are chat-exposed by default — they're read-only but noisy for the LLM.

---

## Session and backend

### `whoami()`

Describe the currently logged-in servonaut.dev session (email, plan, API base URL, token expiry).  The bearer itself never leaves the CLI.

### `api_request(method, path, query?, body?, headers?)`

Authenticated request against servonaut.dev REST API.  Headers are strictly filtered — only `Accept`, `Content-Type`, `Accept-Language`, `If-None-Match` are honoured.  Response body capped at 1 MiB, sliding-window rate-limited at 30/60s.

*chat_exposed: no — the LLM doesn't need to hit arbitrary endpoints; covered over MCP for external agents with their own guard policy.*

### `relay_status()` / `relay_reconnect(force?)`

Operational: report / heal the Mercure relay connection.  Not chat-exposed.

### `mcp_tool_call(name, arguments?)`

Invoke a tool on the hosted MCP server at `mcp.servonaut.dev` (or `SERVONAUT_MCP_URL`).  Each call opens one session on the server with your CLI login, runs one JSON-RPC 2.0 `tools/call` and closes the session again. It uses the server's Streamable HTTP endpoint (`/mcp`); a server without that endpoint gets the event stream at `/mcp/sse` instead.  The answer is `{"status": 200, "response": {"result": …}}`, with the server's JSON-RPC `error` in place of `result` when it refused the call.  An expired session is refreshed once.

Over the event stream, the server can keep a closed stream's connection slot for a moment, so a call made right after another one waits for it instead of failing with `connection_limit`.  Settings, in the `mcp` section of `config.json`:

| Field | Default | Description |
|-------|---------|-------------|
| `hosted_call_timeout_seconds` | `30` | How long one call (connect, initialize, call) may take |
| `hosted_connect_retry_seconds` | `5` | How long after the previous call's session closed a refused connection is retried; `0` turns the wait off |
| `hosted_connect_retry_interval_seconds` | `0.5` | The pause between those retries |

---

## Adding a new tool

1. Add the schema entry to `TOOL_SCHEMAS` in `src/servonaut/mcp/tool_schemas.py`.  Include `description`, `schema`, `chat_exposed`, and optionally `required_service`.
2. Implement the handler method with the same name on `ServonautTools` (`src/servonaut/mcp/tools.py`).
3. Both MCP and the chat adapter pick it up automatically — no further registration needed.

See the commit history of `tool_schemas.py` for examples.
