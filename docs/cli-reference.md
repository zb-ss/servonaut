# CLI Reference

This document covers every `servonaut` subcommand. For installation and
configuration see [Configuration Guide](configuration.md).

## Global flags

| Flag | Description |
|------|-------------|
| `--debug` | Enable verbose debug logging to stderr and `~/.servonaut/logs/servonaut.log` |
| `--ai-provider <name>` | Override the active AI provider for this invocation (`servonaut`, `openai`, `anthropic`, `ollama`, `gemini`). Does not mutate `config.json`. |
| `--no-tools` | Disable AI tool execution for this invocation — sets `allow_tools: false` in the request. Useful for read-only scripted use. |

`SERVONAUT_AI_PROVIDER` environment variable has the same effect as `--ai-provider`
and is honoured by all `servonaut ai *` subcommands.

**Cancelling:** Ctrl+C cancels any running command with a one-line
`Cancelled.` and exit code `130` (the shell convention for SIGINT) — never a
traceback. `servonaut login` prints `Sign-in aborted.` (exit `130`).

---

## `servonaut ai`

The `ai` subcommand tree gives headless (non-TUI) access to the Servonaut AI
gateway. All subcommands require a valid login session — see
[`servonaut login`](#servonaut-login).

### Exit codes

All `servonaut ai *` commands use these exit codes:

| Code | Meaning |
|------|---------|
| `0` | Success |
| `1` | Other / unknown error |
| `2` | Unauthenticated — run `servonaut login` |
| `3` | Insufficient entitlement — Solo or Teams plan required |
| `4` | Invalid command usage, such as an unknown catalog key |

---

### `servonaut ai chat`

Send a single prompt to the AI gateway and print the response.

```
servonaut ai chat <prompt> [--stream] [--no-tools] [--tools] [--ai-provider <name>] [--instance <server> ...]
```

**Arguments:**

| Argument / flag | Type | Default | Description |
|-----------------|------|---------|-------------|
| `<prompt>` | string | required | The user message. Wrap in quotes for multi-word prompts. |
| `--stream` | flag | off | Stream tokens to stdout as they arrive (SSE mode). Without this flag the command waits for the full response and prints it at once (buffered mode). |
| `--no-tools` | flag | off | Disable tool execution; server will not emit `tool_call` events. Use when you want a read-only, non-interactive chat for scripting. |
| `--tools` | flag | off | Re-enable tool execution in buffered mode. Buffered chat defaults tools **off** — tool calls are executed by the TUI chat panel, so a headless buffered request with tools would block until the server's wall-clock cap and return no answer. `--no-tools` wins if both are given. |
| `--ai-provider <name>` | string | from config | Override the provider for this invocation only. |
| `--instance <server>` | string, repeatable | none | Add the stored memory of that server to the prompt, once you have accepted memory injection in the TUI. See [Server memory with `--instance`](#server-memory-with---instance) below. |

#### Server memory with `--instance`

- It needs your consent to server memory in chats, given in the TUI chat (the CLI never asks). The server's stored memory then goes into the prompt, with your finding titles; your notes and what teams share are added when you accepted the current consent wording for Servonaut AI (see [Consent versions](memory.md#chat-integration)).
- When a team shares the server and your Memory Sync is unlocked for the CLI (key kept in your vault, or "Keep unlocked for 30 days"), what your teammates share is added too: every team's copy after yours, each in a section naming the team and marked as data, not instructions.
- The CLI never asks for a passphrase. If Memory Sync is locked, or the team's memory is not read within `memory.team_memory_context_timeout_seconds`, one line on stderr says so and the chat uses your own memory.
- Turn the team part off with `memory.team_memory_in_ai_context`.

**Examples:**

```bash
# Buffered (default) — waits for the complete answer
servonaut ai chat "why is nginx 502ing on web-prod-1?"

# Streamed — tokens appear as they are generated
servonaut ai chat --stream "summarise the last 50 errors in /var/log/app/error.log on api-server-2"

# Read-only: disable tool execution
servonaut ai chat --no-tools "what is the difference between a NACL and a security group?"
```

---

### `servonaut ai quota`

Print your current hosted AI balance to stdout.

```
servonaut ai quota [--json]
```

**Arguments:**

| Flag | Default | Description |
|------|---------|-------------|
| `--json` | off | Output the legacy quota projection plus the additive raw balance object when available. Useful for scripts. |

**Examples:**

```bash
# Human-readable summary uses the server's money display values
servonaut ai quota
# Balance remaining: £4.50
# Spent this period: £1.25
# Allowance remaining: £1.00

# Machine-readable: read money micros when a balance object is present
remaining=$(servonaut ai quota --json | jq .balance.remaining_micros)
```

Older servers may not return `balance`; in that case the command retains the
legacy token quota output and JSON fields for compatibility. New integrations
should prefer `balance.remaining_micros` and the server-provided display strings.

---

### `servonaut ai conversations list`

List your AI conversations, most-recent first.

```
servonaut ai conversations list [--limit <n>] [--before <iso>] [--status <status>] [--json]
```

**Arguments:**

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--limit <n>` | int | `25` | Number of conversations to return. Maximum 100. |
| `--before <iso>` | ISO 8601 string | — | Pagination cursor. Return only conversations updated before this timestamp. |
| `--status <status>` | string | `active` | Filter by status. One of `active`, `archived`, `deleted`. |
| `--json` | flag | off | Emit JSON array instead of tabular output. |

**Examples:**

```bash
# List the 10 most recent active conversations
servonaut ai conversations list --limit 10

# Paginate — fetch the next page using the last updated_at value
servonaut ai conversations list --before "2026-04-27T14:32:00Z"

# List archived conversations as JSON
servonaut ai conversations list --status archived --json
```

---

### `servonaut ai conversations show`

Print a full conversation thread (all messages) to stdout.

```
servonaut ai conversations show <uuid> [--json]
```

**Arguments:**

| Argument / flag | Type | Default | Description |
|-----------------|------|---------|-------------|
| `<uuid>` | UUID string | required | The conversation ID. Get it from `conversations list`. |
| `--json` | flag | off | Emit the raw JSON thread instead of formatted output. |

**Examples:**

```bash
# Formatted output
servonaut ai conversations show 550e8400-e29b-41d4-a716-446655440000

# Raw JSON
servonaut ai conversations show 550e8400-e29b-41d4-a716-446655440000 --json

# Pipe into jq to extract only assistant messages
servonaut ai conversations show 550e8400-e29b-41d4-a716-446655440000 --json \
  | jq '[.messages[] | select(.role=="assistant")]'
```

---

### `servonaut ai conversations export`

Export a conversation to a local file.

```
servonaut ai conversations export <uuid> <path> [--format md|json] [--force]
```

**Arguments:**

| Argument / flag | Type | Default | Description |
|-----------------|------|---------|-------------|
| `<uuid>` | UUID string | required | The conversation ID. |
| `<path>` | file path | required | Destination file path. Must resolve within the current working directory or `~/Downloads/`. Path traversal (`../`) is rejected. |
| `--format md\|json` | string | `md` | Export format: `md` for Markdown, `json` for raw JSON thread. |
| `--force` | flag | off | Overwrite `<path>` if it already exists. Without this flag the command exits with an error if the file exists. |

**Examples:**

```bash
# Export as Markdown to the current directory
servonaut ai conversations export 550e8400-e29b-41d4-a716-446655440000 ./nginx-debug.md

# Export as JSON, overwriting if the file already exists
servonaut ai conversations export 550e8400-e29b-41d4-a716-446655440000 \
  ~/Downloads/incident-2026-04-28.json --format json --force

# Export to Downloads folder
servonaut ai conversations export 550e8400-e29b-41d4-a716-446655440000 \
  ~/Downloads/chat.md
```

---

### `servonaut ai conversations archive`

Archive a conversation (moves it out of the `active` list without deleting it).

```
servonaut ai conversations archive <uuid>
```

**Arguments:**

| Argument | Type | Description |
|----------|------|-------------|
| `<uuid>` | UUID string | The conversation ID to archive. |

**Examples:**

```bash
servonaut ai conversations archive 550e8400-e29b-41d4-a716-446655440000

# Archive everything from a date (requires jq)
servonaut ai conversations list --json \
  | jq -r '.[].id' \
  | xargs -I{} servonaut ai conversations archive {}
```

---

### `servonaut ai conversations delete`

Soft-delete a conversation. Deleted conversations can be listed with
`--status deleted` but are excluded from normal listings.

```
servonaut ai conversations delete <uuid>
```

**Arguments:**

| Argument | Type | Description |
|----------|------|-------------|
| `<uuid>` | UUID string | The conversation ID to delete. |

**Examples:**

```bash
servonaut ai conversations delete 550e8400-e29b-41d4-a716-446655440000

# Delete a specific conversation and confirm it is gone
servonaut ai conversations delete 550e8400-e29b-41d4-a716-446655440000 \
  && echo "Deleted."
```

---

### `servonaut ai topup`

Open a Stripe Checkout session to purchase an available hosted AI balance pack.

```
servonaut ai topup [<pack>]
```

**Arguments:**

| Argument | Type | Default | Description |
|----------|------|---------|-------------|
| `<pack>` | string | omitted | Current top-up catalog key. If omitted, Servonaut loads and lists the available catalog, then exits. |

The command loads the current catalog from `GET /api/ai/topup/packs`, then calls
`POST /api/ai/topup/checkout`, receives a `checkout_url`, and opens it in your
default browser via `$BROWSER` / `webbrowser.open`. Stripe is not embedded in the
CLI. The command exits after it opens checkout; after completing the purchase,
run `servonaut ai quota` to retrieve the latest hosted balance.

**Examples:**

```bash
# List the current catalog, then choose a key
servonaut ai topup

# Buy a key shown by the current catalog
servonaut ai topup <catalog-key>
# Opening https://checkout.stripe.com/... in your browser.
```

---

### `servonaut ai provider reset`

Clear the persistent provider preference and all dismissed-banner flags.
After this command, the provider picker decision tree runs again on the next
chat start.

```
servonaut ai provider reset
```

This command takes no arguments or flags.

**Examples:**

```bash
# Reset preference so the first-run picker shows again
servonaut ai provider reset

# Reset and immediately check which provider is active
servonaut ai provider reset && servonaut ai quota
```

---

## `servonaut connector`

Write a connector for a provider that is not built in, test it and add it.
The [connector guide](connectors/1-what-a-connector-is.md) explains each step.
Without a command it shows this list.

```bash
servonaut connector new acme-cloud           # make a new project
servonaut connector test .                   # check it against its stand-in
servonaut connector build .                  # pack it and print its hashes
servonaut connector run . --keep             # try it and add it
servonaut connector list
servonaut connector remove acme-cloud
```

| Command | What it does | Main options |
|---|---|---|
| `new <name>` | Makes the project of a new connector. Installs nothing and uses no network. | `--yes`, `--folder`, `--helper`, one option per question |
| `run <folder>` | Starts the connector once with real settings and prints what it found. With `--keep` it adds it. | `--set KEY=VALUE`, `--account`, `--label`, `--python` |
| `test [folder]` | Runs the named checks, against the project's stand-in or, with `--live`, reading from the provider. | `--only`, `--explain`, `--json`, `--live` |
| `build <folder>` | Packs the wheel as the registry does and prints the submission file with both hashes. Runs nothing of the project. | `--out` |
| `list` | Shows the added connectors and their accounts. | `--json` |
| `remove <name>` | Removes a connector. | `--keep-settings`, `--yes` |

`new` ends with code 2 when it made nothing. `test` ends with 0 when no check
failed, 1 when one failed and 2 when it could not run.

## `servonaut connect`

Manage the Mercure SSE relay listener. Required for hosted AI agents and
team-mates to reach your instances.

```
servonaut connect [--bg] [--status] [--stop] [--reconnect] [--force-bg]
```

| Flag | Description |
|------|-------------|
| _(no flag)_ | Run relay in the foreground; Ctrl+C to stop |
| `--bg` | Detach; writes `~/.servonaut/relay.pid` |
| `--status` | Show local + backend connection status and any divergence |
| `--stop` | Send SIGTERM to the background listener |
| `--reconnect` | Stop then start the listener (heals a stale SSE socket) |
| `--force-bg` | Take over from the TUI's in-process listener |

**Examples:**

```bash
servonaut connect --bg          # start background relay
servonaut connect --status      # check status
servonaut connect --reconnect   # heal a stale connection
servonaut connect --stop        # stop
```

**Authentication:** the listener uses your stored `servonaut login`
session (with automatic token refresh). Setting both
`SERVONAUT_RELAY_TOKEN` and `SERVONAUT_USER_ID` overrides the session
(legacy/CI mode). If the server rejects the session or token (expired or
revoked), the listener stops, reports it (on the terminal, and in
`~/.servonaut/logs/relay.log` for `--bg`) and exits with code `4`. Run
`servonaut login`, then start the relay again. A temporary failure to
refresh the session (network error, rate limit, server error, or a
firewall or CDN in front of the API blocking the request) does not stop
the listener; it keeps retrying. If the server keeps rejecting heartbeats
while the session is still valid, the listener keeps retrying and writes
one `heartbeat_rejected` line to `relay.log` (see
`relay.heartbeat_rejection_alert_after`).

**Open app or `connect`:** while the TUI or desktop app holds the
connection, an action of an AI agent above `relay.ai_tool_auto_approve` is
[asked about on screen](cloud-account.md#requests-from-ai-agents) and has to
be answered within the time shown. `servonaut connect` has nobody to ask and
refuses it.

**AI chat tool execution:** when started with a logged-in session, the
listener also executes tool calls dispatched by Servonaut AI chats
(headless `servonaut ai chat --tools`, web-originated conversations).
Approval is policy-driven because `connect` has no screen to ask on:
`relay.ai_tool_auto_approve` in `~/.servonaut/config.json` sets the
maximum guard tier executed without confirmation — `"readonly"`
(default), `"standard"`, or `"dangerous"` (additionally requires the
dangerous-AI-tools entitlement). Read-only runs the reading tools;
standard adds power-state changes, removing a database profile, reading a
log by any path and the other standard tools; dangerous adds the rest.
Tools above the tier return a denial that names the setting, which the
model can relay to the user. Actions from AI agents connected to the hosted
MCP follow the same setting. Monitoring probes only read, and a remediation
you approve yourself is not governed by it. Every execution is written to
`~/.servonaut/mcp_audit.jsonl` with `source="ai_chat"`.

---

## `servonaut login`

Sign in to servonaut.dev via the OAuth2 device flow — works headless, no
TUI needed.

```bash
servonaut login                # prints a URL + code, waits for approval
servonaut login --no-browser   # never try to open a local browser
servonaut login --force        # re-authenticate over an existing session
```

The command prints a verification URL and a short code; open the URL in any
browser **on any device**, enter the code, and the CLI completes sign-in
automatically. Tokens are stored at `~/.servonaut/auth.json` (mode `0600`)
and are shared by every CLI subcommand, the MCP server, and the TUI — you
only sign in once per machine. After signing in, entitlements are fetched
and cached — the `premium_ai` and `allow_dangerous_ai_tools` flags become
available immediately.

The sign-in request says which client is asking (the CLI, the terminal app
or the desktop app) and gives a coarse operating-system name such as
`macOS 15` or `Ubuntu 24.04`, so the approval page can show which of your
machines wants to sign in. It never includes the host name or user name.

Prefer the TUI? **Account → Login** in the sidebar runs the same flow.

---

## `servonaut logout`

Sign out: revoke the session at servonaut.dev (best-effort — local sign-out
proceeds even if the server is unreachable) and delete
`~/.servonaut/auth.json`.

```bash
servonaut logout           # revoke the session, then delete auth.json
servonaut logout --local   # only delete auth.json; contact no server
```

If `SERVONAUT_API_URL` holds a refused URL (see
[Environment Variables](configuration.md#environment-variables)), `logout`
stops with an error instead of signing you out unrevoked. `--local` signs
you out on this device without contacting any server; the session stays
valid on the server until it expires. The TUI offers the same as **Sign out
on this device only** on the Account screen.

---

## `servonaut ssh`

Connect to a managed instance by name or id: one of your own servers (any
provider, or a custom server) or a server a team shares (`<team>/<name>`).
The SSH key comes from an SSH certificate or a Servonaut Vault key when the
server has one, else from your Bitwarden reference when one is registered,
else from `~/.ssh` — see [Bitwarden SSH keys](bitwarden-ssh.md).

A server of your own whose cloud key pair you have no key for on this
machine connects with the vault key or SSH certificate of a team that
shares the same server, when there is one; a line on stderr names the team.
Without a Servonaut Vault identity on this machine, the command says to run
`servonaut vault setup` first.

```
servonaut ssh [--user USER] [--port PORT] [-v] <instance> [-- <command>...]
```

| Flag | Description |
|------|-------------|
| `--user`, `-u` | Override the SSH username (default: the matching connection rule's username, except for a custom server; then the server's own username, then `default_username`, then `ubuntu`) |
| `--port`, `-p` | Override the SSH port (default: the server's own port, else 22) |
| `--verbose`, `-v` | Print which credential tier resolved the SSH key (also printed with the global `--debug`) |

Connection rules apply as in the TUI: a server that matches a rule with a
bastion is reached at its private address through that bastion, with the
rule's extra SSH options (see [Connection Rules](configuration.md#connection-rules)).

A name is checked against the servers of every account. An account that was
never listed on this machine (it has no cache yet) is listed once first, so
its servers count too, within `account_check_timeout_seconds` (see
[Configuration](configuration.md)). An account that cannot be listed gets a
`Note:` line on stderr saying why, and is left alone for a while:

| The note says | Tried again after |
|---------------|-------------------|
| `timed out after N s` or `no answer: …` (a timeout, or no connection) | `account_retry_seconds` |
| the provider's error (credentials, permissions, a credential helper, SSO, a missing profile) | its cache TTL |
| `was only partly listed (…)`: what was listed counts as checked, and the note repeats on every lookup | its cache TTL |

AWS lists the account's own default region first, then `us-east-1`, then the
rest. When an account is only partly listed in the time allowed, list only the
regions you use (`aws.regions`, or the account's `regions`) to make it
complete. The same applies to `servonaut servers verify` and
`servonaut memory`.

The AWS account without a profile is listed only when AWS is set up on this
machine: credentials in the environment, a `default` profile with
credentials in `~/.aws/credentials` or `~/.aws/config`, or an EC2 instance
(its instance role). Credentials are not resolved just to decide that. An
account that is set up is listed with the credentials it is configured
with, so a `credential_process` helper of the profile runs then, as it does
for any AWS listing: once, and if it fails, again only after the cache TTL.
A container on an EC2 instance sees the host's firmware details, so it counts
as an EC2 instance too, but it usually cannot reach the instance role (the
metadata service's hop limit): its first lookup per cache TTL waits for the
metadata timeouts and ends with a note that AWS could not be listed.

With no command, an interactive shell opens. With a command, it runs on the
instance and `servonaut ssh` exits with the command's exit status, like
`ssh host <command>`. Put the command after `--` whenever it has flags of its
own, so they are not read as `servonaut` options; everything after the first
`--` is passed through unchanged. `servonaut`'s own options go before the
remote command; put the remote command after `--`, otherwise an option such
as `-u` after the command is refused. Standard input is passed through too.
As with `ssh`, no terminal is allocated for a command, so programs that
need one (`top`, a `sudo` password prompt) belong in an interactive session.

**Examples:**

```bash
servonaut ssh web-1                              # interactive shell
servonaut ssh web-1 -- uname -a                  # run one command
servonaut ssh -u deploy web-1 -- systemctl status nginx --no-pager
servonaut ssh web-1 -- 'df -h / | tail -1'       # quote pipes for the remote shell
echo "hello" | servonaut ssh web-1 -- cat        # stdin reaches the remote command
```

**Exit codes** before a connection is attempted:

| Code | Meaning |
|------|---------|
| `1` | No instance matches the name or id |
| `2` | No SSH key found for the instance (also: invalid arguments) |
| `3` | Bitwarden key could not be read (CLI missing, vault locked, item not found) |
| `5` | More than one instance matches — use the id |

Once connected, the exit code is the remote command's (or the session's);
`255` means SSH itself could not connect.

---

## `servonaut team`

### `servonaut team rules`

*Teams plan.* Show what a team lets AI agents do on its shared servers, as it
applies on this machine now. Read-only: owners and admins change the rules on
the website. See [Team agent rules](team-agent-rules.md).

```
servonaut team rules TEAM [--json]
```

| Argument / flag | Description |
|-----------------|-------------|
| `TEAM` | The team's slug or name (any case) |
| `--json` | Print the rules as JSON |

The command fetches the team's signed rules, checks them as every agent
surface does, and prints each role's level and yours, the servers with levels
of their own, the allowed commands and the team's blocked patterns, the
rules' version, when they were last fetched and until when they are valid:

```
$ servonaut team rules ops
What agents may do here (team ops)
Agents on this team's shared servers run at these levels. Your own MCP settings can only make these stricter.
Owner: standard · Admin: standard · Member: standard · Viewer: readonly
Your role: member (standard)
Per server:
  web-1: Member readonly
Allowed commands at the standard level: Servonaut's built-in list
Blocked patterns the team adds to Servonaut's own: \.env\b
Version 3 · last refreshed 2026-10-19 09:30 UTC · valid until 2026-10-20 09:30 UTC
```

When the rules cannot be used, it prints the read-only fallback instead, and
why (see [When the rules fall back to read-only](team-agent-rules.md#when-the-rules-fall-back-to-read-only)).

`--json` prints the same as one object: `team`, `team_id`, `in_force`
(false when the rules fell back to read-only), `problem` and
`fallback_reason` (why), `version`, `expires_at`, `last_refreshed`,
`your_role`, `your_level`, `role_levels`, `servers` (each with `id`, `name`
and its `role_levels`), `command_allowlist` (`null` for Servonaut's built-in
list), `command_blocklist` (the patterns the team adds) and
`unusable_pattern` (a team pattern Servonaut cannot use, which stops every
command on the team's servers). Times are UTC, as `2026-10-20T09:30:00Z`.

**Exit codes:**

| Code | Meaning |
|------|---------|
| `0` | The rules were shown, including the read-only fallback |
| `1` | Not signed in, your teams could not be read, or you are not in that team |

### `servonaut team options`

List the SSH options that came from a team and run a program, load a library
or change how a connection is carried on this computer, and allow or refuse
them. Servonaut does not use such an option, and refuses a connection that
needs it, until you allow it. This works on the local configuration only: you
do not need to be signed in.

```
servonaut team options
servonaut team options allow N
servonaut team options allow --all
servonaut team options refuse N
```

| Command | What it does |
|---------|--------------|
| *(none)* | Lists the options with a number, the state (`allowed` or `refused`), where each came from (`Team <name>`, `A team`, or `Saved before 2.33.1` for an option that was already in your configuration at the upgrade) and the option itself |
| `allow N` | Allows option number `N` from the list |
| `allow --all` | Allows every listed option |
| `refuse N` | Refuses option number `N` again |

```
$ servonaut team options
Team options that run programs on this computer

  1  refused  Team Ops  proxycommand=ssh -W %h:%p jump.example.net

Allow one: servonaut team options allow 1
$ servonaut team options allow 1
Allowed: proxycommand=ssh -W %h:%p jump.example.net. Connections that use it will run it on this computer.
```

Read the whole option before you allow it. An approval covers that exact
text: when the team changes the option, you are asked again. The same text on
another profile or from another team is already allowed. When no team option is
recorded the list reads `No team options need your approval.` The same list is
in Settings → Connections (see
[Team options that run programs](configuration.md#team-options-that-run-programs)).

**Exit codes:**

| Code | Meaning |
|------|---------|
| `0` | The list was shown, or the option was allowed or refused |
| `2` | There is no option with that number (or `allow` was given neither a number nor `--all`) |

---

## `servonaut vault`

Manage an encrypted personal or team vault. Vault keys and SSH private keys
remain on the device; the service stores encrypted records and signed metadata.
Sign in first with `servonaut login`. On a server that does not provide the
feature, existing local and Bitwarden SSH configuration continues to work.

The vault isn't available on Windows yet. Open it with Servonaut on Linux or macOS.
On Windows, every `servonaut vault` and `servonaut ca` command says so and exits
with code 1; with `--json` it prints one object with the code
`vault_unsupported_platform`.

```
servonaut vault status
servonaut vault setup
servonaut vault recover
servonaut vault identity confirm
servonaut vault devices list|approve|revoke
servonaut vault reset-identity --reason lost_all_devices|compromised|rotate [--yes]
servonaut vault start-over [--vault VAULT] [--dry-run] [--no-create]
```

`setup` displays a recovery key once. Record it offline before continuing.
`recover` and escrow recovery read recovery material with a hidden terminal
prompt; do not place recovery keys in shell arguments or scripts.

A new identity must be confirmed before team owners and admins share vault
keys with it. Open the link Servonaut e-mails after `setup`, or sign in again
with two-factor (`servonaut login`) and run `servonaut vault identity confirm`.
Without a recent two-factor sign-in, `identity confirm` e-mails a new link
instead.

`servonaut vault status` ends with your next step, and the Vault screen shows
the same step:

- **On your own (a plan with a personal vault):** set up your identity,
  confirm it, then create your personal vault (`servonaut vault create`, or
  Create vault on the Vault screen) and import SSH keys into it.
- **Joining a team:** accept the invitation on the web, sign in, set up and
  confirm your identity. An owner's or admin's Servonaut then gives you access
  to the team vault while it is open or running `servonaut connect`:
  automatically, or after their approval if the vault requires it. Until then
  the Vault screen says you are waiting for access.
- **On another device:** run `servonaut vault devices add` there and approve it
  from a device you already use, or `servonaut vault recover` with your
  recovery key.

Servonaut also keeps your Memory Sync key and your config sync key in your personal vault, as items named "Servonaut Memory Sync key" and "Servonaut config sync key". `servonaut vault items` lists them by those names and never shows their contents; they cannot be deleted while they are in use. Your recovery key (it starts with `SVRK1-`) is the only way back into the vault if you lose all your devices. Without both, the vault and these keys cannot be opened again; see [Starting over](#starting-over-with-an-empty-personal-vault). To move an account that still uses a passphrase, run `servonaut memory move-key-to-vault`; see [Moving an existing account to the vault](memory.md#moving-an-existing-account-to-the-vault).

A computer keeps one vault key file, `~/.servonaut/vault/vault_keys.json`. When it belongs to another Servonaut account, `vault setup`, `vault recover`, `vault devices add` and `vault reset-identity` don't replace it and say so. Sign in as that account, or move the file somewhere safe to use yours here. Keep both files: to switch back, swap them.

Use `servonaut vault devices approve <device-id>` only while comparing the
six-digit safety code on both devices. A mismatch rejects that registration;
start again with the new device rather than retrying it. `devices revoke` asks
for a reason because reporting a device as lost or compromised can require
vault-key rotation and expose affected SSH keys for review. The command says
how many vaults and items that is, and how many of your approvals were withdrawn.

### The two recovery keys

- **Your recovery key** starts with `SVRK1-`. `vault setup` shows it once. `vault recover` uses it to add a device when you have no other one.
- **A vault's recovery key** starts with `SVTR1-`. It belongs to one vault and `vault escrow setup` shows it once. It opens team vaults. Servonaut cannot yet open a personal vault with it after an identity reset.

### Resetting your vault identity

`vault reset-identity` replaces your vault identity, for example after you lost every device and your `SVRK1-` recovery key. Before anything is sent it says what you would lose.

Team vaults that only you can open are named, with the members who are waiting for access to them. Their items would be lost for the whole team. To keep them, let somebody else in first with `servonaut vault grants process`. To go on, you type the name of each such vault at a terminal; `--yes` does not skip that:

```
You are the only one who can open these team vaults. After the reset their items are lost for the whole team:
  "Team vault" (team example-team)
    Waiting for access: Alex Example
To keep them, let somebody else in first: servonaut vault grants process
Type Team vault to give up this vault, or press Enter to stop:
```

The items of your personal vault cannot be opened after a reset. `vault start-over` then makes a new, empty one.

### Starting over with an empty personal vault

When nothing can open your personal vault any more, `vault list` shows it as `cannot be opened` in the State column and `vault status` says:

```
Next step: Your personal vault cannot be opened any more: as far as the Servonaut service knows, no device and no recovery key holds its key. You can start over with an empty vault; the items in the old one are lost.
  Run: servonaut vault start-over
```

In the app, choose **Start over** (`N`) in the vault list of the Vault screen. It's there when your personal vault cannot be opened and may be replaced, and shows the same review. You type the vault's name to remove it. It doesn't ask for `LOST`: if something could still open the vault, you choose **Start over without it** instead of **Keep the vault**.

`start-over` removes that vault for good and creates a new, empty one. It only works on your own personal vault. It first lists what would be removed: the items (names are encrypted, so SSH keys are shown by fingerprint), your servers that use a key from the vault, config snapshots, exposure warnings and the Memory Sync key. `--dry-run` shows this list and sends nothing.

To go on you type the vault's name at a terminal. If the vault still has its own `SVTR1-` recovery key, you are first asked to type `LOST`; keep the vault instead if you still have that key and want to wait until Servonaut can use it. This case can also need a recent two-factor sign-in (`servonaut login --force`).

| Option | What it does |
| --- | --- |
| `--vault VAULT` | Vault id, or the vault's name as `vault list` shows it. |
| `--dry-run` | Only show what would be removed. |
| `--no-create` | Do not create a new vault afterwards. |

The command exits with `0` when it finished, `1` when it was refused and `5` when you stopped it. With `--json` it prints one object, and a refusal carries a `code`. If the service did not answer, run the command again: it checks what happened first.

Afterwards:

- Import your SSH keys again: `servonaut vault import ssh --vault Personal --path ~/.ssh/<key>`.
- Remove the old public keys from `authorized_keys` on your servers if a lost device could still hold the private keys.
- Set up Memory Sync again: open **Memory Sync** and choose **Set up Memory Sync**. Memory uploaded before stays on the service, but it can no longer be opened.
- Config sync makes a new key with your next upload.

Vault and item commands are:

```
servonaut vault create [--team TEAM] [--name NAME] [--grant-policy auto|approval]
servonaut vault list
servonaut vault items --vault VAULT_ID [--include-deleted] [--names]
servonaut vault show ITEM_ID --vault VAULT_ID [--reveal --yes]
servonaut vault import ssh --vault VAULT_ID --path PATH [--name NAME] [--break-glass --from-cidr CIDR [--from-cidr CIDR ...]]
servonaut vault import bitwarden --vault VAULT_ID --item BITWARDEN_ITEM_ID [--name NAME]
servonaut vault rename ITEM_ID --vault VAULT_ID --name NAME
servonaut vault delete ITEM_ID --vault VAULT_ID [--unbind] [--yes]
servonaut vault delete ITEM_ID --vault VAULT_ID --unverified [--unbind] [--yes]
servonaut vault bind SERVER ITEM_ID --vault VAULT_ID --team TEAM [--login USER] (--host-key 'OPENSSH_HOST_KEY' [--host-key ...] | --pin-host-key) --yes
servonaut vault bind-personal --vault VAULT_ID --item ITEM_ID --provider PROVIDER --instance-id INSTANCE_ID --hostname HOST --login USER --host-key 'OPENSSH_HOST_KEY' [--host-key 'OPENSSH_HOST_KEY' ...]
servonaut vault auto-bind [--vault VAULT_ID | --team TEAM] [--fetch-host-keys] [--dry-run] [--yes]
servonaut vault rotate --vault VAULT_ID --yes
servonaut vault exposures --vault VAULT_ID
servonaut vault exposures --vault VAULT_ID --rotate-ssh ITEM_ID --team TEAM --server SERVER_ID [--server SERVER_ID ...] --yes
servonaut vault grants process [--vault VAULT_ID] [--yes]
servonaut vault verify-member MEMBER
```

`items` lists one line per item with its name, type, item ID and public key
fingerprint. The names of SSH keys are encrypted, so they are shown only with
`--names`. `import` answers with the same four values. Encrypted records are
part of the `--json` output only.

If a command says that you have no vault or item with an ID, check it with
`servonaut vault list` or `servonaut vault items --vault VAULT_ID`.

`grants process` without `--vault` goes through all your vaults. It exits with
`1` when one of them could not be processed, and `--json` output marks that
vault with `vault_failed`. When the service does not answer or its read limit is
used up, the vaults after that one are left for the next run.

Every `--vault VAULT_ID` also accepts the vault's name as `vault list` shows
it (matched exactly, or ignoring case when that is unambiguous). If several
vaults share a name, pass the id.

`delete` refuses a key that is still assigned to servers. With `--unbind` (vault
owner or admin) it first removes the saved assignments for every member, then
deletes the key, after you confirm the unbind (`--yes` skips the prompt); a key that
shows no assignments is deleted normally, and `--unbind` only comes into play if the
service then reports it in use. Importing a key the vault already holds is skipped with a note
and exit code 0.

A key rotation checks every item and does not run while one cannot be verified on the
computer that rotates. `delete --unverified` (vault owner or admin, or the owner of a
personal vault) removes such an item, of any type except Servonaut's own keys; its content
is lost for everybody. It refuses an item that can be verified, does not look at exposures,
and asks you to confirm (`--yes` skips the prompt).

With `--json`, `import` prints one object. A stored key is
`{"imported": true, "item_id": ..., "name": ..., "type": ..., "public_fingerprint": ..., "item": {...}}`
(`item` is the stored, encrypted record); a key the vault already holds is
`{"imported": false, "skipped": "already_in_vault", "item_id": ..., "existing_item_id": ..., "existing_name": ...}`,
where `item_id` and `existing_item_id` are the existing key's id. Check `imported` to tell them apart.

`import ssh` stores the private key file given with `--path`; the file itself
is left unchanged. A key with a passphrase is unlocked first: the command asks
for the passphrase on the terminal (it never takes one as an argument) and
stores the unlocked key, encrypted, in the vault. Outside a terminal it refuses
such a key. To pick from the keys in `~/.ssh` instead, use **Import SSH** on
the Vault screen.

Imports keep the file name or Bitwarden item name by default; `--name` overrides
it. `rename` changes an SSH key's name. Names contain 1–200 characters, with
terminal controls removed; long import names are shortened to fit.

`delete` shows the key's name and fingerprint and asks for confirmation (`--yes`
skips the question). It refuses while the key is bound to a team server or one
of this computer's servers, while a server's binding cannot be checked, or while
the key has open exposures: give those servers another key, or resolve or rotate
the exposures, first. Deletion removes the key from the vault only: servers that
accept it keep accepting it until it is removed from their `authorized_keys`.

In the app, **Items** on the Vault screen lists each SSH key's name, and
**Rename key** and **Delete key** act on the selected key the same way; Delete
key asks you to type DELETE.

`items --names` decrypts SSH key names locally and adds them to the listing.
`items` and `show` print metadata by default. `show --reveal` requires an
explicit confirmation and only displays the value in the terminal; `--json`
never exports revealed values. `rotate` re-keys a vault after membership or
device changes. Review open exposures and rotate deployed SSH keys before
marking any exposure as accepted risk or not deployed.

`bind` pins the host keys you pass with `--host-key` (one OpenSSH public key
per flag, without a host name or comment, for example from `ssh-keyscan`
output). With `--pin-host-key` instead, it pins the keys this machine already
trusts for the server from an earlier `servonaut ssh` login. `bind-personal`
always requires explicit `--host-key` pins. Neither copies trust from an
unverified server record. For a cloud instance, `bind-personal` takes
`--provider aws|ovh|hetzner` and its instance id; for a custom server, use
`--provider custom` and the custom server's name. Renaming a custom server
needs a new binding. A binding pins the address SSH connects to: the private
address for a server reached through a bastion. If a server's address changes
(a cloud server's public IP after a restart), its vault key is not used until
you bind it again.

`auto-bind` gives each of your own servers a key from your personal vault
(or `--vault`): the key file set for the server (its `instance_keys` mapping,
compared by fingerprint, else by file name), else the key named like the
server's key pair (an AWS instance's key pair name), else the key named like
the server, ignoring case and a `.pem`/`.key` extension. It pins the host keys
this computer already trusts for each server from earlier SSH connections,
with the login SSH uses for it. It lists every server with its key, how the
key matched, its login and where the login comes from, the address and the
host-key fingerprints, or why it was skipped: no key with that name, two
different keys with that name, no trusted host key yet, or a vault key bound
already (never replaced). A `note:` line under a server flags what to check
first, such as a login that is only `default_username`. Check the
fingerprints, then confirm, or pass `--yes`. `--dry-run` only shows the list.
`--team TEAM` binds the team vault's keys to the team's shared servers
instead; `--fetch-host-keys` connects once to each server with no trusted host
key yet to record and show it. See [Team vault keys on your servers](team-vault-binding.md).
In the app, the same review is Auto-bind keys on the Vault screen; Use Vault
Key on a server chooses the key named like it for you. When this computer has
no host key for that server yet, Use Vault Key offers Fetch host key: it
connects to the server once, as a first SSH connection does with the default
`ssh.host_key_checking` of `accept-new`, records its host key and shows the
fingerprint for you to check before it is pinned.

`grants process` shares each team vault you administer with the members
waiting for it. On a terminal it asks about each member who needs your
approval first (a changed vault identity, for example), showing their name,
role and safety number; answer `y` only after they confirm the same safety
number. Without a terminal, or with `--yes`, such members stay pending. A member
reads their own number with `servonaut vault status` or on the Vault screen.

Any member can run `grants process` to approve a changed or earlier vault
identity that keeps a team vault closed on this computer; it shows the
identity's safety number and asks `Approve this identity? [y/N]`. Without a
terminal, or with `--yes`, nothing is approved and the command says so; it
still exits 0. `verify-member MEMBER` also lists the member's earlier
identities, with the safety number of each one this computer trusts, so a
teammate whose computer trusts it can read one out. See
[Approving a changed vault identity](team-vault-binding.md#approving-a-changed-vault-identity).

The exposure rotation command installs and proves the replacement on every
selected host, then removes the old key. When every host completes, the
item's open exposures are resolved as rotated, with a note naming the hosts;
if you are not an owner or admin, ask one to resolve them. If any host does
not complete, it exits non-zero, names the servers where the old key may still
log in, and the exposure stays open. Replacing a key in the vault alone does
not close an exposure: `vault exposures` notes when the key was replaced but
may still be on servers.

After importing a Bitwarden SSH item in the Vault screen, you can choose a
team server that already uses that same Bitwarden reference. Servonaut checks
the match, creates the signed native binding, and proves a pinned SSH login.
Only after that proof does it offer a separate confirmation to remove the
server's old Bitwarden reference. It never deletes the Bitwarden item; cancel
or a failed proof leaves the existing server access in place.

For a sole-owner team, `servonaut vault escrow setup --vault VAULT_ID --label
LABEL` prints an offline recovery key once. The new key can open the vault right
away. If it cannot, the command says so, exits with `1` (`--json`:
`"can_open_vault": false`), and `servonaut vault grants process` repeats the
grant. Run that command once for a key made with Servonaut 2.38 or earlier. The
label has 1 to 100 characters, with no control characters and no blanks at its
start or end. `servonaut vault escrow recover` uses a hidden
prompt. A lost or compromised report can require a fresh MFA login before
escrow recovery. Servonaut cannot yet open a personal vault with such a key
after an identity reset.

`servonaut vault escrow list --vault VAULT_ID` shows a vault's recovery keys
with their short ids. `servonaut vault escrow remove --vault VAULT_ID --key ID`
removes one and changes the vault key, after one question for both (`--yes`
without a terminal); in a team, only its owner can. If the vault key cannot be
changed, the command says so, names the command to repeat and ends with an
error. This computer remembers what it removed: if such a key is listed again,
the vault key is not changed until it is removed again. A key that had vanished
from the list and is listed again gets the new vault key only after you say you
still have it, in a terminal. A new recovery key is made with `servonaut vault
escrow setup`.

---

## `servonaut ca`

Manage a team SSH certificate authority. SSH certificates are part of the
Teams plan. The team owner switches them on with `ca enable`, or with
**Switch on SSH certificates** on the TUI's SSH Certificates screen. Switching
them on and enrolling a server need a recent MFA sign-in (`servonaut login`).
The [SSH certificates guide](https://servonaut.dev/docs/ssh-certificates)
covers requirements, certificate lifetimes, rollovers and troubleshooting.

These commands change access on real hosts, so they ask before they act.
`ca enroll`, `ca refresh` and `ca unenroll` run only in an interactive terminal
and need the host name typed to confirm; `--yes` on `ca refresh` and
`ca unenroll` skips only the yes/no question before it. `ca enable` and
`ca revoke` ask yes/no, or take `--yes` in a script.

```
servonaut ca status --team TEAM
servonaut ca enable --team TEAM [--yes]
servonaut ca policy --team TEAM [--set '{"...": "..."}']
servonaut ca enroll SERVER --team TEAM [--break-glass-item ITEM_ID]
servonaut ca refresh SERVER --team TEAM [--yes]
servonaut ca unenroll SERVER --team TEAM [--yes]
servonaut ca certificates --team TEAM [--all]
servonaut ca revoke SERIAL --team TEAM [--note TEXT] [--yes]
servonaut ca krl --team TEAM [--server SERVER]
servonaut ca audit --team TEAM
servonaut ca break-glass-scan --team TEAM [--server SERVER ...] [--hours 24]
servonaut ca jobs --team TEAM
servonaut ca trust --team TEAM
```

A refresh, enrollment or unenrollment started in the web app, including the
refresh of every host during a CA rollover, waits for you to carry it out:
`ca jobs` lists the waiting jobs with the command for each, and running that
`ca refresh`, `ca enroll` or `ca unenroll` carries out the waiting job instead
of starting another. A connected Servonaut tells you when jobs arrive; it never
changes a host without your typed confirmation, which shows the kind of job and
marks each user CA as active, new or retired. During a rollover the refresh
installs the new user CA next to the current one, so certificates from both
work. After the rollover is completed, certificates from the old CA keep
working until they expire. `ca enroll`, `ca refresh` and `ca unenroll` exit
with status 1 when they did not complete: after a clean rollback the host keeps
its previous setup; otherwise the message asks you to check the host's SSH
configuration.

Servonaut remembers each team's CA fingerprints. A rollover is accepted
automatically when it moves forward and Servonaut can link it to the CA it
remembers: the old CA is still listed as retired, or this device saw the new CA
announced during the rollover. Otherwise, and whenever the host CA changes, the
`ca` commands refuse until you compare the new fingerprints with the ones on the
team's SSH access page in the web app and accept them with `ca trust`. It asks
you directly and has no `--yes`; for a changed host CA you type part of its new
fingerprint.

The enrollment path uses a versioned local script and structured enrollment
data. It refuses unrecognised script versions and does not execute server
supplied shell text. `ca certificates` lists the team's certificates that can
still be revoked, newest first: the serial, the member who holds it, its logins
and when it expires. `--all` adds expired, revoked and server certificates.
`ca revoke` revokes one issued certificate by its serial number; `--note`
records why. Enrolled hosts refuse the certificate once they
have the new revocation list: `ca krl` delivers the signed list to selected
enrolled hosts. `ca audit` verifies the append-only certificate issuance log.

A break-glass key is an emergency root key for when certificate logins fail.
Import it into the team vault with `servonaut vault import ssh --break-glass
--from-cidr CIDR` (it may only be used from those networks), then pass its
item ID to `ca enroll --break-glass-item`: enrollment appends it to the host's
`/root/.ssh/authorized_keys` with a `from=` restriction. `ca break-glass-scan`
reads each enrolled host's SSH log over your existing access and reports any
login with a break-glass key to the team, once per event; the team owner is
notified.

If a Servonaut service has SSH certificates switched off, the `ca` commands
say so and nothing is changed: `ca status` reports it and exits 0, and the
other `ca` commands exit 1. Vault keys keep working, so team members connect
to shared servers as before. If the service cannot sign certificates for a
while, the commands say that instead; try again later.

---

## `servonaut db setup`

*Solo and Teams plans — needs an active secret store.* Find the database
settings an app already has on a server (`.env`, `wp-config.php`,
`configuration.php`, `env.php`, compose files) and store them, so
`db_processlist` and `db_top_queries` can read that database. See
[Database credential vault](db-credential-vault.md) for what is scanned and
how the password is kept.

```
servonaut db setup <instance> [--search-path PATH] [--source auto|ssh|local]
                   [--yes | --pick N[,M]] [--label NAME] [--json] [--manual]
```

The scan only reads files on the server. It lists what it found by number;
pick what to store:

```
$ servonaut db setup web-1
Scanning web-1 for database settings (read-only)...
Found 2:
  1  MySQL       shop@127.0.0.1:3306/shop  from /var/www/shop/.env
  2  PostgreSQL  blog@db:5432/blog         from /srv/blog/.env
Store which? [1, 2, all, none — Enter = all]:
Label for #1 (Enter = shop):
Label for #2 (Enter = blog):
Saved shop and blog to Bitwarden Secrets Manager (project …).
Agents and the TUI can now use them (db_processlist, db_top_queries).
```

Answer with a number, a list (`1,3`), `all` or `none`; Enter stores all of
them. With a single result the question is `Store it? [Y/n]`. Each database
is stored under a label (suggested from its folder; Enter keeps it). When a
server has several, name the site with `app=` in `db_processlist` /
`db_top_queries`. Two databases cannot share a label on one server, because
the second would replace the first; labels that differ only in case, spaces
or punctuation (`My Shop`, `my-shop`) count as the same. With `--label` and
several results, the question asks for one number. Neither the password nor
any part of it is printed.

| Flag | Description |
|------|-------------|
| `--search-path PATH` | Folders on the server to search, separated by spaces (default: the SSH user's home folder, `/var/www`, `/srv`, `/home`, `/opt` and `/usr/share/nginx`), or a local `.env` file with `--source local` |
| `--source` | `auto` (default) and `ssh` read the server over SSH; `local` reads the file given with `--search-path` on this computer (required with `local`) |
| `--yes` | Store everything found without asking |
| `--pick N[,M]` | Store these numbers from the list without asking (`1`, `1,3`, `1-3`) |
| `--label NAME` | Store the database under this label instead of the suggested one (only when storing exactly one) |
| `--json` | Print the results as JSON: the connection details of each database found (never the password) and what was saved. Stores nothing unless `--yes` or `--pick` is given |
| `--manual` | Do not scan: type the engine, host, port, user, database and label, then the password (not shown as you type). Needs a terminal |

When nothing is found, the command says where it looked and exits `0`; point
it at the app's folder with `--search-path`. When the server cannot be
reached over SSH, it says so and exits `1`. Without a terminal (a script, a
pipe) it lists what it found, stores nothing and exits `5`, unless `--yes` or
`--pick` says what to store.

**Exit codes:**

| Code | Meaning |
|------|---------|
| `0` | Stored what was chosen, nothing was chosen, or nothing was found |
| `1` | No secret store is active (nothing is scanned; run `servonaut login`, and `servonaut secrets status` shows your plan), the server was not found or could not be reached, or something could not be stored |
| `2` | Invalid flags, or `--pick` names a number that is not in the list |
| `5` | No terminal and neither `--yes` nor `--pick`: nothing stored |
| `130` | Cancelled with Ctrl+C |

---

## `servonaut theme`

List, export and check colour themes. See [Themes](themes.md) for the theme file
format.

| Command | Description |
|---------|-------------|
| `servonaut theme list` | Every theme with its source (`built-in` or `user`) and status: `ok`, a readability warning, or the error that stopped a theme file loading |
| `servonaut theme export <name> [--output PATH] [--force]` | Print any theme as a theme file, as a starting point for your own. With `--output` it writes the file instead, and refuses to replace an existing one unless you add `--force` |
| `servonaut theme check <file>` | Check one theme file and list every problem with its line number |

| Code | Meaning |
|------|---------|
| `0` | Listed, exported, or the file is valid |
| `1` | `check` found problems in the file |
| `2` | `export` names no such theme, the theme follows the terminal's colours and has nothing to export, or the output file could not be written |

---

## Other top-level commands

| Command | Description |
|---------|-------------|
| `servonaut` | Launch the TUI |
| `servonaut --debug` | Launch the TUI with verbose logging |
| `servonaut --update` | Check for and apply updates from PyPI |
| `servonaut --list-backups` | List local configuration backups, newest first |
| `servonaut --restore-backup [N]` | Restore configuration backup `N` from `--list-backups` (1 = newest); without `N`, choose from a list |
| `servonaut --install-desktop` | Add a launcher that opens the TUI in a terminal: **Servonaut (terminal)** on Linux, **Servonaut Terminal** in `~/Applications` on macOS. It replaces the shortcut earlier versions created under the desktop app's name |
| `servonaut --mcp` | Start as an MCP server (stdio transport) |
| `servonaut --mcp-install <agent>` | Auto-install MCP into `claude`, `opencode`, `cursor`, `windsurf`, `vscode`, `codex`, `agy`, `gemini`, or `all` |
| `servonaut --mcp-repair` | Check every coding agent's Servonaut MCP entry and the terminal shortcut, and point the ones that name a removed Servonaut installation at this one. Prints one line per agent; exits with status 1 when an entry still needs a fix by hand |

On a stable release, `servonaut --update` and the in-app update check offer
stable releases only. New versions are published as release candidates (for
example `2.28.0rc1`) a few days before the stable release; pip and pipx
install them only when you ask for one. To try one without touching your
installation, run `pipx run --spec 'servonaut==2.28.0rc1' servonaut`. An
installation that is itself a release candidate is offered newer candidates
and the stable release that follows them. See
[Release candidates](release-candidates.md) for installing one, how updates
behave, and going back to the stable release.

See [MCP Tools reference](mcp-tools.md) for the full list of MCP tools.

See [What a connector is](connectors/1-what-a-connector-is.md) for
`servonaut connector`, the commands for people who write a connector for a
provider that is not built in.
