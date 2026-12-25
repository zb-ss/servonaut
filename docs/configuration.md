# Configuration Guide

All configuration is stored in `~/.servonaut/config.json`. The file is created automatically on first run with sensible defaults.

## Configuration Reference

```json
{
  "version": 2,
  "default_key": "/home/user/.ssh/my-default-key.pem",
  "instance_keys": {
    "i-0123456789abcdef0": "/home/user/.ssh/special-key.pem"
  },
  "default_username": "ec2-user",
  "cache_ttl_seconds": 3600,
  "terminal_emulator": "auto",
  "theme": "servonaut",
  "keyword_store_path": "~/.servonaut/keywords.json",
  "default_scan_paths": ["~/shared/", "/var/log/app.log"],
  "scan_rules": [],
  "connection_profiles": [],
  "connection_rules": []
}
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `version` | int | `2` | Config schema version (auto-migrated from v1) |
| `default_key` | string | `""` | Default SSH key path for all instances |
| `instance_keys` | object | `{}` | Instance-specific key mappings `{instance_id: key_path}` |
| `default_username` | string | `"ec2-user"` | Default SSH username |
| `cache_ttl_seconds` | int | `3600` | Instance cache TTL in seconds (1 hour) |
| `account_retry_seconds` | int | `30` | How long an account that failed to answer a server lookup is left alone before lookups try it again: with several accounts of a provider in MCP and AI chat lookups, and in `servonaut ssh`, `servers verify` and `memory` for an account never listed on this machine that did not answer (a timeout or no connection; an error response waits for the cache TTL) |
| `team_share_rate_limit_wait_seconds` | number | `30` | Total time Share All may wait per server when the service returns `Retry-After`. A longer wait leaves the remaining servers unshared for a later attempt |
| `team_share_rate_limit_retries` | int | `1` | Rate-limit retries per server during Share All; `0` disables retries. The wait budget still applies |
| `team_share_rate_limit_default_wait_seconds` | number | `5` | Wait before retrying a rate-limited share when the service names no `Retry-After`, within the wait budget |
| `batch_failure_detail_limit` | int | `3` | Maximum individual failure notifications per batch, followed by a count of additional failures |
| `account_check_timeout_seconds` | int | `10` | `servonaut ssh`, `servers verify` and `memory`: how long, in all, a server lookup waits for the accounts it lists because they were never listed on this machine. Requests start in the first half and get the second half to answer; what was listed by then counts (for the cache TTL). An account not listed in time gets a note and is tried again after `account_retry_seconds`; `0` lists none |
| `terminal_emulator` | string | `"auto"` | Terminal preference (see [Supported Terminals](#supported-terminals)) |
| `theme` | string | `"servonaut"` | Colour theme for the TUI and desktop app: `servonaut`, `servonaut-light`, or any built-in Textual theme (`nord`, `gruvbox`, `tokyo-night`, `dracula`, `catppuccin-mocha`, `solarized-light`, …). Pick one in Settings → Appearance or with Ctrl+P → Theme; the choice is saved. Your own themes are TOML files in `~/.servonaut/themes/` (see [Themes](themes.md)). Older values `dark` and `light` mean `servonaut` and `servonaut-light`. The `TEXTUAL_THEME` environment variable overrides it for one run |
| `files_sort` | object | `{}` | The order of each Files pane, by side: `local` and `remote`, each as `"<column> <direction>"` with the column `name`, `modified` or `size` and the direction `ascending` or `descending` (for example `"modified descending"`). Servonaut saves it when you leave Files. A missing or unreadable entry means Name ascending |
| `console_colours` | boolean | `true` | Show the colours a server sends in Console output (red errors, green passes). `false` draws every line plain. Settings → Console logs → Show colours from the server. A value that is not `true` or `false` reads as `true` |
| `keyword_store_path` | string | `"~/.servonaut/keywords.json"` | Path to keyword scan results file |
| `repair_stale_install_paths` | bool | `true` | When the TUI or desktop app starts, point coding-agent MCP entries and the terminal shortcut that still name a removed Servonaut installation at the one you are running, and in the macOS desktop app link `~/.local/bin/servonaut` to the app when nothing is there (see [Switching how Servonaut is installed](mcp-tools.md#switching-how-servonaut-is-installed)) |
| `default_scan_paths` | array | `["~/"]` | Default paths to scan on all instances |
| `scan_rules` | array | `[]` | Conditional scan rules (see [Scan Rules](#scan-rules)) |
| `connection_profiles` | array | `[]` | SSH connection profiles (see [Connection Profiles](#connection-profiles)) |
| `connection_rules` | array | `[]` | Rules for applying profiles (see [Connection Rules](#connection-rules)) |

### Team-shared memory (`memory`)

Six `memory` settings bound how memory that teammates share is read, and how a saved finding is uploaded (see [Memory](memory.md)):

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `team_memory_context_timeout_seconds` | float | `3.0` | Longest an AI request (TUI chat, `servonaut ai chat --instance`) waits for team-shared memory; then the request goes on with your own memory only |
| `team_memory_read_timeout_seconds` | float | `10.0` | Longest an explicit read (MCP tools, `servonaut memory show`) waits for team-shared memory |
| `findings_upload_timeout_seconds` | float | `15.0` | Longest the standalone MCP server (and `servonaut connect`) waits to upload a finding it just saved; what is not uploaded in time stays on this computer and is uploaded by a later run (`0` leaves every upload for later) |
| `team_memory_in_ai_context` | bool | `true` | `false` keeps team-shared memory out of the prompts Servonaut's own AI sends (TUI chat, `servonaut ai chat --instance`) and out of what its AI tool calls read (`get_server_memory`, `recall_server_findings`, `list_server_memories`). Those also need the current memory consent wording accepted (see [Consent versions](memory.md#chat-integration)). MCP clients you connect yourself still get it when they ask |
| `notes_context_max_bytes` | int | `4000` | Most bytes of one server's notes one AI request carries: your own notes (comment primer removed), and each sharer's copy, which also counts against `team_memory_context_max_bytes`. Longer notes are cut, and a request that is too large drops your notes only after team-shared memory and every probed module. A value that is not a positive whole number uses the default |
| `team_memory_context_max_bytes` | int | `24000` | Most bytes of team-shared memory (modules, notes and finding titles, all servers together) one AI request carries; a module that does not fit is left out, and a request that is too large drops team-shared memory before any of your own. A value that is not a positive whole number uses the default |

## AWS permissions

Servonaut needs AWS credentials only for EC2 and the AWS tools. The credentials need `ec2:DescribeInstances` and `ec2:DescribeRegions`. Optional features need more:

| Feature | Required permissions |
|---------|---------------------|
| CloudTrail browser | `cloudtrail:LookupEvents` |
| IP ban (WAF) | `wafv2:GetIPSet`, `wafv2:UpdateIPSet` |
| IP ban (Security Groups) | `ec2:AuthorizeSecurityGroupIngress`, `ec2:RevokeSecurityGroupIngress`, `ec2:DescribeSecurityGroups` |
| IP ban (NACLs) | `ec2:CreateNetworkAclEntry`, `ec2:DeleteNetworkAclEntry`, `ec2:DescribeNetworkAcls` |
| CloudWatch Logs | `logs:DescribeLogGroups`, `logs:FilterLogEvents` |
| Verify host keys in Auto-bind | `ec2:GetConsoleOutput` |

OVHcloud uses its own API credentials (application key, secret and consumer key, or OAuth2). Add them in **Settings → OVHcloud**.

## Match Conditions

Match conditions are used by both scan rules and connection rules to target specific instances. All conditions in a rule are AND-ed together — every condition must match.

| Condition | Type | Description |
|-----------|------|-------------|
| `name_contains` | string | Case-insensitive substring match on instance name |
| `name_regex` | string | Regular expression match on instance name (case-insensitive) |
| `region` | string | Exact region match (e.g., `us-east-1`) |
| `id` | string | Exact instance ID match |
| `type_contains` | string | Substring match on instance type (e.g., `t3`) |
| `has_public_ip` | string | `"true"` or `"false"` — whether instance has a public IP |
| `provider` | string | Exact provider label (e.g., `AWS`, `OVH`, `hetzner`, a custom server's provider) |
| `account` | string | Provider account label, any letter case (see [Multiple accounts](multiple-accounts.md)) |
| `group` | string | Exact group match (custom servers) |
| `tag:<key>` | string | Exact match on a tag's value |

## Provider Accounts

Each provider block (`aws`, `hetzner`, `ovh`, `gcp`, `azure`) is that provider's first account.
An `accounts` list inside the block adds more — several AWS profiles, Hetzner
projects, OVH accounts, Google Cloud or Azure logins — whose servers join the fleet as
`label/name`:

```json
{
  "aws": {"accounts": [{"label": "prod", "profile": "prod-admin"}]},
  "hetzner": {"accounts": [{"label": "staging", "api_token": "$HCLOUD_TOKEN_STAGING"}]}
}
```

Every field, the label rules and how servers are referenced are described in
[Multiple accounts per provider](multiple-accounts.md).

Changing Hetzner project recovery identities requires a configuration
filesystem that supports cross-process record locks. This includes adding
or removing projects and restoring a backup that changes their recovery
identities. Ordinary settings can still be saved when record locks are
unavailable.

### Switching AWS off

AWS is on by default. If you don't use AWS, switch it off in **Settings → AWS**
(`"aws": {"enabled": false}`). Servonaut then lists and fetches no AWS servers,
hides the AWS section of the sidebar, and offers AI agents no AWS tools; a call
to one is refused with the reason. Switch it back on there to list your AWS
servers again.

### Google Cloud

The `gcp` object. See [Google Cloud](google-cloud.md) for signing in and roles.
The first six account fields describe the first account; each entry of
`accounts` takes the same fields.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `enabled` | bool | `false` | List Google Cloud servers |
| `label` | string | `""` | Account name; empty shows as `gcp`, or `gcp-2` when another account uses that name |
| `project_ids` | array | `[]` | Projects to list |
| `sign_in` | string | `""` | `machine` or `key_file`; empty means `key_file` when a path is set |
| `credentials_path` | string | `""` | Key file on this device. Never synced |
| `zones` | array | `[]` | Zones to list; empty means all |
| `default_username` | string | `""` | SSH user name; empty uses the app's default |
| `accounts` | array | `[]` | Further accounts |
| `request_timeout_seconds` | number | `20` | Limit for one request |
| `sign_in_timeout_seconds` | number | `30` | Limit for signing in |
| `listing_timeout_seconds` | number | `60` | Limit for listing all projects of an account |
| `operation_wait_seconds` | number | `5` | How long to wait for a power action to report a failure |
| `page_size` | int | `500` | Servers per request, at most 500 |
| `max_parallel_projects` | int | `4` | Projects listed at the same time |

A number that is zero, negative or not a number is replaced by the default.

### Azure

The `azure` object. See [Azure](azure.md) for signing in and roles. The account
fields describe the first account; each entry of `accounts` takes the same
fields.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `enabled` | bool | `false` | List Azure virtual machines |
| `label` | string | `""` | Account name; empty shows as `azure`, or `azure-2` when another account uses that name |
| `subscription_ids` | array | `[]` | Subscriptions to list |
| `resource_groups` | array | `[]` | Resource groups to list; empty means all |
| `sign_in` | string | `""` | `machine` or `client_secret`; empty means `machine`, or `client_secret` when a client secret is saved |
| `tenant_id` | string | `""` | Directory (tenant) ID or domain |
| `client_id` | string | `""` | Application (client) ID of the app registration |
| `client_secret` | string | `""` | The secret, `$ENV_VAR` or `file:` reference. Never synced |
| `default_username` | string | `""` | SSH user name when the machine names none; empty uses the app's default |
| `accounts` | array | `[]` | Further accounts |
| `cloud` | string | `"public"` | `public`, `usgov` or `china`, for every account. The last two are untested |
| `request_timeout_seconds` | number | `20` | Limit for one request |
| `sign_in_timeout_seconds` | number | `30` | Limit for signing in |
| `listing_timeout_seconds` | number | `60` | Limit for listing an account |
| `operation_wait_seconds` | number | `5` | How long to wait for a power action to report a failure |
| `state_settle_seconds` | number | `120` | After a power action, how long the state is read from the machine itself |
| `page_size` | int | `1000` | Servers per request, at most 1000 |

A number that is zero, negative or not a number is replaced by the default.

## Scan Rules

Scan rules define what paths to search and commands to execute when scanning servers. Rules only apply to instances matching their conditions.

```json
{
  "scan_rules": [
    {
      "name": "Web server logs",
      "match_conditions": {
        "name_contains": "web",
        "region": "us-east-1"
      },
      "scan_paths": [
        "/var/log/nginx/access.log",
        "/var/log/nginx/error.log"
      ],
      "scan_commands": [
        "grep -r 'ERROR' /var/www/html/logs/"
      ]
    }
  ]
}
```

| Field | Type | Description |
|-------|------|-------------|
| `name` | string | Descriptive name for the rule |
| `match_conditions` | object | Conditions to match instances (see [Match Conditions](#match-conditions)) |
| `scan_paths` | array | File paths to scan for keywords on matching instances |
| `scan_commands` | array | Shell commands to run on matching instances |

Scan results are stored persistently in the keyword store and searchable from the TUI.

## Connection Profiles

Connection profiles define how to connect to instances, including bastion/jump host configuration.

```json
{
  "connection_profiles": [
    {
      "name": "private-vpc-bastion",
      "bastion_host": "bastion.example.com",
      "bastion_user": "ubuntu",
      "bastion_key": "/home/user/.ssh/bastion-key.pem",
      "username": "ubuntu",
      "ssh_port": 22,
      "extra_ssh_options": []
    }
  ]
}
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `name` | string | — | Profile identifier (referenced by connection rules) |
| `bastion_host` | string | — | Bastion hostname or IP |
| `bastion_user` | string | `"ec2-user"` | Username for bastion connection |
| `bastion_key` | string | — | SSH key for bastion (optional — if omitted, uses same key as target) |
| `username` | string | — | SSH username for the **target** host (overrides `default_username`) |
| `proxy_command` | string | — | Custom ProxyCommand (optional — overrides bastion settings) |
| `ssh_port` | int | `22` | SSH port on bastion host |
| `extra_ssh_options` | array | `[]` | Extra `-o KEY=VALUE` entries for the target connection (see [Per-host SSH tuning](#per-host-ssh-tuning)) |

### How Proxy Works

The proxy method is chosen automatically based on what's configured:

| Configuration | SSH Method | Use Case |
|---------------|------------|----------|
| The bastion is one of your servers with a Servonaut Vault key | `-o ProxyCommand` with the bastion's vault key and pinned host keys | Bastion key kept in the vault (see below) |
| `bastion_key` is set | `-o ProxyCommand` with `-i` flag | Bastion needs a different key than the target |
| No `bastion_key` | `-o ProxyCommand` (`-J` when `ssh.host_key_checking` is `off`, and on Windows) | Bastion uses your SSH agent or default keys |
| `proxy_command` is set | `-o ProxyCommand` (raw) | Advanced/custom proxy setups |

When a bastion profile matches, the target host automatically switches to the instance's **private IP**.

The bastion hop runs as its own `ssh` process and verifies the bastion's
host key with the same settings as the target (see
[SSH host-key verification](#ssh-host-key-verification)). OpenSSH does not
apply command-line options to a `-J` jump host, which is why Servonaut spells
the hop out as a `ProxyCommand`. It forwards to the target the way `-J`
does, so IPv6 targets work through a bastion too. On Windows the hop still uses `-J`, so the
bastion is verified by your own OpenSSH configuration: add
`StrictHostKeyChecking accept-new` for it in `~/.ssh/config` so it is never
asked about interactively. A raw `proxy_command` is used exactly as written;
its host-key handling is up to that command.

#### A bastion with a Servonaut Vault key

When the bastion is itself one of your servers (an AWS, OVH or Hetzner
instance, a server of a connected provider, a custom server, or a server a team
shares) and that server has a Servonaut Vault key, the hop logs in with that key and the login its binding
names, and checks the bastion's host key against the binding's pinned keys.
No key file for the bastion is needed on this computer, and `bastion_key` is
not used. The hop still dials the bastion as `bastion_host` names it, so an
ssh_config alias of that name keeps its HostName, Port or ProxyJump.

This applies to `servonaut ssh`, the MCP server, the relay, and in the app to
connecting, Console, Files and followed logs. Server
memory probes and keyword scans still reach the bastion with your own SSH
setup.

- The bastion is found by `bastion_host` and `ssh_port`: among your own
  servers, the one whose address is that host and port (a cloud server's
  public address, a custom server's host), else the one named `bastion_host`;
  then the same among the servers your teams share (a shared server's
  private address never counts: the team's network is not yours). When no
  server, or several, match, the hop uses your own SSH setup.
- A bastion binding that fails verification (a signature or pin that does
  not match, or a bastion whose address changed since it was bound) stops
  the connection, as for any server bound to a vault key. When the key only
  cannot be used here (a locked vault, a Servonaut service that cannot be
  reached, no `ssh-agent`), the hop uses your own SSH setup.
- A bastion that a connection rule itself routes through a bastion or a
  `proxy_command` is reached the usual way.
- On Windows the hop keeps `-J` and your own SSH setup: OpenSSH there cannot
  run the hop that would use the vault key.

Without a vault key for the bastion, the hop uses your own SSH setup: your
SSH agent, your `~/.ssh/config` and default keys, or `bastion_key`. It is
never given the target's vault key.

### Per-host SSH tuning

`extra_ssh_options` lets you pass arbitrary `-o KEY=VALUE` flags to a specific subset of hosts without weakening your global SSH defaults. Each entry is the `KEY=VALUE` string — the leading `-o` is added automatically. The options are applied before proxy/identity flags, so they also flow through bastion connections.

The same field is also available on each `custom_servers` entry (see [Custom Servers](#custom-servers)), and both are merged together at connect time — profile options first, then custom-server options.

**Common uses:**

| Goal | Entry |
|------|-------|
| Talk to a legacy OpenSSH (< 7.2) server that only supports `ssh-rsa` (SHA-1) | `"HostKeyAlgorithms=+ssh-rsa,ssh-dss"` + `"PubkeyAcceptedAlgorithms=+ssh-rsa"` |
| Enable old ciphers on an ancient host | `"Ciphers=+aes128-cbc"` |
| Keep long SSH sessions alive through a NAT | `"ServerAliveInterval=30"`, `"ServerAliveCountMax=3"` |
| Bump the connect timeout for flaky networks | `"ConnectTimeout=20"` |
| Force IPv4 | `"AddressFamily=inet"` |

**Legacy host example** (a profile matched via a connection rule):

```json
{
  "connection_profiles": [
    {
      "name": "legacy-shared-hosting",
      "username": "appuser",
      "extra_ssh_options": [
        "HostKeyAlgorithms=+ssh-rsa,ssh-dss",
        "PubkeyAcceptedAlgorithms=+ssh-rsa"
      ]
    }
  ]
}
```

> **Security note:** Re-enabling SHA-1 signatures (`ssh-rsa`) or DSA (`ssh-dss`) weakens the cryptographic guarantees of the connection. Scope these options to the specific hosts that need them via `extra_ssh_options` — **never** set them globally in your `~/.ssh/config`.


### Team options that run programs

Connection profiles and custom servers can arrive from a team configuration
(Pull Latest on the team screen). Most SSH options in them, such as timeouts,
keep-alives, ciphers, ports and host-key algorithms, are used as they are. An
option that makes SSH run a program, load a library, read more settings, hand
your SSH keys or environment to the server, or write to a file on your
computer waits for your approval. So does any option Servonaut does not
recognise. The options that wait are `ProxyCommand`, `ProxyJump`, `ProxyUseFdpass`,
`LocalCommand`, `PermitLocalCommand`, `KnownHostsCommand`, `RemoteCommand`,
`PKCS11Provider`, `SmartcardDevice`, `SecurityKeyProvider`, `XAuthLocation`,
`ForwardX11`, `ForwardX11Trusted`, `ForwardAgent`, `GSSAPIDelegateCredentials`,
`SendEnv`, `RemoteForward`, `StreamLocalBindUnlink`, `UserKnownHostsFile`,
`UserKnownHostsFile2`, `IgnoreUnknown`, `Include`, `Match` and `Host`. Switching one of the on/off
ones off (`ForwardAgent=no`) needs no approval.

Until you allow it, a connection that needs the option is not started. The
message names the profile or server, the option and where it came from, for
example: `Not connecting: the connection profile 'jump' came from team Ops and
sets ProxyCommand, which runs a program on this computer. To allow it, run
"servonaut team options" or open Settings > Connections.` In the TUI it is an
error notice; `servonaut ssh` prints it and exits with code `4`; MCP tools
answer `Error: Not connecting: ...`; a relay request is rejected with the same
sentence. When a Pull Latest brings such options, its preview says how many and
lists them, and after you apply it a notice says how many need approval.

**Settings → Connections** has a block **Team options that run programs**,
shown only while a team option is on the list, allowed ones included. Its table has the columns
**Option**, **From** and **State**. Select a row, read the whole option on the
line under the table, and press **Allow** or **Refuse**. On the command line
use [`servonaut team options`](cli-reference.md#servonaut-team-options).

An option that was already saved when Servonaut started recording where
settings come from cannot be told apart from one you wrote yourself, so a
signed-in user who has such an option is asked once, with a notice at start
(and after signing in). Options you add by hand to your own profiles are not
asked about.

A team `HostName`, `HostKeyAlias`, `User` or `Port` value that contains quotes,
spaces or shell symbols is refused in the same way. A profile that uses the
bastion host, user and key fields needs no approval, because Servonaut builds
that hop itself; prefer those fields to a `ProxyCommand` or `ProxyJump` option.

The decisions are kept in `config.json`:

```json
{
  "ssh": {
    "team_options": [
      {"option": "proxycommand=ssh -W %h:%p jump.example.net",
       "team_name": "Ops", "allowed": true}
    ]
  }
}
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `ssh.team_options` | array | `[]` | One item per option text: `option` (the lower-cased name, `=`, then the value), `team`, `team_name` and `allowed`. An option listed here is refused until its item has `"allowed": true`; only the JSON value `true` allows. Written when a team configuration is applied and changed by Settings and `servonaut team options`; it is never part of what a team receives. |
| `ssh.team_options_checked` | bool | `false` | Set by Servonaut once the options saved before this list existed have been looked at; leave it alone |

## SSH host-key verification

Servonaut connects through your system OpenSSH client and checks each
server's host key, so a changed key (a rebuilt server, or someone
intercepting the connection) stops the connection instead of going
unnoticed. The `ssh.host_key_checking` setting controls this:

```json
{
  "ssh": {
    "host_key_checking": "accept-new"
  }
}
```

| Value | Behaviour |
|-------|-----------|
| `accept-new` (default) | Trust on first use: the first connection to a host records its key, and a later connection presenting a different key is refused. |
| `yes` | Known hosts only: a host whose key is not already recorded is refused. |
| `off` | No verification. This was the behaviour before the setting existed; use it only when you knowingly need it. |

Any other value falls back to `accept-new`, with a warning in the log.

**Known hosts files.** New keys are recorded in Servonaut's own file,
`~/.servonaut/known_hosts`, which is created readable only by you. Your
`~/.ssh/known_hosts` is read too, so custom servers you already trust with
plain `ssh` connect without a new first-use step. Servonaut only uses its
own file while it is a regular file that you own, in a directory you own,
and neither can be written by anyone else; if `~/.servonaut` is writable by
your group (as a `umask` of `002` leaves it), that write access is removed.
When the file cannot be used, Servonaut logs a warning and checks against
`~/.ssh/known_hosts` alone, in `yes` mode, so that new keys are never
written to your own file: hosts you already know still connect, and new
hosts are refused, with a message saying why, until the file is fixed or
removed. A home directory whose path contains `${` cannot be passed to
OpenSSH literally; every host is then refused with an explanation.

**Cloud instances are pinned by instance, not by address.** AWS, OVH and
Hetzner instances are recorded under a stable name,
`provider:region:instance-id` (for example `aws:us-east-1:i-0abc…`), through
OpenSSH's `HostKeyAlias`. Private addresses repeat across networks and
regions, and public addresses are reused after an instance is released, so
pinning by address would raise false "key changed" alarms. Custom servers
keep their host name. With `yes`, a cloud instance is accepted only when its
key is recorded under that name.

**Where it applies.** The setting covers every connection Servonaut makes:
interactive sessions, Console, Files (listing and transfers), followed logs, scans, server memory probes, **Verify SSH**, the MCP server, the
relay listener and bastion hops (see [How Proxy Works](#how-proxy-works)).
These options come first on the command line, so neither `extra_ssh_options`
nor your `~/.ssh/config` can override them. With `accept-new` and `yes`,
OpenSSH never asks about a host key, and it does not rewrite recorded keys
when a server offers new ones (`UpdateHostKeys=no`). Background work (the
MCP server, the relay listener, scans, memory probes, live monitoring and
the TUI's own commands) also runs without a terminal, and unattended work
in `BatchMode`, so it can never stop to wait for an answer.

**When a host key changes.** The connection is refused, and Servonaut names
the host and gives the command that removes the old entry, for example:

```text
SSH host key for [web-1.example.com]:2222 has changed, so the connection was
refused. ... remove the old one and reconnect:
ssh-keygen -R '[web-1.example.com]:2222' -f ~/.servonaut/known_hosts
```

Before running it, confirm the new key is genuine, for example by comparing
its fingerprint with the one shown in your provider's console. When the old
entry lives in `~/.ssh/known_hosts`, the command names that file instead.
Command output, MCP `run_command` / `get_logs`, file transfers, scans,
memory builds and **Verify SSH** all report the change this way. Messages
for the MCP server and the relay listener also say that a person must
verify the new fingerprint before anything is removed.

A remote command can print anything, including text that looks like
OpenSSH's warning, so Servonaut does not read ssh's messages from the
command's error output: for unattended connections ssh writes them to a
private temporary file instead (`ssh -E`, removed afterwards), and a bastion
hop does the same. A removal command is only suggested when ssh itself
failed and its message names this connection's server (or its bastion) and
a known_hosts file this connection used; anything else is reported as a
failed host-key verification without a command. `scp` cannot write such a
file, so for file transfers its own error output is checked, including the
exit code 1 that `scp` from OpenSSH before 9.0 (or with `-O`) uses.

**Upgrading from an earlier version.** Earlier versions did not check host
keys. After upgrading, the first connection to each server records its key;
nothing needs to be done beforehand. For a custom server whose key has
changed since you last connected to it with plain `ssh`, that first
connection reports the change; follow the message. A cloud instance is
always recorded afresh under its instance name on its first connection,
even when `~/.ssh/known_hosts` already holds its key under its address:
with `accept-new` this happens automatically. Bastions without a
`bastion_key` are now reached through a `ProxyCommand` rather than `-J`. To
keep the previous behaviour, set `"host_key_checking": "off"`. `servonaut
servers verify` has always checked host keys (trusting a new host,
refusing a changed one) and keeps doing so with `off`.

## Live SSH monitoring

Press **L** on a server's actions screen to start or stop the compact live
metrics section. It shows CPU, memory, load, root disk usage, and uptime
alongside the server's other details and actions.

Monitoring runs read-only Linux commands. It needs SSH access with a local
key or an available SSH agent; it cannot prompt for a password or unlock a
key. If authentication fails, check the SSH username and key, then press
**L** to retry. Polling stops when you leave the screen.

For OVH, monitoring uses `ovh.default_username` (or the provider's default
username) and chooses the key in this order: `instance_keys`,
`ovh.default_ssh_key`, `default_key`, then local key discovery. Bitwarden
SSH refs used by interactive SSH Connect are not resolved by live monitoring;
load the corresponding key into your SSH agent or configure a local key.

The `ssh` configuration object accepts these monitoring settings:

| Field | Default | Description |
|-------|---------|-------------|
| `live_stats_interval_seconds` | `3.0` | Delay after each successful sample; must be positive |
| `live_stats_timeout_seconds` | `20.0` | Total SSH command deadline, including connection setup; must be positive |

Existing configurations receive these defaults automatically. Choose a
monitoring timeout long enough for the configured SSH `connect_timeout`
and the remote command to complete.

Files allows `ssh.connect_timeout` plus `ssh.listing_allowance_seconds`
for each remote listing. The listing allowance defaults to `15.0` seconds;
increase it for large or slow directories. It may be zero and must be finite.

Files settings in the `ssh` object:

| Field | Default | Description |
|-------|---------|-------------|
| `shared_connection_persist_seconds` | `60` | How long the shared connection Files keeps per open server stays alive after its last use (`ControlPersist`); minimum 1 |
| `transfer_poll_seconds` | `1.0` | How often a running transfer's destination size is read to show progress; must be finite and above 0 |
| `transfer_concurrency` | `1` | How many transfers run at once; whole number, minimum 1 |

Where multiplexing is unsupported (Windows) Files opens one connection per action instead.

## Bitwarden SSH key timings

These fields of the `ssh` object tune how Bitwarden SSH key references are
looked up and how long key files are kept (see the Bitwarden SSH guide):

| Field | Default | Description |
|-------|---------|-------------|
| `bw_ref_memo_ttl_seconds` | `60.0` | How long a server's SSH key reference lookup (found or not) is reused by the app and the MCP server; 1 to 3600 |
| `bw_failed_ref_lookup_memo_seconds` | `15.0` | How long a failed reference lookup is not retried; 1 to 600 |
| `bw_ref_lookup_timeout_seconds` | `5.0` | Longest wait for one reference lookup before connecting without the Bitwarden key; 0.5 to 60 |
| `bw_key_file_ttl_seconds` | `600.0` | How often a key is read from Bitwarden again; 10 to 86400 |
| `bw_superseded_key_grace_seconds` | `null` | How long the file of a rotated key is kept; `null` means the same as `bw_key_file_ttl_seconds`; 10 to 86400 |

The interactive app (its screens and its memory, log and scan services) reads
all five fields. The MCP server reads only
`bw_ref_memo_ttl_seconds`, which also sets how long a failed lookup is
remembered there; its key files are written per call, so the other fields do
not apply to it. The `servonaut` command-line commands read none of them.

Existing configurations receive the defaults automatically. A value outside
its range, or not a number, is replaced by the default with a warning in the
log. The app reads the values when it starts, so restart it after changing
them.

## Custom Servers

Non-AWS servers (DigitalOcean, Hetzner, bare-metal, shared hosting, etc.) live under `custom_servers`. They show up in the instance list alongside AWS instances and use the same SSH, Files and Console screens.

```json
{
  "custom_servers": [
    {
      "name": "my-vps",
      "host": "203.0.113.10",
      "username": "root",
      "ssh_key": "~/.ssh/vps-key",
      "port": 22,
      "provider": "Hetzner",
      "group": "web",
      "tags": { "env": "prod" },
      "extra_ssh_options": []
    }
  ]
}
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `name` | string | — | Unique server identifier (shown in the instance list) |
| `host` | string | — | Hostname or IP address |
| `username` | string | `"root"` | SSH username |
| `ssh_key` | string | `""` | Path to SSH key file (supports `~` expansion) |
| `port` | int | `22` | SSH port — forwarded to both `ssh -p` and `scp -P` |
| `provider` | string | `""` | Free-form provider label (e.g., `"Hetzner"`) |
| `group` | string | `""` | Optional grouping label for match conditions |
| `tags` | object | `{}` | Arbitrary key/value metadata, targetable via `tag:<key>` match conditions |
| `extra_ssh_options` | array | `[]` | Extra `-o KEY=VALUE` entries (see [Per-host SSH tuning](#per-host-ssh-tuning)) |

Custom servers can also be added/edited/removed from the **Custom Servers** screen in the TUI, including the `extra_ssh_options` field as a multi-line input.

## Connection Rules

Connection rules link profiles to instances via match conditions.

```json
{
  "connection_rules": [
    {
      "name": "Private instances via bastion",
      "match_conditions": {
        "name_contains": "private",
        "region": "us-west-2"
      },
      "profile_name": "private-vpc-bastion"
    }
  ]
}
```

| Field | Type | Description |
|-------|------|-------------|
| `name` | string | Rule description |
| `match_conditions` | object | Conditions to match instances (see [Match Conditions](#match-conditions)) |
| `profile_name` | string | Name of connection profile to apply |

Rules are evaluated **in order** — the first matching rule wins. If the referenced profile doesn't exist, a warning is shown in Console.

## AI Provider

Configure AI log analysis under the `ai_provider` key. Each provider has its own dedicated API-key field so keys don't leak across providers:

```json
{
  "ai_provider": {
    "provider": "openai",
    "openai_api_key": "$OPENAI_API_KEY",
    "anthropic_api_key": "$ANTHROPIC_API_KEY",
    "gemini_api_key": "$GEMINI_API_KEY",
    "ollama_api_key": "",
    "model": "",
    "base_url": "",
    "max_tokens": 2000,
    "temperature": 0.3
  }
}
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `provider` | string | `"openai"` | Active provider: `openai`, `anthropic`, `gemini`, `ollama`, or `servonaut` |
| `openai_api_key` | string | `""` | OpenAI key (supports secret references — see below) |
| `anthropic_api_key` | string | `""` | Anthropic key (supports secret references) |
| `gemini_api_key` | string | `""` | Google Gemini key (supports secret references) |
| `ollama_api_key` | string | `""` | Optional [Ollama Cloud](https://docs.ollama.com/cloud) key — leave empty for local installs |
| `api_key` | string | `""` | **Legacy.** Pre-v4 single shared key. Still read on disk for one-release rollback safety; new configs should populate the per-provider fields above |
| `model` | string | `""` | Model name (empty = provider default) |
| `base_url` | string | `""` | Custom API base URL — set to `https://ollama.com` to point Ollama at the cloud instead of `http://localhost:11434` |
| `max_tokens` | int | `2000` | Maximum response tokens |
| `temperature` | float | `0.3` | Sampling temperature |
| `stream_silence_timeout_seconds` | float | `35.0` | Servonaut AI only: how long a streamed reply may go without any data (the service sends a keep-alive about every 15 s) before the connection counts as lost. Accepted range 20–600; values outside it are clamped. Time spent answering a tool prompt or running a tool does not count |
| `tool_confirm_timeout_seconds` | float | `50.0` | How long a tool confirmation prompt stays open, in the Servonaut AI chat and in the chat with your own provider keys. When it passes, the prompt closes and the tool is not run. The service waits about 60 s for a tool result by default, so keep this below that. When the service pauses the reply while your tools run, its own time limit applies instead, which leaves longer to decide |
| `readonly_command_allowlist` | array | `ls`, `cat`, `grep`, `ps`, `df`, `du`, `top`, `free`, `uptime`, `whoami`, `hostname`, `uname`, `date`, `w`, `netstat`, `ss`, `ip`, `ifconfig`, `head`, `tail`, `wc`, `sort`, `find`, `file`, `stat` | Servonaut AI only: the commands the AI may run through `ssh_exec_readonly` without asking, alone or piped into each other. Anything else (`sudo`, `&&`, `;`, redirects, `$(...)`, or a command not on the list such as `systemctl status`, `journalctl`, `docker ps`, `dig`, `nslookup` or `ping`) asks first in the app, with a note that says why (the command, an option or a path needs approval, or Servonaut does not know the server's shell yet). A listed command runs without asking only on a server whose server memory (built within its time to live) shows a Linux, macOS, BSD or other Unix system; for any other server it asks, and the note says to build the server's memory. In a `servonaut connect` session, such a command is refused unless `relay.ai_tool_auto_approve` is `"dangerous"` and the account allows dangerous AI tools; on an account without dangerous AI tools it is refused in the app too. The argument rules of the [MCP standard level](mcp-tools.md#guard-levels) apply to the listed commands too. A name you add runs with any arguments, so do not add shells or tools that change the system. A value that is not a list of strings counts as empty, so every command asks. There is no Settings field for it yet |

Default models per provider: OpenAI → `gpt-4o-mini`, Anthropic → `claude-sonnet-4-20250514`, Gemini → `gemini-2.0-flash`, Ollama → `llama3`. When using Ollama Cloud, model names take **no `-cloud` suffix** (e.g. `gpt-oss:120b`); the suffix is only used by local Ollama proxying to a cloud model.

**`base_url` and API keys.** When a request carries an API key (OpenAI, Anthropic, Gemini, or Ollama with `ollama_api_key` set), `base_url` must follow the same rule as the [endpoint variables](#environment-variables): `https://`, or `http://` only for `127.0.0.1`, `::1` and `localhost`, with no credentials, query, fragment, spaces or backslashes. Otherwise the request is refused before anything is sent, with an error such as `The OpenAI API key was not sent: ai_provider.base_url must be an https:// URL (...)`. Gemini sends its key in the URL itself, so plain `http://` would expose it to anyone on the path. A keyless Ollama is not affected: `http://192.168.1.20:11434` (a model server elsewhere on your network) keeps working.

No extra install needed — `httpx` ships as a base dependency.

**Tools in the chat with your own provider keys.**

- `chat_tool_guard_level` (`readonly`, `standard` or `dangerous`; Settings → AI chat) decides which tools the model is offered at all.
- Read-only tools run at once. A command on `readonly_command_allowlist` (`run_command`) counts as read-only: it runs over SSH, exactly in the form that was checked.
- A tool that changes something (a command on a server, a power action, saving a finding, a firewall change) asks you first, with the same dialog as the Servonaut AI chat: yes/no, or typing RUN for a dangerous tool. A tool Servonaut does not know as read-only always asks.
- `aws_call` asks with the typed confirmation whenever it can write: `mutate` set, or an operation that is not a read (reads are `describe_*`, `list_*` and the like).
- A call whose arguments do not fit the tool (a wrong type, an unknown name) is refused before anything is shown. A call you declined is not asked again in the same turn.
- The yes/no dialog also offers an **Allow all for this chat** button (no key, so typing cannot choose it). Later yes/no tools of that conversation then run without asking until you switch conversation, close the chat or restart the app. It is never saved. It never covers commands or dangerous tools, nor starting, stopping, rebooting or powering servers on or off (`aws_start_instance`, `aws_stop_instance`, `aws_reboot_instance`, `hetzner_power_on`, `hetzner_power_off`, `hetzner_shutdown`, `hetzner_reboot`, `ovh_start_instance`, `ovh_stop_instance`, `ovh_reboot_instance`, `server_start`, `server_stop`, `server_reboot`): those ask every time, and their dialog does not offer the button.
- `chat_tool_auto_approve` (`readonly`, `standard` or `dangerous`, default `readonly`; Settings → AI chat → "Run without asking up to") lets tools run unasked for unattended use. `standard` runs state-changing tools without asking but still wants RUN typed for a dangerous one; `dangerous` runs everything the guard level allows. It never widens `chat_tool_guard_level`, the command blocklist still applies, and an invalid value counts as `readonly`. With it raised, server data and teammates' notes in the prompt could trigger actions with nobody checking.
- If you decline, close the dialog, do not answer within `tool_confirm_timeout_seconds`, or switch to another conversation, the tool is not run and the model is told so.
- Each answer is recorded in the MCP audit trail (`source` `ai_chat`, `provider` `own_key`, reason `user_approved`, `user_declined`, `confirm_timeout` and so on). A call run without asking has reason `auto_approved` and `approved_by` `setting` or `chat`.

## Vault

The `vault` object controls local client behaviour for encrypted personal and
team vaults. It does not contain a recovery key, a vault key, or an SSH private
key. Those values are stored separately with operating-system key protection.

| Field | Type | Description |
|-------|------|-------------|
| `vault.auto_grant` | bool | Lets an eligible administrator process pending automatic grants. The team vault policy still decides whether approval is required. It does not gate approving a changed or earlier vault identity, which any member can do with Process grants. |
| `vault.strict_verification` | bool | Requires a local safety-number confirmation before a new or changed member identity receives a vault grant. |
| `vault.allow_file_key_store` | bool | Allows the explicitly weaker, mode-restricted local device-key fallback when no trusted OS keyring is available. Keep this disabled unless headless operation requires it. Also what lets a computer without a keychain open the vault-held Memory Sync and config sync keys. |
| `vault.poll_after_seconds` | int | Poll interval used when a live vault-event connection is unavailable. |
| `vault.approval_poll_initial_seconds` / `vault.approval_poll_max_seconds` | number | Initial and capped delay while a new device waits for approval. |
| `vault.agent_key_ttl_seconds` | int | Maximum lifetime of a key loaded into the private SSH agent. |
| `vault.binding_read_cache_seconds` | number | How long Servonaut reuses its last check of which vault key one of your own servers is bound to (default `60`). Reviews that cover all your servers, such as Auto-bind or the check before a key is deleted, then send fewer requests. Deleting a key and binding a server always check again. `0` checks every time. A binding made on another computer can take this long to show here. |
| `vault.binding_read_backoff_seconds` | number | How long Servonaut stops checking server bindings after the service refuses a check (default `60`). It applies when the service limits requests without saying how long to wait, or does not accept the sign-in. A sign-in pause ends as soon as you sign in again. |

Native vault SSH keys are loaded into a private session agent and are never
written as a key file. On a computer without an operating-system keychain (a
server, a container, an unattended runner), `SERVONAUT_VAULT_DEVICE_KEY` may
provide the device-key material, or `vault.allow_file_key_store` may keep it in
a restricted file. Do not use either on an ordinary interactive installation
that has a keychain. The same device key lets the standalone MCP server and
the relay open a vault-held Memory Sync key, so those processes need no
passphrase (see [Memory Sync](memory.md#memory-sync)).

### Config sync

Config sync stores encrypted snapshots of your `config.json` on your Servonaut
account (**Vault & sync → Config sync**, **Account → Manage config snapshots**, or the
command palette `Go to Config sync`; sign in with `servonaut login` first). Tokens, keys and
client secrets are removed before a snapshot is uploaded, and the service only
holds ciphertext. The key that encrypts snapshots is kept one of two ways:

- **In your vault** (when you have one). Config sync keeps a key in your
  personal vault, as the item "Servonaut config sync key". Pushing, pulling and
  restoring need no passphrase; unlocking the vault is the only unlock. A
  restore on another computer needs that computer to be part of your vault.
  New config sync use starts this way when your vault is ready and your account
  has no passphrase snapshots yet.
- **Under a passphrase you choose**, for accounts without a vault, or
  snapshots made before.

**Move key to vault.** When your vault is unlocked and some snapshots still use
a passphrase, the **Config snapshots** screen shows **Move key to vault**. It
asks for your vault recovery key first and checks it. It then uploads your
current config under the vault key and, only after that snapshot exists,
deletes your old passphrase snapshots from the service. If the upload cannot
be confirmed, nothing is deleted. Afterwards the sync passphrase no longer
opens anything, and your vault recovery key is the only recovery path. The
same move is part of `servonaut memory move-key-to-vault` (use `--skip-memory`
to move only this key); see [Moving an existing account to the
vault](memory.md#moving-an-existing-account-to-the-vault).

Servonaut versions older than the one that introduced this cannot restore a
snapshot made under the vault key; update every computer that uses config sync
first.

Runtime state lives under `~/.servonaut/vault/` with owner-only permissions.
It contains wrapped device material, trust pins and rollback state. Removing it
does not recover encrypted vault data; use the recovery flow instead.

## Secrets

API keys and other sensitive values can be externalized so `config.json` is safe to commit to a dotfiles repo.

### Secret Reference Syntax

Any config value that accepts secrets supports three formats. Fields treated as secrets today: `ai_provider.openai_api_key`, `ai_provider.anthropic_api_key`, `ai_provider.gemini_api_key`, `ai_provider.ollama_api_key`, the legacy `ai_provider.api_key`, and `abuseipdb_api_key`.

| Format | Example | How it resolves |
|--------|---------|-----------------|
| `$ENV_VAR` | `$OPENAI_API_KEY` | Reads from environment variable |
| `file:path` | `file:~/.secrets/openai_key` | Reads file contents (whitespace-stripped) |
| Plain text | `sk-abc123...` | Used as-is |

### Auto-loading Secrets File

If `~/.secrets/servonaut.env` exists, it is loaded automatically on startup. This file uses simple `KEY=value` syntax:

```
# ~/.secrets/servonaut.env
OPENAI_API_KEY=sk-abc123...
ANTHROPIC_API_KEY=ant-abc123...
```

Rules:
- Existing environment variables are **not** overwritten (env takes precedence)
- `#` comments and blank lines are supported
- Values may be optionally quoted with single or double quotes
- The file is silently skipped if it doesn't exist

### Example Setup

**`~/.servonaut/config.json`** (safe to commit):
```json
{
  "ai_provider": {
    "provider": "openai",
    "openai_api_key": "$OPENAI_API_KEY",
    "anthropic_api_key": "$ANTHROPIC_API_KEY"
  }
}
```

**`~/.secrets/servonaut.env`** (gitignored, stays local):
```
OPENAI_API_KEY=sk-LwhfdskfjdhskfwueihfFJ...
ANTHROPIC_API_KEY=sk-ant-...
```

Or using a file reference instead:
```json
{
  "ai_provider": {
    "openai_api_key": "file:~/.secrets/openai_key"
  }
}
```

## Environment Variables

These environment variables configure service endpoints and local runtime behavior.

| Variable | Default | Description |
|----------|---------|-------------|
| `SERVONAUT_API_URL` | `https://api.servonaut.dev` | Base URL for the Servonaut API (auth, config sync, teams, entitlements) |
| `SERVONAUT_SITE_URL` | `https://servonaut.dev` | Website base used for the billing and pricing links (opened in your browser; an unacceptable value is ignored) |
| `SERVONAUT_MCP_URL` | `https://mcp.servonaut.dev` | Base URL for the hosted MCP server (premium tools) |
| `SERVONAUT_VAULT_DEVICE_KEY` | — | Device-key material for opening the vault on a computer without an OS keychain (servers, containers, unattended runners). Also lets the standalone MCP server and the relay read a vault-held Memory Sync key. Keep it secret; see [Vault](#vault) |
| `SERVONAUT_RELAY_TOKEN` | — | Legacy/CI override: auth token for `servonaut connect` (the stored `servonaut login` session is used when unset) |
| `SERVONAUT_USER_ID` | — | Legacy/CI override: user ID for `servonaut connect` |
| `SERVONAUT_PYPI_URL` | `https://pypi.org/pypi/servonaut/json` | PyPI JSON document read by the update check (pip and pipx installs) |
| `SERVONAUT_RELEASE_MANIFEST_URL` | `https://releases.servonaut.dev/manifest/stable.json`, or `…/manifest/preview.json` for preview builds | Release manifest read by the update check of packaged builds, such as the desktop app. It must still be signed by a release key built into Servonaut |
| `SERVONAUT_HETZNER_API_URL` | `https://api.hetzner.cloud/v1` | Hetzner Cloud API base URL, version path included |
| `SERVONAUT_GCP_API_URL` | `https://compute.googleapis.com/compute/v1` | Compute Engine API base URL, version path included |
| `SERVONAUT_GCP_TOKEN_URL` | `https://oauth2.googleapis.com/token` | Where a key file signs in |
| `SERVONAUT_AZURE_API_URL` | `https://management.azure.com` (by `cloud`) | Azure management API base URL |
| `SERVONAUT_AZURE_LOGIN_URL` | `https://login.microsoftonline.com` (by `cloud`) | Where an app registration signs in |
| `SERVONAUT_CONFIG_LOCK_WAIT_SECONDS` | `1` | Maximum wait to acquire the local configuration lock, from 0 to 30 seconds. Invalid values use the default |
| `SERVONAUT_CONFIG_LOCK_POLL_SECONDS` | `0.05` | Time between local configuration lock attempts, from 0.01 to 1 second. Invalid values use the default |
| `SERVONAUT_IP_API_URL` | `http://ip-api.com` | Base URL for IP geolocation lookups (CloudWatch IP info, `enrich_ips`) |
| `SERVONAUT_ABUSEIPDB_URL` | `https://api.abuseipdb.com/api/v2` | Base URL for AbuseIPDB reputation lookups |
| `SERVONAUT_STYLE_CACHE_SIZE` | `4096` | Maximum parsed stylesheet sources retained in the process cache to speed startup and theme changes. Set before launching the app; `0` disables this cache. Smaller values reduce retained memory but may require more parsing. An invalid value disables the cache without preventing startup |

Every URL variable above accepts only `https://` URLs; plain `http://` is allowed for `127.0.0.1`, `::1` and `localhost` only, so an override can point at a local test server but never sends requests unencrypted to another machine. URLs with embedded credentials, spaces or backslashes are refused too, and so is a query (`?`) or fragment (`#`): paths are appended to these base URLs, which a query or fragment would swallow. An invalid value is refused rather than silently replaced by the default. The ip-api.com default itself is `http://` because its free tier does not offer HTTPS; an `http://` override of it is still accepted only for those loopback hosts.

### HTTPS required for `SERVONAUT_API_URL` and `SERVONAUT_MCP_URL`

Earlier versions accepted any value for these two variables. Every request to them carries your login token (sign-in, token refresh, and every account, AI and hosted-MCP call), so an `http://` URL to another machine sent that token over the network unencrypted. Such a value is now refused:

- CLI commands that need the variable stop with `Error: SERVONAUT_API_URL must be an https:// URL (http:// is accepted only for 127.0.0.1, ::1 or localhost).` and exit code 1. The message names the variable, never the URL.
- The TUI shows the same error at startup; account features that need the variable report it when used.
- MCP tools that call the API (`api_request`, `mcp_tool_call`) return an `invalid_endpoint` error, and `whoami` reports it as `base_url_error`.
- Nothing is sent to the refused URL, and Servonaut never falls back to the production API in its place.

If you pointed either variable at a development or staging server over plain `http://`, serve that server over HTTPS, or reach it through a loopback address (for example an SSH tunnel to `http://127.0.0.1:8000`).

`servonaut logout` needs the API to revoke your session, so it is refused too while `SERVONAUT_API_URL` is. Don't unset the variable to get a logout through: that would send a token issued by your development server to the production API. Instead run `servonaut logout --local`, or choose **Sign out on this device only** on the TUI's Account screen. Both delete `~/.servonaut/auth.json` (with its cached plan details) without contacting any server; the session itself stays valid on the server that issued it until it expires.

The hosted MCP server tells the CLI where to send tool calls. That address is used only when it has the same scheme, host and port as `SERVONAUT_MCP_URL`; otherwise the CLI ignores it and uses `/mcp/message` on that base, so the login token never goes to another host.

The relay listener's local timeouts can be lengthened on slow or heavily loaded machines. Values are in seconds; a missing, non-numeric, zero, negative or infinite value falls back to the default, so a typo can never make shutdown unbounded.

| Variable | Default | Description |
|----------|---------|-------------|
| `SERVONAUT_RELAY_CONTROL_TIMEOUT_SECONDS` | `2` | Bound on each local control request, such as the TUI asking a background listener to hand over |
| `SERVONAUT_RELAY_CLEANUP_TIMEOUT_SECONDS` | `10` | Deadline for the listener's shutdown cleanup; never shorter than the control timeout |

These can be set inline, exported, or added to `~/.secrets/servonaut.env`:

```
# Point CLI at staging
SERVONAUT_API_URL=https://staging.example.com
SERVONAUT_MCP_URL=https://staging.example.com
```

## Relay Listener (`relay`)

Settings for the Mercure SSE relay used by `servonaut connect` and the
TUI's in-process listener:

```json
{
  "relay": {
    "base_url": "https://api.servonaut.dev",
    "mercure_url": "https://servonaut.dev/.well-known/mercure",
    "heartbeat_interval": 30,
    "heartbeat_rejection_alert_after": 3,
    "ai_tool_auto_approve": "readonly",
    "agent_confirm_reserve_seconds": 15
  }
}
```

| Key | Default | Description |
|-----|---------|-------------|
| `base_url` | _(derived from API base)_ | REST API for heartbeats, Mercure JWTs, and results |
| `mercure_url` | _(derived from API base)_ | The Mercure hub URL |
| `heartbeat_interval` | `30` | Seconds between heartbeats |
| `heartbeat_rejection_alert_after` | `3` | Rejected heartbeats (while your session is still valid) before the listener reports that commands are not being delivered: one `heartbeat_rejected` line in `~/.servonaut/logs/relay.log` and the TUI indicator changes from "connected" to "connecting…". The listener keeps retrying and returns to "connected" once a heartbeat is accepted; until then it renews the session on every Nth rejected heartbeat only. Minimum `1`; lower or non-numeric values are treated as `1` and the default respectively. |
| `ai_tool_auto_approve` | `"readonly"` | Max guard tier run for actions of AI agents without anyone confirming. Above it, the open app [asks on screen](cloud-account.md#requests-from-ai-agents) and `servonaut connect` refuses. Values: `"readonly"`, `"standard"`, or `"dangerous"`. The default is read-only: it runs the reading tools, and listed commands on servers whose shell is known. `"standard"` adds the tools that change state without destroying anything: power-state changes of servers, removing a database profile, reading a log by any path, and the other standard tools. `"dangerous"` adds the rest (for AI chat tool calls the account must also allow dangerous AI tools). A call above the tier is refused with a message that names the setting. Existing configs are moved to `"readonly"` once, when you update; a value you set afterwards is kept. Monitoring probes only read, and a remediation you approve yourself is not governed by this setting. |
| `agent_confirm_reserve_seconds` | `15` | Seconds of an agent's request kept back for running the action after you confirm it. The countdown on screen ends this much before the request expires. A larger value gives you less time to answer. |

`base_url` receives your login token and `mercure_url` the relay subscription token, so both follow the same rule as the endpoint variables above: `https://`, or `http://` only for `127.0.0.1`, `::1` and `localhost`, with no embedded credentials, query, fragment, spaces or backslashes. With any other value `servonaut connect` (and `connect --bg`, before it starts anything) exits with an error naming the key (for example `Error: relay.base_url must be an https:// URL ...`), the TUI reports that the relay failed to start and shows the reason on the relay status screen, and Settings refuses to save it. Previously the TUI listener accepted any URL, and `servonaut connect` refused `http://` even for a loopback test server. If you saved an `http://` address on your network here, change it to `https://`, or clear both fields to use the defaults derived from the API base.

## Supported Terminals

Set `terminal_emulator` to one of the following, `"auto"` for automatic detection, or a custom macOS `.app` bundle / executable path:

- `gnome-terminal`
- `konsole`
- `alacritty` / `Alacritty.app` (macOS)
- `kitty` / `kitty.app` (macOS)
- `xterm`
- `xfce4-terminal`
- `mate-terminal`
- `tilix`
- `Terminal.app` (macOS)
- `iTerm.app` (macOS)
- `Ghostty.app` / `ghostty` (macOS)
- `WezTerm.app` / `wezterm` (macOS)
- `Rio.app` / `rio` (macOS)
- `wt.exe` (Windows Terminal)

On macOS, `terminal_emulator` accepts app bundle names (such as `Terminal.app` or `iTerm.app`), custom `.app` bundle paths (including `~/Applications/...`), inner `Contents/MacOS/...` executable paths, or supported CLI terminal binaries without needing extra launch arguments.

If a configured `.app` bundle is not a supported terminal (for example Warp), opening a terminal fails with an error naming the bundle; Servonaut does not fall back to Terminal.

## Servonaut AI

Servonaut AI is a hosted AI gateway included with Solo and Teams plans on
[servonaut.dev](https://servonaut.dev). It requires no local API key — authentication
is handled by your existing Servonaut Cloud session (TUI → Account → Login). Once subscribed, the provider is
active automatically: open the AI chat panel in the TUI, or run `servonaut ai chat` from
the command line, and your prompts are routed through the gateway. The hosted model can
tail logs, run commands, and triage incidents on your servers through the existing Mercure
relay — your AWS credentials never leave the CLI.

### Enabling Servonaut AI

Sign in from the TUI: launch `servonaut`, open **Account → Login** in the
sidebar, and approve the device-flow prompt at servonaut.dev.

After login the CLI fetches your entitlements. If your plan includes `premium_ai`, the
Servonaut AI provider becomes available in the provider picker (TUI Settings panel or
`--ai-provider servonaut`). No further configuration is needed.

### Provider settings

Servonaut AI adds three fields to the `ai_provider` config block:

```json
{
  "ai_provider": {
    "provider": "openai",
    "provider_preference": "servonaut",
    "local_fallback_provider": null,
    "dismissed_banners": []
  }
}
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `provider` | string | `"openai"` | Active provider for the **current** config (mutated by Settings) |
| `provider_preference` | string\|null | `null` | Persistent preference set by the first-run picker or `servonaut ai provider reset`. When set, overrides the decision tree at every chat-start. |
| `local_fallback_provider` | string\|null | `null` | Opt-in local fallback on repeated `upstream_unavailable` errors. Accepts `"ollama"`, `"openai"`, or `"anthropic"`. Default `null` means no automatic fallback — you will be offered a one-shot per-session prompt instead. Ollama is the recommended value for privacy (prompts stay on-machine). |
| `dismissed_banners` | array | `[]` | IDs of banners the user has dismissed forever. Managed automatically; cleared by `servonaut ai provider reset`. |

**How the provider picker decides:**

| Plan | Other providers configured | Explicit preference | CLI does |
|------|---------------------------|---------------------|----------|
| Solo/Teams | Yes | Yes | Honour preference |
| Solo/Teams | Yes | No | Show first-run modal; persist choice |
| Solo/Teams | No | n/a | Use Servonaut AI (only option) |
| Free | Yes | Yes | Honour preference |
| Free | Yes | No | Use first-configured provider |
| Free | No | n/a | Empty-state onboarding |

Run `servonaut ai provider reset` to clear `provider_preference` and `dismissed_banners`
and trigger the picker again on next chat start.

### `allow_dangerous_ai_tools`

This entitlement is set by a Teams plan administrator and is **opt-in** — it is `false`
by default for all accounts. When `false`, the tools `deploy`, `provision`, and
`security_scan` are hidden from the chat panel and any server-side call for those tools
will be rejected (the server enforces this independently). When `true`, those tools
appear in the panel and require a typed confirmation ("type RUN to confirm") before
execution. The setting is cached locally from `/api/entitlements` and refreshed on each
login and chat response; mid-session changes take effect on the next
`refresh_entitlements()` cycle, not mid-stream.

### Top-up flow

When your hosted AI balance is blocked and an additional balance purchase can
help, Servonaut offers a **Top up** action. Running `servonaut ai topup [pack]`
loads the current catalog from the service, then calls
`POST /api/ai/topup/checkout` with the selected catalog key and opens the
resulting Stripe Checkout URL in your default browser. The CLI does not embed
Stripe. The balance and current billing terms are shown by the service; older
servers that do not return a balance continue to show the legacy quota view.

Omitting `[pack]` lists the current catalog and exits; run the command again
with one listed key to open checkout. The one-shot CLI cannot observe when an
external checkout completes, so run `servonaut ai quota` afterwards to fetch
the latest hosted balance.

Top-up packs are loaded from the hosted catalog. Pricing and availability are
shown in the billing flow rather than fixed in the client.

### Error codes

| Code | What it means | CLI response |
|------|--------------|--------------|
| `rate_limited` | You are sending requests too fast | Auto-retries up to 3× with `retry_after` + jitter; toast if all retries fail |
| `quota_exhausted` | Personal hosted balance is exhausted | Offers top-up only when the service says it can help; no auto-retry |
| `budget_exhausted` | Team hosted balance is exhausted | Offers top-up only when it can help; member limits direct the user to a team owner or the next period |
| `free_not_entitled` | This path requires Solo or Teams | Upgrade modal linking to `/pricing` |
| `entitlement_required` | `premium_ai` is false for your account | Same upgrade modal; triggers `refresh_entitlements()` first in case of stale cache |
| `service_unavailable` | Servonaut AI feature flag is off | Banner: "AI temporarily off"; offers fallback to your local provider if configured |
| `upstream_unavailable` | All vendor backends exhausted | Same banner; if `fallback_used` was already true, adds "all vendors flaky" note |
| `context_too_large` | Message history exceeds ~200 k tokens | CLI auto-chunks via `chunk_text` and retries once |
| `content_blocked` | Safety filter rejected the response | Toast "Response blocked by safety filter"; raw payload is logged but never displayed |
| `validation_failed` | Malformed request body | Toast "Internal error — please report"; details written to debug log only |

### Exit codes for `servonaut ai *` commands

| Code | Meaning |
|------|---------|
| `0` | Success |
| `1` | Other / unknown error |
| `2` | Unauthenticated — run `servonaut login` |
| `3` | Insufficient entitlement — requires Solo or Teams plan |
| `4` | Invalid command usage, such as an unknown current catalog key |

## Config Migration

If you're upgrading from v1 (flat configuration structure), the app automatically migrates to v2 on first load. The v1 bastion settings are converted to a connection profile and rule. No manual action required.

## Files Servonaut writes

All runtime files are under `~/.servonaut/`:

| Path | Purpose |
|------|---------|
| `config.json` | Main configuration |
| `backups/` | Configuration backups: the last 5 saved versions, and the last 3 copies taken before an upgrade to a newer configuration format. List and restore them with `servonaut --list-backups` and `servonaut --restore-backup` |
| `cache.json` | Cached AWS instance list |
| `ovh_cache.json`, `hetzner_cache.json` | Cached OVHcloud and Hetzner Cloud server lists (when configured) |
| `gcp_cache*.json`, `gcp_locations.*.json` | Cached Google Cloud server lists, and the project and zone of each server (ids only) |
| `azure_cache*.json`, `azure_locations*.json` | Cached Azure server lists, and where each server is (subscription, resource group and name) |
| `keywords.json` | Scan results store |
| `command_history.json` | Saved commands and command history |
| `chats/` | AI chat conversation history |
| `known_hosts` | SSH host keys recorded on first connect (see [SSH host-key verification](#ssh-host-key-verification)) |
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
| `team_policy.json` | The last verified agent rules of each of your teams, mode `0600`, checked again whenever they are read (see [Team agent rules](team-agent-rules.md)) |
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
