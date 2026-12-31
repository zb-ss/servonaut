# Servonaut Cloud account

Servonaut works fully offline against your own AWS, Hetzner, OVHcloud and SSH
credentials. A Servonaut Cloud account at [servonaut.dev](https://servonaut.dev)
is optional. It adds config sync, Memory Sync, the hosted AI, proactive
monitoring and the MCP relay.

Plans are decided by the service. The badges *(Solo+)* and *(Teams)* mark
features that a paid plan includes: *(Solo+)* means Solo or Teams, *(Teams)*
means Teams only.

## Signing in

Open **Account → Account / login** in the TUI and follow the device flow, or run
`servonaut login`. The device flow works on a headless machine: approve it from
a browser on any device.

Tokens are stored in `~/.servonaut/auth.json` with mode `0600`, written
atomically. If an older build left the file readable by others, the next run
fixes the mode.

## Plans and team coverage

A team on the Teams plan covers its members whatever their own plan is. The
Account screen shows this, for example "Solo, plus Teams through Ops", and
offers **Open billing** when your team already covers everything in your own
Solo plan.

## Config sync *(Solo+)*

Config sync pushes and pulls encrypted snapshots of your `config.json` between
machines. The key never leaves your client; the service only holds ciphertext.
The key is kept in your vault when you have one, otherwise it is a passphrase
you choose.

The vault isn't available on Windows yet. Open it with Servonaut on Linux or macOS.

Open **Vault & sync → Config sync**, **Account → Manage config snapshots**, or
use **Go to Config sync** in the command palette (`Ctrl+P`) for Pull Latest,
Push New, Restore, Rename and Delete. Details:
[Configuration](https://github.com/zb-ss/servonaut/blob/master/docs/configuration.md#config-sync).

## Memory Sync *(Solo+)*

Memory Sync backs up your fleet memory, end to end encrypted, with drift
detection and cross-device history. Open **Vault & sync → Memory Sync**, then
choose **Set up Memory Sync** (or **Unlock Memory Sync**).

- With a vault, the key is kept there: there is no passphrase, and unlocking the
  vault unlocks Memory Sync. Without one, you enter a passphrase and your
  private key is wrapped with it on your machine, so the service never sees it.
- An existing passphrase account can switch with **Move key to vault** or
  `servonaut memory move-key-to-vault`. The identity recovery key is then the only
  recovery path. If it and every device are lost, you can only
  [start over with an empty vault](cli-reference.md#starting-over-with-an-empty-personal-vault).
- **Sync all local memory** pushes every cached server's memory as encrypted
  envelopes.
- Auto-sync is a switch in **Settings → Memory Sync**. While the app is open, it
  syncs every minute. Digest cadence, push and AI consent are in the same panel
  and are stored on your account.
- The unlock can survive restarts. Choose **Keep unlocked for 30 days** (or
  **Enable auto-unlock**) to reopen it from your operating system keychain on the
  next launch. You are asked again after 30 days, and **Forget on this device**
  clears it. If you decline, Memory Sync stays dormant until you next open a
  memory screen.

More detail, including team sharing, is in
[Server memory](https://github.com/zb-ss/servonaut/blob/master/docs/memory.md#memory-sync).

## MCP relay

The relay is a Mercure SSE channel that lets AI agents and team members run MCP
tool calls on this machine. While it is connected, your account page at
servonaut.dev reports the CLI as online, and hosted agents can reach it. Tokens
never leave the CLI.

After you sign in, the TUI starts an in-process listener, and the sidebar
indicator shows `● connected`. The listener is tied to the TUI window: closing
the TUI drops the connection after about a minute. For always-on reachability
(CI runners, headless machines), use `servonaut connect --bg`. The CLI and the
TUI share `~/.servonaut/relay.lock`, so only one of them holds the connection.
The TUI shows `external listener (PID N)` when a `--bg` listener holds it.

```bash
servonaut connect                 # Foreground relay (Ctrl+C to stop)
servonaut connect --bg            # Detach; writes ~/.servonaut/relay.pid
servonaut connect --status        # Local and backend view, with a divergence warning
servonaut connect --stop          # Stop the background listener
servonaut connect --reconnect     # Heal a stale SSE socket (stop and start)
servonaut connect --force-bg      # Take over from the TUI's in-process listener
```

See the [CLI reference](https://github.com/zb-ss/servonaut/blob/master/docs/cli-reference.md)
for every flag.

### Requests from AI agents

The setting `relay.ai_tool_auto_approve` (**Settings > Relay**, default
read-only) says how far an AI agent connected to your account may go on its
own. Up to that level its actions run without a question.

For anything above it:

- **The TUI or desktop app is open:** a dialog shows the action and what it
  would run on. Click **Confirm** or **Cancel**, or select one with Tab and
  press Enter; Escape refuses. For a destructive action, select the field and
  type `RUN`. Nothing is selected when the dialog opens, letter keys do not
  answer it, its controls only work a moment after it appears and after you
  stop typing, and the first Tab selects **Cancel**, so typing that is under
  way does not approve it.
- **Only `servonaut connect` is running:** the action is refused.

A request you have just declined is not asked about again for a minute, and
after several refusals in a row further requests are refused without a
question for a minute.

Answer within the time the dialog counts down. After that nothing is run, the
agent is told so, and a notification tells you what it asked for. How much time
is kept back for running the action is set by
[`relay.agent_confirm_reserve_seconds`](https://github.com/zb-ss/servonaut/blob/master/docs/configuration.md#relay-listener-relay).

## Other account features

- **Servonaut AI** *(Solo+)*: the hosted assistant. See
  [Configuration](https://github.com/zb-ss/servonaut/blob/master/docs/configuration.md#servonaut-ai).
- **Findings** *(Solo+)*: proactive monitoring. See
  [Proactive monitoring](https://github.com/zb-ss/servonaut/blob/master/docs/proactive-monitoring.md).
- **Secrets** *(Solo+)*: see
  [Secrets management](https://github.com/zb-ss/servonaut/blob/master/docs/secrets.md).
- **Team agent rules, team vault keys and team memory** *(Teams)*: see
  [Team agent rules](https://github.com/zb-ss/servonaut/blob/master/docs/team-agent-rules.md),
  [Team vault keys](https://github.com/zb-ss/servonaut/blob/master/docs/team-vault-binding.md)
  and [Server memory](https://github.com/zb-ss/servonaut/blob/master/docs/memory.md).
