# Hetzner Cloud and Robot

Servonaut speaks **Hetzner Cloud** as a first-class provider, with full
server lifecycle, SSH keys, snapshots, backups, and block volumes. Designed for
disposable demo / staging fleets and dev-mindshare workflows where
hourly billing and clean teardown beat long-lived AWS-style fleets.

## Quick start

### 1. Get an API token

In the Hetzner Cloud Console, open the project you want Servonaut to
manage and create a *new API token* under *Security → API Tokens* with
**Read & Write** scope. Copy it once — Hetzner only shows it on
creation.

### 2. Make the token available to Servonaut

Servonaut resolves the token from the first matching source:

| # | Source                                | Notes                                                              |
|---|---------------------------------------|--------------------------------------------------------------------|
| 1 | `config.hetzner.api_token`            | Supports `$ENV_VAR` and `file:/path/to/token`                      |
| 2 | `$HCLOUD_TOKEN` env variable          | Same env var the official `hcloud` CLI / Terraform provider use    |
| 3 | `~/.config/hcloud/token`              | Default location of the `hcloud` CLI's token file — zero-config    |

Recommended: drop the token at `~/.config/hcloud/token` so the same
file works for the `hcloud` CLI, Servonaut, and Terraform without
duplication.

```bash
mkdir -p ~/.config/hcloud
echo "abc...your-token..." > ~/.config/hcloud/token
chmod 600 ~/.config/hcloud/token
```

### 3. Enable the provider

Edit `~/.servonaut/config.json` and set `hetzner.enabled = true`:

```jsonc
{
  "hetzner": {
    "enabled": true,
    "api_token": "",                          // empty → fall through to env / file
    "default_username": "root",
    "default_image": "ubuntu-22.04",
    "default_server_type": "cx23",            // current cheapest x86 in fsn1
    "default_location": "fsn1",
    // Hetzner-side identifier — a name (or numeric ID) of an SSH key
    // already registered with Hetzner Cloud. NOT a local file path.
    "default_hetzner_ssh_key": "my-laptop",
    // Local file path used by ``ssh -i`` when connecting INTO created
    // servers. Falls back to AppConfig.default_key when empty.
    "default_local_ssh_key": "~/.ssh/id_ed25519",
    "cache_ttl_seconds": 300,
    "cache_path": "~/.servonaut/hetzner_cache.json",
    "audit_path": "~/.servonaut/hetzner_audit.jsonl",
    "cost_alert_threshold": 0.0,
    // When true (default), refuse to create a server with no SSH keys.
    // Hetzner would otherwise spawn one with a random root password we
    // cannot recover, leaving a billed unreachable box. Set to false
    // (or pass --allow-no-keys) only if you know what you're doing.
    "require_ssh_keys_on_create": true
  }
}
```

The CLI is more lenient — `servonaut hetzner ...` works even with
`enabled=false`, as long as the token chain resolves. The TUI and AI
chat both honour the `enabled` flag.

### 4. Validate

```bash
servonaut hetzner test-connection
# → Connected. 0 server(s) in project.
```

## Confirmation expiry

Unused Hetzner confirmation tokens and saved reviews expire after five minutes
by default. Set `SERVONAUT_MUTATION_CONFIRM_TTL_SECONDS` to a positive number of
seconds on the device issuing them. The setting applies when a confirmation is
issued. Request and acknowledge a fresh preview after expiry. A shorter Robot
reset review lifetime still applies if configured.

Submitted actions keep their recovery receipts after confirmation expiry. Use
the corresponding read-only status command with the original project or Robot
account to recover an interrupted action.

## CLI reference

```text
servonaut hetzner list                      [--json] [--state STATE]
servonaut hetzner create NAME               [--type cx23]
                                            [--image ubuntu-22.04]
                                            [--location fsn1]
                                            [--ssh-key NAME|ID] (repeatable)
                                            [--placement-group GROUP_ID]
                                            [--no-wait] [--yes] [--json]
servonaut hetzner destroy NAME_OR_ID        [--yes] [--json]
servonaut hetzner ssh-keys list             [--json]
servonaut hetzner ssh-keys add NAME --public-key-file PATH [--json]
servonaut hetzner images list              [--account LABEL] [--json]
servonaut hetzner images show ID           [--account LABEL] [--json]
servonaut hetzner images rebuild SERVER_ID IMAGE_ID [--account LABEL] [--json]
servonaut hetzner images rebuild-status SERVER_ID [--account LABEL] [--marker MARKER] [--json]
servonaut hetzner networks list             [--account LABEL] [--json]
servonaut hetzner networks show NETWORK_ID  [--account LABEL] [--json]
servonaut hetzner volumes list             [--account LABEL] [--json]
servonaut hetzner volumes show ID          [--account LABEL] [--json]
servonaut hetzner firewalls list           [--account LABEL] [--json]
servonaut hetzner firewalls show ID        [--account LABEL] [--json]
servonaut hetzner floating-ips list        [--account LABEL] [--json]
servonaut hetzner floating-ips show ID     [--account LABEL] [--json]
servonaut hetzner server-types              [--json]
servonaut hetzner test-connection           [--json]
```

Every subcommand also takes `--account LABEL` to act in one of several
configured Hetzner projects (the primary project when it is left out).
With more than one project, `list` shows every project's servers, adds an
Account column and names each server `<project>/<name>`; `--json` rows
carry an `account` field. `destroy` acts in the project whose servers
include the one you name, accepts `<project>/<name>`, and never guesses:
it refuses a name that several projects use (exit code 4) and one that no
project has (exit code 1) unless `--account` names the project.

### Examples

```bash
# Spin up a single Ubuntu 22.04 box in Falkenstein with the SSH key
# named "laptop" (already registered with Hetzner) injected. It shows
# the type, image, location and keys it resolved, then asks y/N.
servonaut hetzner create my-demo --ssh-key laptop

# Create without the question (CI / scripts). Without --yes, create
# only runs in a terminal: with piped or redirected input it asks
# nothing and exits with code 3. Ctrl-C at the question cancels.
servonaut hetzner create my-demo --ssh-key laptop --yes

# List, filtering on state
servonaut hetzner list --state running

# Destroy without typed confirmation (CI / scripts).
servonaut hetzner destroy my-demo --yes

# With several projects: list one, or destroy in a named one.
servonaut hetzner list --account staging
servonaut hetzner destroy staging/my-demo

# Register a new SSH key from a file.
servonaut hetzner ssh-keys add laptop --public-key-file ~/.ssh/id_ed25519.pub

# Browse types + prices.
servonaut hetzner server-types
```

### Snapshots and backups

List the snapshots and backups in one project, then use the image ID from
that list to see its details. Both commands use the primary project if you
omit `--account`.

```bash
servonaut hetzner images list --account staging --json
servonaut hetzner images show 12345 --account staging
```

With `--json`, `list` emits an array and `show` emits an object. Each image
has the resolved project label in `account`, plus `id`, `type` (`snapshot` or
`backup`), `description`, `architecture`, `status`, `image_size` (GB),
`source_server_id`, `source_server_name`,
and `delete_protected`. The detail includes `disk_size` (GB) and user
`labels`. Text output uses **Unknown** for missing metadata and **None**
for an empty label map.
In JSON, missing sizes, source information, labels and deletion protection are `null`.
An image can still exist after its source server is deleted.

An empty project lists successfully and emits `[]` with `--json`. A missing
image or failed provider request exits with code 1 and its own diagnostic on
stderr. A project whose credentials cannot be resolved exits with code 2,
and an unknown account label exits with code 4.

#### Create, edit, and launch from an image

Choose one project and use the server or image ID shown in that project's
inventory. Each write shows its target and asks you to type the exact
project-qualified identifier. Scripts can provide that same identifier with
`--confirm`. Confirmation uses the primary project if you omit `--account`.

```bash
servonaut hetzner images create 123 --account staging --description "Before upgrade"
servonaut hetzner images update 456 --account staging --description "Release baseline" --label purpose=release
servonaut hetzner images protect 456 --account staging --delete-protected
servonaut hetzner images protect 456 --account staging --no-delete-protected
servonaut hetzner images delete 456 --account staging
servonaut hetzner images convert 457 --account staging
servonaut hetzner images clone 456 web-2 --account staging --type cx23 --location fsn1 --ssh-key laptop
```

For example, `images create 123` in project `staging` requires
`staging/server/123`. An image edit, protection change, deletion, or conversion
requires `staging/image/456` when the image ID is 456. Launching `web-2` from
that image requires `staging/image/456/clone/web-2`.

Update labels with one `--label KEY=VALUE` flag per label. The flags replace
all existing user labels. Use `--clear-labels` to remove them or leave both
flags out to preserve them. Image changes and cloning require an available
image. Disable deletion protection before deleting a protected image.

Snapshots and backups capture the server disk. Attached volumes are excluded.
Snapshot creation and backup conversion show the current snapshot storage
rate when available. Backup conversion also estimates the gross monthly
storage charge when Hetzner reports the stored size. Clone confirmation
separates the gross compute rate for the selected server type and location
from the Primary IPv4 charge for the default public network. Either rate
may be unknown. The server type
must be compatible with the image, and standard SSH-key requirements apply.
[Hetzner Cloud billing FAQ](https://docs.hetzner.com/cloud/billing/faq/#how-do-you-bill-for-primary-ips)

The clone preview names the SSH keys it will inject. If you omit
`--ssh-key`, it uses the selected project's configured default. To explicitly
launch without any injected key, pass `--no-ssh-keys`.

#### Check an action after submission

Snapshot and clone previews include a recovery marker before submission.
Keep it with the project and target. Each CLI invocation gets a fresh marker.
If you preview in one invocation and rerun with `--confirm`, keep the marker
printed to stderr by the confirming invocation. If the command or app closes
before returning a receipt, run a read-only status check before submitting
again. On the same device, use the original project and snapshot source server
ID or exact clone name to find the saved submission without a marker.

```bash
servonaut hetzner images snapshot-status 123 --account staging --json
servonaut hetzner images clone-status web-2 --account staging --image-id 456 --json
```

The clone's source `--image-id` is optional and narrows the lookup. If several
saved submissions match, the status command lists their recovery markers.
Pass each marker to `--marker` to inspect that submission. If the record is
missing or the status stays `unknown`, check the original project's activity
and resources in Hetzner Cloud. An accepted request can still create a billable
resource even when the action ID was lost and the resource lookup is empty.
An interruption can leave the outcome `unknown` indefinitely, including when
the process stopped before sending the request. On the submitting device,
Servonaut keeps the record and blocks another submission for the same target
while the outcome is unresolved. For a clone, the guard also covers
`hetzner create` with the same server name. Hetzner can issue several tokens
for one project, so the guard also applies when you select another local
profile or replace the original credential. Use the original project to
check the unresolved submission. Other targets remain available.

When the complete response is lost, a matching provider label can identify an
observed image or server. The receipt lists this separately as `observed_image_id`
or `observed_server_id`. The original submission stays `unknown` and another
submission remains blocked. A provider acknowledgement with missing IDs may
instead return `pending`, with `accepted` set to `true`.

If the original connection can still verify the receipt and the provider
evidence allows it, open **Pending operations** to review an acknowledgement.
In a local terminal add `--acknowledge --marker MARKER` to `snapshot-status`,
`clone-status` or `rebuild-status` and type the exact phrase shown. This
records the unknown outcome and releases the local hold. The original action
may have incurred charges or changed the server disk. Review any new action
separately. Local MCP can check status.

Acknowledgement requires the original configured project and credential.
Keep checking status while a recorded provider action is still available.
After token rotation, saved provider IDs can help verify the specific receipt.
If you regain access with the verified original credential, use it to check
status and reconcile the receipt.

If the original token was revoked and the current connection cannot verify
the receipt, **Pending operations** lists it as "can't verify with the current
token". When a snapshot, clone or grouped launch saved its server or image ID
from the original reply, the current token can often still check them, so the row offers a
status check next to **Release hold** and is labelled "not yet checked with
the current token". Servonaut also runs that saved-ID check before it offers a
release. If the check finds the resource, the release is refused and points to
the status command. If the check of the saved IDs can't be completed, the release is refused
and the hold stays, so try again. A release is for submissions the current token
can't check, for example when the reply was lost or the resource isn't
readable. You can then release the local hold without provider evidence. First
inspect the project in the Hetzner Console: look for a server or snapshot with
that name created around the submission time, and check whether the action
incurred charges or changed the server disk. Then choose **Release hold** in
Pending operations, or in a local terminal add `--release-unverified --marker
MARKER` to `snapshot-status`, `clone-status`, `rebuild-status` or
`placement-groups launch-status`. The review shows the operation, the name,
the submission time and any provider IDs saved from the original reply. Type
the exact phrase shown, for example `staging/clone/web-2/release-unverified`.

Servonaut records the hold as released without provider evidence. It does not
record that the operation failed, and the original outcome stays unknown. A
later submission for the same target still needs a fresh quote, warns that the
original may already be billed, and requires its own typed confirmation. A
release is available only in a local terminal and the workspace, never through
MCP, and only while the configured project identity is verified. A hold that
belongs to another project on this device is reported as an unresolved
operation in another project and must be released from that project. Holds do
not expire on their own.

If config sync removes one project label and introduces another, Servonaut
may be unable to verify which local project owns the original submission.
The new entry can still list and inspect images. For paid operations, use the
verified original project or restore a trusted local configuration backup
that contains its original project identity. Config sync keeps that identity
on the submitting device. To add a genuinely separate project, keep the
existing projects configured and add the new account directly in
Settings → Hetzner.

Use `--json` to capture a receipt with the project, status, and any known
action ID, resource ID, and recovery marker. A pending result exits with
code 0. A failed or unknown result exits with code 1 and still returns the
receipt. Check status in the same project before attempting a new submission.

```bash
servonaut hetzner images snapshot-status 123 --account staging --action-id 789 --json
servonaut hetzner images clone-status web-2 --account staging --server-id 124 --json
servonaut hetzner images image-action-status 456 790 --account staging --json
```

For a snapshot, use `--action-id`, `--image-id`, or `--marker` when available.
Add `--wait` to poll until the snapshot resolves or the configured wait
expires. If the wait expires, the command returns the latest receipt so
you can check again. Polling only reads the existing action and image.
For a clone, use `--action-id`, `--server-id`, or `--marker` when available,
and include `--image-id` if the receipt has it. If a metadata change,
conversion, or deletion returned an unknown result without an action ID,
inspect the image in the same project with `images show`.

### Private networks

Use the network ID from `networks list` in the same project. `networks show`
includes the IPv4 range, subnets, routes, and members with their private IPs,
alias IPs, and attachment status when available. A member's address belongs
to that network attachment. New subnets use the `cloud` type and older
`server` subnets remain visible. [Hetzner Networks FAQ](https://docs.hetzner.com/networking/networks/faq/)

```bash
servonaut hetzner networks list --account staging --json
servonaut hetzner networks show 41 --account staging
servonaut hetzner networks create private-net --ip-range 10.90.0.0/16 --account staging
servonaut hetzner networks add-subnet 41 --ip-range 10.90.0.0/24 --network-zone eu-central --account staging
servonaut hetzner networks attach 41 web-1 --ip 10.90.0.3 --account staging
servonaut hetzner networks attach 41 web-2 --subnet 10.90.0.0/24 --account staging
servonaut hetzner networks add-route 41 --destination 192.168.40.0/24 --gateway 10.90.0.3 --account staging
servonaut hetzner networks remove-route 41 --destination 192.168.40.0/24 --gateway 10.90.0.3 --account staging
servonaut hetzner networks detach 41 web-2 --account staging
servonaut hetzner networks detach 41 web-1 --account staging
servonaut hetzner networks remove-subnet 41 --ip-range 10.90.0.0/24 --account staging
servonaut hetzner networks delete 41 --account staging
```

`attach` and `detach` resolve a server name or numeric ID within the selected
project. Pass `--ip` for a specific address or `--subnet CIDR` for automatic
assignment restricted to a selected subnet. Omit both to let Hetzner choose
from the network. The preview shows the requested IP or subnet. A ready
attachment describes the provider's configuration. Check connectivity in the
guest when you need to verify traffic flow.

Each write shows a preview on stderr. Review the project, target, and any
affected members before typing the displayed confirmation. With redirected
input, provide that exact value using `--confirm`. If the reviewed state
changes, review the fresh preview and confirm again. A confirmation can be
used once on the device that issued it, even if the write result is unknown.
Unused confirmations follow the shared [confirmation lifetime](#confirmation-expiry).
A successful deletion removes the network and Hetzner detaches affected
members in the background.

Save the complete JSON receipt from stdout for `pending` or `unknown`
actions. Use the read-only status command to check the original project
before submitting again. The command reads the project label from the
receipt and accepts `-` for stdin. Servonaut verifies the receipt against the
original project credential and API endpoint before it contacts Hetzner.
Keep all fields unchanged, including `verification`, and save the returned
receipt if you want to check again. If the original connection is no longer
available, inspect the resource and project activity in the Hetzner Console.

An observed network with a matching name and range can help locate a lost
creation result. The receipt stays `unknown` when the provider cannot confirm
which submission created it.

```bash
servonaut hetzner networks status --receipt network-receipt.json --json
```

If the command stops before returning a receipt, inspect the network and
the original project's activity in Hetzner Cloud before submitting again.
### Block volumes

`volumes list` and `volumes show ID` display the allocated size, location,
attachment, and deletion protection in one project. Every command accepts
`--account LABEL` and defaults to the primary project.

| Command after `servonaut hetzner volumes` | Effect |
| --- | --- |
| `create NAME --size GB --location LOCATION` | Allocate billed storage in a location |
| `attach VOLUME_ID SERVER_ID` | Attach a detached volume to one server in the same location and project |
| `detach VOLUME_ID` | Disconnect the volume from its server |
| `grow VOLUME_ID --size GB` | Increase the total allocation in GB |
| `rename VOLUME_ID NAME` | Change the volume name |
| `protect VOLUME_ID --delete-protected` | Enable deletion protection |
| `protect VOLUME_ID --no-delete-protected` | Remove deletion protection |
| `delete VOLUME_ID` | Permanently delete an unprotected, detached volume and its data |

Create and grow show the target location, billed allocation and the provider's
estimated monthly charge when available. Billing follows the allocated storage,
including while a volume is detached. Growing the volume changes the provider
allocation. Expand the guest filesystem separately. Attachment preserves the
existing filesystem. On the guest, unmount a mounted volume before detaching it.

In a terminal, the command shows the review and asks you to type the
project-qualified target. For non-interactive use, run the exact command with
`--preview` first and review the JSON. Repeat the same command with
`--confirm TOKEN`, copying the `confirm` field from the preview. An unused
confirmation follows the shared [confirmation lifetime](#confirmation-expiry).
Generate a fresh preview after it expires.

```bash
servonaut hetzner volumes create app-data --size 20 --location fsn1 --account staging --preview
servonaut hetzner volumes create app-data --size 20 --location fsn1 --account staging --confirm "$VOLUME_CONFIRM"
```

When the provider is still processing, the receipt shows `pending`. If the
reply is interrupted or shows `unknown`, check the same project and saved
submission before starting another change. Use the volume name for a
`create` status check and the volume ID for other operations. Add the marker
from the preview or receipt when available. On the same device, `pending`
lists unresolved submissions. Reusing a submitted confirmation checks the
original action. An `observed_volume` in an unknown receipt shows a current
inventory match for the recovery marker. If Hetzner returned the volume ID in
the original reply, the receipt tracks it through name or label changes.
`not_sent` means the connection failed before sending the request and a fresh
review is available. Failed, unknown and unsent outcomes exit with code 1.

```bash
servonaut hetzner volumes pending --account staging --json
servonaut hetzner volumes status create app-data --account staging --json
servonaut hetzner volumes status grow 123 --account staging --marker "$VOLUME_MARKER" --json
servonaut hetzner volumes acknowledge grow 123 --account staging --marker "$VOLUME_MARKER"
```

Use the original project credential and API endpoint to check a saved receipt.
`expected_state` means Hetzner currently shows the reviewed result on the exact
volume. `observed_absent` means the reviewed volume is absent from that project.
If Hetzner accepted a request but the reply lacked an action ID, a quiet action
list and exact readback of a supported change can settle it as `observed_state`.
An unresolved creation reserves its name on this device across credential
changes.

For an unresolved receipt, inspect the volume and action history in Hetzner.
Choose **Review local acknowledgement** under **Pending operations**, or use
interactive `acknowledge` with the original operation, target and marker. The
target is the original name for a create or the volume ID for other operations.
The review requires a complete provider read and checks for running actions. It
shows the current volume, the original price review and any recorded action
that finished or can no longer be found.

An authenticated empty marker search can support acknowledgement of an
uncertain create with the original credential. A rotated credential needs
positive proof on the original endpoint, either the exact reviewed volume or a
unique create candidate verified by its marker and allocation details. Type the
full phrase shown, including the observed volume ID for a matching create.
Acknowledgement preserves the saved provider outcome and releases the local
hold. A future write needs a fresh review and confirmation. The previous paid
operation may already have taken effect. To create or grow a volume covered by
an acknowledged receipt, Hetzner must provide a current monthly gross price
for the new size, including the monthly increase for growth. If the price is
unavailable or changes before you apply the review, request a fresh review.

### Cloud Load Balancers

Open **Load Balancers** from the Hetzner Manager, or press `l` in the manager. Select a project to list its load balancers. Inspect a row to see its location, listeners and health checks, targets and their observed health, and private networks. **Manage** opens the review for the selected load balancer. **Create** shows the selected location and its monthly and hourly gross prices in the project's currency when Hetzner provides a quote.

Use the `load-balancers` command group for the same project-scoped operations. `show ID` prints the complete configuration and observed health. `types` lists regional prices, and `certificates` lists the project's existing certificates. Confirm a write using the exact one-time challenge from the preview. In scripts, repeat the command with that value in `--confirm`.

```sh
servonaut hetzner load-balancers list --account staging
servonaut hetzner load-balancers show 4300051 --account staging
servonaut hetzner load-balancers create new-edge --type lb11 --location hel1 --account staging
servonaut hetzner load-balancers attach-network 4300051 4300050 --account staging
servonaut hetzner load-balancers add-target 4300051 4300001 --private --account staging
servonaut hetzner load-balancers add-service 4300051 --service-file listener.json --account staging
```

Listener JSON for HTTPS can refer to an existing certificate using its project ID. The review includes the current and proposed settings for the affected listener.

```json
{
  "protocol": "https",
  "listen_port": 443,
  "destination_port": 8080,
  "http": {"certificates": [4300052]},
  "health_check": {
    "protocol": "http",
    "port": 8080,
    "http": {"path": "/health", "status_codes": ["2??"]}
  }
}
```

`update-service ID PORT --service-file FILE` accepts the listener fields you want to change, including `health_check`. `delete-service ID PORT`, `remove-target ID SERVER_ID`, `detach-network ID NETWORK_ID`, and `delete ID` also require review. A private target needs ready memberships for both the server and load balancer in a shared network. Remove private targets before detaching the network. Load balancer deletion removes all listeners and stops traffic routing.

An accepted or successful target action can still leave the target unhealthy. Check its health separately on the detail or result panel. A deletion may remain pending after Hetzner accepts it. Use **Pending operations → Check status**, or run `load-balancers pending --account staging` and then `load-balancers status delete 4300051 --account staging --marker MARKER`. Use the original project connection and the marker shown in the receipt when more than one submission matches.

If the original outcome still cannot be verified, inspect the change in Hetzner. In the original project, choose **Pending operations → Acknowledge**, or run `servonaut hetzner load-balancers acknowledge --account staging --marker MARKER` in an interactive terminal. Check the recorded action status first when Hetzner returned an action ID. If the reply did not identify an action, Servonaut checks the project's running load balancer actions. When the receipt has no load balancer ID, wait for other running load balancer creations in that project as well. For an unresolved creation, the review shows the original quote and any load balancer found by its request marker. The typed phrase includes that load balancer's ID, current name and type, including after a rename. Acknowledgement releases the local hold and preserves the original provider outcome. The earlier request may already have incurred charges. Review any later submission separately.

Repeating an acknowledged creation under the same name requires a current hourly and monthly quote. The configured project's identity preserves the duplicate-charge warning after a token rotation.

### Cloud firewalls

`firewalls list` shows inventory in one project. Open `firewalls show ID`
for the rules, direct assignments, label selectors and effective server IDs.
Commands default to the primary project. Use `--account LABEL` to switch.

| Command after `servonaut hetzner firewalls` | Effect |
| --- | --- |
| `create NAME --rules-file FILE` | Create a firewall with the supplied rules |
| `set-rules FIREWALL_ID --rules-file FILE` | Replace the entire inbound and outbound rule set |
| `apply FIREWALL_ID --server-id ID` | Assign the firewall directly to a server |
| `apply FIREWALL_ID --label-selector SELECTOR` | Assign the firewall to the servers that match a label selector |
| `remove FIREWALL_ID --server-id ID` | Remove a direct assignment |
| `remove FIREWALL_ID --label-selector SELECTOR` | Remove a selector assignment |
| `delete FIREWALL_ID` | Delete an unassigned firewall |

Rules are a JSON array. Each rule specifies a direction, protocol and the
source CIDRs for inbound traffic or destination CIDRs for outbound traffic.
TCP and UDP rules require a string with the port, port range, or `any`.
Servonaut validates CIDR prefixes and shows their normalized form in the preview.

```json
[
  {
    "direction": "in",
    "protocol": "tcp",
    "port": "443",
    "source_ips": ["192.0.2.0/24"],
    "destination_ips": []
  }
]
```

Use `[]` to clear the entire rule set. Copy every rule you want to keep
into the replacement file. A firewall with an empty inbound rule set blocks
new inbound connections that it covers. Hetzner combines the rules of all
firewalls assigned to a server. A server can have both a direct assignment
and a matching selector, so removing one can leave the other active.
Selector membership changes as server labels change.
[Hetzner Firewall FAQ](https://docs.hetzner.com/cloud/firewalls/faq/)

Review the full before and after state, added and removed rules, and affected
servers before confirming. The CLI prompts for the project-qualified action in
a terminal. For scripting, copy the `confirm` token from the `--preview`
output and repeat the same command with `--confirm TOKEN`. Tokens expire
and can be used once. If the rules, assignments, or affected servers change
while you review, request a fresh preview.

An assignment removal review names the servers that would lose this
firewall. Those servers may expose new ports if no other firewall protects
them.

```bash
servonaut hetzner firewalls set-rules 123 --rules-file rules.json --account staging --preview
servonaut hetzner firewalls set-rules 123 --rules-file rules.json --account staging --confirm "$FIREWALL_CONFIRM" --json > firewall-receipt.json
servonaut hetzner firewalls status --receipt firewall-receipt.json --json
```

Status uses the project in the complete receipt, checks each returned action,
and reads the firewall's current state. Save the receipt for pending,
partial or unknown outcomes. When the complete action list shows that every
action succeeded and the observed state differs from the review, the receipt shows
`"status": "partial"` and `"terminal": true`. Inspect the observed state
and use a fresh review for any further change. Failed, partial and unknown
outcomes exit with code 1.

An unresolved deletion blocks another delete for the same firewall ID and
API endpoint in this local Servonaut profile. Use the original project
connection to verify that the firewall is absent. The block can also apply to
another configured project that uses the same firewall ID at that endpoint.
To recover a lost receipt, look up the exact firewall ID. After rotating the
token, the lookup can recover the receipt if Servonaut verifies the same
configured project and the exact firewall still exists.

```bash
servonaut hetzner firewalls status --firewall-id 123 --account staging --json
```

This lookup only reads the firewall. If Hetzner cannot confirm delivery,
the outcome stays `unknown`. A confirmed absence closes the local block and
appears as `"terminal": true` and `"observed": null`. The receipt records
separately whether Hetzner acknowledged the original request.

If the firewall remains present and the outcome stays unresolved, inspect the
original request in Hetzner. In the workspace select the receipt in **Pending
operations** and choose **Acknowledge**. In an interactive terminal, provide
the exact firewall ID and marker. For a non-delete action, include the
original JSON receipt with `--receipt FILE`.

```bash
servonaut hetzner firewalls acknowledge 123 --marker "$FIREWALL_MARKER" --account staging
servonaut hetzner firewalls status --firewall-id 123 --marker "$FIREWALL_MARKER" --account staging
```

The review shows the firewall's current rules and assignments. A running
action or an incomplete action read keeps the hold in place. Type the phrase
shown in the review to release that receipt's local hold and preserve its
provider outcome. A later change requires its own review and confirmation.
After token rotation, acknowledging a deletion still requires the same
configured project and a verified match to the existing firewall.

### Floating IPs

`floating-ips list` and `floating-ips show ID` show the address family,
home location, network zone, current server and deletion protection.
Each command acts in one project. Omit `--account LABEL` for the primary project.

| Command after `servonaut hetzner floating-ips` | Effect |
| --- | --- |
| `allocate NAME --family ipv4 --home-location LOCATION` | Allocate a billed address without assigning it. Use `ipv6` for an IPv6 allocation. |
| `assign IP_ID SERVER_ID` | Assign an unassigned address to a compatible server. |
| `unassign IP_ID` | Disconnect the address while keeping the allocation. |
| `move IP_ID SERVER_ID` | Review the source and destination, then submit unassignment as the first step. |
| `protect IP_ID --delete-protected` | Enable deletion protection. Use `--no-delete-protected` to remove it. |
| `release IP_ID` | Permanently release an unassigned, unprotected address. |

The allocation review shows the address family, location and monthly
estimate when Hetzner supplies a quote. Billing continues while the address
is unassigned. A destination server needs a Primary IP of the same family
and must be in the same network zone. After assigning an address in Hetzner,
configure it in the destination operating system. These are separate steps.
[Floating IP overview](https://docs.hetzner.com/cloud/floating-ips/overview/) · [Guest configuration](https://docs.hetzner.com/cloud/floating-ips/persistent-configuration/)

In a terminal, type the project-qualified action shown in the review.
For automation, run the command with `--preview` and copy the `confirm`
token after reviewing the result. Repeat the same command with
`--confirm TOKEN`. An unused review expires. Reusing a submitted
confirmation checks the original action.

```bash
servonaut hetzner floating-ips allocate failover --family ipv6 --home-location fsn1 --account staging --preview
servonaut hetzner floating-ips allocate failover --family ipv6 --home-location fsn1 --account staging --confirm "$FLOATING_IP_CONFIRM" --json
```

Moving an address requires two approvals. Confirm `move` to unassign it
from the current server. Use `status move IP_ID` until the receipt reports
that it is unassigned. Then review and confirm `assign IP_ID SERVER_ID`.
If assignment fails and the address is still unassigned, start a fresh
assignment review. The first step remains complete.

```bash
servonaut hetzner floating-ips pending --account staging --json
servonaut hetzner floating-ips status move 123 --account staging --json
servonaut hetzner floating-ips status allocate failover --account staging --marker "$FLOATING_IP_MARKER" --json
```

Pending and status commands check saved submissions on this device. Save the
marker from the preview or receipt. For allocation, check status by name.
For other actions, check by Floating IP ID. After token rotation, the same
configured project can recover a receipt only when Servonaut verifies the
original address. If Hetzner's allocation reply was lost, the status may remain
`unknown` even when a matching candidate appears. Check the original
project's action history before requesting another allocation. If a failed
allocation returned a known address that may still exist, inspect it and
review release separately if you no longer need it. Check the original
allocation again after verifying release. Failed, partial and unknown
outcomes exit with code 1.

For an existing address, status can verify the reviewed state after a lost
reply. It reports this separately from acknowledgement of the original
request. If the outcome remains unresolved, inspect the request in Hetzner
and choose **Pending operations → Acknowledge** or run the local command below
with the original operation, target and marker.

```bash
servonaut hetzner floating-ips acknowledge assign 123 --marker "$FLOATING_IP_MARKER" --account staging
```

For a visible address, the review shows its current assignment and deletion
protection. With the original token, Servonaut can use the address ID from
the allocation reply or recorded action even if the name or label has changed.
If Hetzner reports that this exact ID is absent, the review can still ask
you to acknowledge the receipt after checking the project's running actions.
The confirmation names the observed address and ID, or the recorded ID if
the address is absent.

Without a recorded address ID, an address found by the request marker must
match the original review. If the allocation returned no resource or
action ID and no address is visible, acknowledgement requires the original
token, complete searches for the name and marker, and a complete check for
running Floating IP actions in the project. After token rotation,
acknowledgement requires a positive match to the original address. A running
action or incomplete provider read keeps the hold in place.

An unresolved allocation blocks new allocation reviews and submissions in
the same project, even under a different name. Use the original receipt to
check the provider outcome or review an acknowledgement. If the configured
project identity cannot be verified, restore it from a trusted backup before
allocating another address.

Acknowledgement records a local decision and preserves the pending or
unknown allocation outcome. Hetzner may have billed for the earlier address
or may still be billing for it under a different name. Any later allocation in the configured project requires a
current monthly quote and a fresh check for running Floating IP actions.
This also applies after token rotation when the configured project identity
is still verified. Request a fresh preview if an acknowledgement was
recorded after your earlier preview. Review the quote and the risk of a
second recurring charge before confirming.

### Exit codes

| Code | Meaning                                                           |
|------|-------------------------------------------------------------------|
| 0    | success                                                           |
| 1    | generic error (API failure, network)                              |
| 2    | not configured (no token resolvable)                              |
| 3    | confirmation declined or required for a non-interactive write |
| 4    | input validation error, unknown `--account`, or a server name several projects use |

Network actions exit with code 0 for `success` or `pending` and code 1 for
`failed` or `unknown`. The JSON receipt includes the outcome in either case.

## Several projects

Each Hetzner Cloud project has its own API token. Add further projects as
extra accounts (Settings → Hetzner, or `hetzner.accounts` in the config); their
servers join the fleet as `label/name`, and `servonaut hetzner … --account
<label>` runs a command in one project. See
[Multiple accounts per provider](multiple-accounts.md).

## Storage Boxes

Open **Storage Boxes** in the Hetzner Manager, or press `x`, then choose the project. Inventory shows capacity, usage, location, access settings, snapshots and subaccounts. Prices come from the provider for the selected type and location, in the project owner's billing currency. If the new monthly price is unknown, preview remains available. Refresh pricing and request a new review before provisioning or resizing.

```bash
servonaut hetzner storage-boxes list --account PROJECT
servonaut hetzner storage-boxes show BOX_ID --account PROJECT --json
servonaut hetzner storage-boxes types --account PROJECT
servonaut hetzner storage-boxes snapshots BOX_ID --account PROJECT
servonaut hetzner storage-boxes subaccounts BOX_ID --account PROJECT
```

With `--json`, each returned inventory item includes the resolved project label
in `account`. An empty list returns `[]`.

Run a change once to review it. In a terminal, type the confirmation shown. In a script, use the full value from the preview as `--confirm REVIEW`. Unused confirmations follow the shared [confirmation lifetime](#confirmation-expiry). Provisioning and resizing show capacity and region-specific rates. A downgrade requires enough capacity to contain current usage. For protected Boxes, review and remove deletion protection before deleting.

```bash
servonaut hetzner storage-boxes create archive --type-id TYPE_ID --location LOCATION --account PROJECT --preview
servonaut hetzner storage-boxes resize BOX_ID --type-id TYPE_ID --account PROJECT --preview
servonaut hetzner storage-boxes protect BOX_ID --delete-protection --account PROJECT
servonaut hetzner storage-boxes access BOX_ID --ssh --no-webdav --account PROJECT
servonaut hetzner storage-boxes delete BOX_ID --account PROJECT --preview
```

Create, delete and schedule snapshots with separate reviews. Schedule times use UTC and weekdays range from 1 for Monday to 7 for Sunday. Rollback permanently discards the newer snapshots listed in the review and every file change made after the selected snapshot.

```bash
servonaut hetzner storage-boxes snapshot-create BOX_ID --description "Before maintenance" --account PROJECT
servonaut hetzner storage-boxes snapshot-delete BOX_ID SNAPSHOT_ID --account PROJECT
servonaut hetzner storage-boxes schedule BOX_ID --max-snapshots 5 --hour 3 --minute 30 --account PROJECT
servonaut hetzner storage-boxes schedule BOX_ID --disable --account PROJECT
servonaut hetzner storage-boxes rollback BOX_ID SNAPSHOT_ID --account PROJECT --preview
```

Use the masked local prompt for provisioning, subaccount creation or password resets. For automation, pipe the password from a trusted local source with `--password-stdin` after supplying the exact confirmation. Password-bearing operations are available through local secret-entry surfaces. For subaccount management, use `subaccount-add`, `subaccount-edit`, `subaccount-access`, `subaccount-home` and `subaccount-delete`.

Use `storage-boxes pending` to find an unresolved receipt. To check a specific receipt, pass its operation, target and marker to `storage-boxes status` in the same project. Use the original Box name for a create target and its Box ID for other operations. Status checks send no new write. A verified `expected_state` describes the current Box or child resource. The original request can still be unknown. A name or label match for a creation candidate is only an observation.

```bash
servonaut hetzner storage-boxes pending --account PROJECT --json
servonaut hetzner storage-boxes status create archive --marker MARKER --account PROJECT --json
servonaut hetzner storage-boxes acknowledge resize 123 --marker MARKER --account PROJECT
```

If Hetzner accepted a request but the reply lacked an action ID, a quiet action
list and exact readback of a supported change can settle it as `observed_state`.
`not_sent` means the connection failed before sending the request and a fresh
review is available.

After checking the Box and action history in Hetzner, use **Pending operations**
or interactive `acknowledge` to review an unresolved receipt. The review includes
the original price or data impact, the current Box or child, and any recorded
action that finished or can no longer be found. It requires complete provider
reads and a quiet action list.

For Box, snapshot or subaccount creation, the original credential can verify an
empty marker search. After credential rotation, Hetzner must verify the exact
reviewed resource or a unique marker-bound create candidate. Type the full
phrase shown, including the observed resource ID for a matching create.
Acknowledgement preserves the saved provider outcome and releases the local
hold. A later write needs a fresh review of the current price or data impact and
its own confirmation. The earlier operation may already have taken effect.

The Storage Box API has its own endpoint. Use `SERVONAUT_HETZNER_STORAGE_BOX_API_URL` to override it and `hetzner.storage_box_request_timeout_seconds` to adjust its request timeout. See the [Hetzner Storage Box API](https://docs.hetzner.cloud/reference/hetzner) and [snapshot documentation](https://docs.hetzner.com/storage/storage-box/snapshots/).

## TUI integration

When `hetzner.enabled = true` and a token resolves, the instance list
shows Hetzner servers alongside AWS / OVH / custom. The Provider column
displays `hetzner`. SSH connect, Files and Console
— all of these work transparently against Hetzner servers using
the configured `default_local_ssh_key` and `default_username` (root by
default — Hetzner's stock images don't ship a non-root user).

A background refresh worker keeps the list up to date; press `R` to
force a refresh.

In the Hetzner Manager, **Shutdown**, **Power off** and **Reboot** ask
yes/no before they run ("No" is selected, so Enter cancels); **Start**
runs straight away. **Delete** asks you to type `delete`. The AWS and
OVH managers ask the same way before Stop and Reboot.

Open **Images** in the Hetzner Manager to inspect snapshots and backups.
Use the project selector to browse another project's images. After an
interrupted snapshot or clone, choose the original project and open
**Pending operations** to check the saved submission, even after restarting
Servonaut. An unresolved submission stays visible in the original project
for later status checks. [Check an action after submission](#check-an-action-after-submission)

Open **Hetzner → Networks** in the sidebar. Use the project selector to
inspect networks, then select one to see its subnets, routes, and members.
Review the selected project and affected resources in the confirmation before
changing the network. Use **Check status** for a pending action.

Open **Volumes** or press `v` in the Hetzner Manager. Use the project picker
to find the volume, then open its details to check its size, location,
attachment and deletion protection. Review the target and estimated charge
before allocating or growing storage. Attaching preserves the volume's
filesystem. After growing the allocation, expand the filesystem inside
the guest separately. If the result is uncertain, check the saved submission
in the original project. [Block volumes](#block-volumes)

## Spread placement groups

Use the project that owns the group and its servers. List and inspect groups before changing membership.

```sh
servonaut hetzner placement-groups list --account staging --json
servonaut hetzner placement-groups show 42 --account staging
servonaut hetzner placement-groups create web-spread --account staging
servonaut hetzner placement-groups add-server 42 web-1 --account staging
servonaut hetzner placement-groups remove-server 42 web-1 --account staging
servonaut hetzner placement-groups delete 42 --account staging
```

Stop an existing server before adding it to a group. Servers in one spread group can span locations. Hetzner documents a limit of ten servers per group. To move a server, confirm removal from the old group, check that removal completed, then review and confirm the new assignment. If assignment fails, inspect the server's current membership before retrying. Delete is available for empty groups. [Placement group limits](https://docs.hetzner.com/cloud/placement-groups/overview/) · [Placement group FAQ](https://docs.hetzner.com/cloud/placement-groups/faq/)

In a terminal, type the confirmation shown in the preview. In a script, run the write once to get the preview on standard error. Review it and repeat the same command with the full `--confirm REVIEW` value. The first submission attempt consumes the confirmation. Unused confirmations follow the shared [confirmation lifetime](#confirmation-expiry). Request a fresh preview if the project, server or reviewed state has changed. Save the JSON receipt from a submitted operation.

```sh
servonaut hetzner placement-groups status --receipt group-action.json --account staging --json
servonaut hetzner create web-2 --placement-group 42 --account staging
servonaut hetzner placement-groups launch-status web-2 --account staging --json
```

Use `status` to check pending or uncertain placement actions before attempting another write. After a lost reply, Servonaut can verify a matching creation marker or agreement between the group's membership and the server's assigned group. The `reconciled` status reports the current provider state and keeps the original reply distinct. When creating a server with `--placement-group`, review the selected project, server options, SSH keys, group name and ID, and any price shown. Type the generated confirmation at the prompt or pass it as `--confirm REVIEW`.

An unresolved server launch blocks reuse of its original name across configured Hetzner Cloud profiles. Multiple profiles can access the same provider project. Check the pending launch with its original project before reusing that name. You can still launch servers with other names.

After acknowledging an unknown server launch, reuse the name through a fresh
review. The earlier server may still exist and incur charges, even if the
original name is free. For a regular server with no placement group, use
`hetzner create NAME` in a terminal or the Create Server wizard. Select a
location with a current gross monthly base price and review the project,
configuration, and potential duplicate billing. Type `create NAME` at the
CLI prompt or `create another server` in the wizard. The CLI's `--yes`
shortcut and the MCP `hetzner_create_server` tool refuse these launches.
Placement-group and snapshot-clone launches have their own review flows,
which also require a current quote when an earlier launch was acknowledged.

After an interrupted or partial grouped launch, run `launch-status` with the original project and server name. Use that name even if someone renamed the server after launch. You can supply the recovery marker from the preview or receipt as `--marker MARKER`. Status checks read the local journal, so no separate receipt file is needed. If the provider never acknowledged a server ID, a marker match may appear as an observed server while the launch status stays unknown. Check the original project's activity to investigate the observed server. An eligible receipt can be acknowledged from the create wizard after checking its placement status, or from a local terminal with `launch-status --acknowledge --marker MARKER`. The outcome remains unknown. Review any later grouped launch separately.

Open **Firewalls** or press `f` in the Hetzner Manager. Use the project picker
to find a firewall, then choose **Inspect** for details or **Manage** to
replace rules, apply or remove an assignment, or delete an unused firewall.
Open **Pending operations** and choose **Check status** to refresh a submitted
action. If the deletion receipt is unavailable, open the original project,
enter the exact firewall ID and choose **Check deletion by ID**.
[Cloud firewalls](#cloud-firewalls)

Choose **Floating IPs** in the Hetzner Manager and select the project. Open
an address to inspect its assignment or change its deletion protection.
Review both endpoints when moving an address. After the source unassignment
is verified, review and confirm the destination assignment separately.
[Floating IPs](#floating-ips)

## MCP-tool catalogue

Cloud tools appear in `tools/list` on the local stdio MCP server when a
Cloud project is available. Robot tools appear when a usable Robot account
is configured. Use local MCP for the resource tools described here. The
hosted and chat catalogues retain their existing tools.

| Tool                            | Guard      | Description                                            |
|---------------------------------|------------|--------------------------------------------------------|
| `hetzner_list_servers`          | readonly   | List servers in project                                |
| `hetzner_list_server_types`     | readonly   | Catalogue + EUR prices                                 |
| `hetzner_list_ssh_keys`         | readonly   | Registered SSH keys                                    |
| `hetzner_list_images`           | readonly   | List snapshots and backups in one project              |
| `hetzner_get_image`             | readonly   | Inspect a snapshot or backup by numeric image ID       |
| `hetzner_create_ssh_key`        | standard   | Register a new SSH public key                          |
| `hetzner_create_server`         | dangerous  | Create a server (auto-registers in fleet)              |
| `hetzner_delete_server`         | dangerous  | Permanently delete a server                            |
| `hetzner_list_placement_groups` / `hetzner_get_placement_group` | readonly | List groups and inspect members |
| `hetzner_get_placement_group_action_status` | readonly | Check a submitted placement operation |
| `hetzner_get_grouped_server_create_status` | readonly | Check an interrupted or incomplete grouped server launch by original name |
| `hetzner_create_placement_group` / `hetzner_delete_placement_group` | dangerous | Create a spread group or delete an empty group |
| `hetzner_add_server_to_placement_group` / `hetzner_remove_server_from_placement_group` | dangerous | Change the selected server's membership |

Placement group writes on local MCP return a preview on the first call. After user approval, send its `confirm` token with the same tool and arguments. Pass the complete resulting receipt to `hetzner_get_placement_group_action_status`. Supplying `placement_group_id` to `hetzner_create_server` also starts with a preview and requires its own confirmation. For a grouped launch without a confirmed result, call `hetzner_get_grouped_server_create_status` with the original project and server name. Supply the recovery marker if available.

The dangerous-tier tools require `mcp.guard_level = dangerous` in
`~/.servonaut/config.json`. The chat UI also checks
`auth.has_dangerous_ai_tools` for the tools it exposes.

A dangerous-tier local MCP agent can preview a staged mutation and submit its
confirmation token itself. Use the local workspace or CLI when you need to
enter the confirmation personally.

### Local network tools

The inventory and status tools work at the `readonly` guard level. Network
writes require the `dangerous` guard and a separate user confirmation. Call a
write tool with the project and arguments to get a preview. Review the target
and impact with the user, then call the same tool with the same arguments and
the preview's `confirm` token. The token is single-use and expires. If the
network or server has changed, request a new preview. For submitted actions,
pass the complete JSON result as `receipt` to the read-only status tool in
the original project. Later status checks can use the receipt it returns.

| Tool | Inputs |
|------|--------|
| `hetzner_list_networks` | Optional `account` |
| `hetzner_get_network` | `network_id` |
| `hetzner_get_network_action_status` | `receipt` |
| `hetzner_create_network` | `name`, `ip_range` |
| `hetzner_add_network_subnet` | `network_id`, `ip_range`, `network_zone` |
| `hetzner_remove_network_subnet` | `network_id`, `ip_range` |
| `hetzner_add_network_route`, `hetzner_remove_network_route` | `network_id`, `destination`, `gateway` |
| `hetzner_attach_network` | `network_id`, `server`, optional `ip` or `ip_range` |
| `hetzner_detach_network` | `network_id`, `server` |
| `hetzner_delete_network` | `network_id` |

### Local load balancer tools

Inventory, quotes, certificates, pending operations and status checks are available at `readonly`. The nine write tools require `dangerous`. Call the tool with an explicit project and its arguments to see the review. After the operator approves, repeat the same call using its one-time `confirm` token. Review again after changed prices, listeners or memberships. These tools run through local MCP.

| Tool | Inputs |
|------|--------|
| `hetzner_list_load_balancers`, `hetzner_list_load_balancer_types`, `hetzner_list_load_balancer_certificates`, `hetzner_list_pending_load_balancer_actions` | Optional `account` |
| `hetzner_get_load_balancer` | `load_balancer_id` |
| `hetzner_get_load_balancer_action_status` | `operation`, `target`, optional `marker` |
| `hetzner_create_load_balancer` | `name`, `load_balancer_type`, `location` |
| `hetzner_delete_load_balancer` | `load_balancer_id` |
| `hetzner_add_load_balancer_service` | `load_balancer_id`, `service` |
| `hetzner_update_load_balancer_service` | `load_balancer_id`, `listen_port`, `service` |
| `hetzner_delete_load_balancer_service` | `load_balancer_id`, `listen_port` |
| `hetzner_add_load_balancer_target` | `load_balancer_id`, `server_id`, optional `use_private_ip` |
| `hetzner_remove_load_balancer_target` | `load_balancer_id`, `server_id` |
| `hetzner_attach_load_balancer_network` | `load_balancer_id`, `network_id`, optional `ip` |
| `hetzner_detach_load_balancer_network` | `load_balancer_id`, `network_id` |

For status, use the operation, target, and recovery marker from the result with the original project connection. The result reports provider action status and separately observed `target_health`. Check a pending deletion until the load balancer is verified absent.

### Local image tools

`hetzner_list_images` and `hetzner_get_image` are available through local MCP.
Both accept an `account` label and use the primary project when it is omitted.
Pass the numeric ID as `image_id` to `hetzner_get_image`.

Local MCP image writes require the `dangerous` guard and separate user
confirmation. First call the write tool with the project and arguments to
receive a preview. Review its target, requested changes, and any billing
with the user. Then call the same tool with the same arguments and the
returned `confirm` token. The token is single-use and expires. Use a
read-only status tool to reconcile a pending or unknown outcome.
Snapshot and clone previews also return a `marker`. If the MCP session
ends during submission, query the read-only status tool with the original
`account` and `server_id` or `name`. Pass the preview marker or any receipt
IDs you have. On the same device, the status tool can find the saved
submission by target alone. If it returns several recovery markers, pass
each marker as `marker` to inspect that submission. An unresolved submission
blocks another submission for the same target. [Check an action after submission](#check-an-action-after-submission)
The clone preview reports compute and Primary IPv4 charges separately.
It also shows which SSH keys will be injected. Omit `ssh_keys` to use the
project default, or pass an empty array with `allow_no_ssh_keys: true` to launch
without injecting a key.

| Tool | Guard | Operation |
|------|-------|-----------|
| `hetzner_create_snapshot` | dangerous | Create a snapshot from `server_id` and `description` |
| `hetzner_update_image` | dangerous | Edit `description` or replace `labels` for `image_id` |
| `hetzner_set_image_protection` | dangerous | Set `delete_protected` for `image_id` |
| `hetzner_delete_image` | dangerous | Permanently delete the eligible `image_id` |
| `hetzner_convert_backup` | dangerous | Convert backup `image_id` to a billed snapshot |
| `hetzner_clone_snapshot` | dangerous | Launch a server from snapshot or backup `image_id` |
| `hetzner_get_snapshot_status` | readonly | Check a snapshot submission by source `server_id` in the original project |
| `hetzner_get_clone_status` | readonly | Check a clone submission by exact new server `name` in the original project |
| `hetzner_rebuild_server` | dangerous | Replace a server's primary disk with a reviewed snapshot or backup |
| `hetzner_get_rebuild_status` | readonly | Check an existing rebuild receipt in the original project |
| `hetzner_get_image_action_status` | readonly | Check an image protection change by `image_id` and `action_id` |

### Local volume tools

A write requires the `dangerous` guard. Call the tool without `confirm`
to obtain a review, share it with the user, and repeat the same call with
the returned token in the same MCP
session after approval. Each token can be used once and expires. Use the
status and pending tools with the original project credential and API endpoint.

| Tool | Guard | Arguments besides `account` and write-only `confirm` |
| --- | --- | --- |
| `hetzner_list_volumes` | readonly | |
| `hetzner_get_volume` | readonly | `volume_id` |
| `hetzner_list_pending_volume_actions` | readonly | |
| `hetzner_get_volume_action_status` | readonly | `operation`, `target`, optional `marker` |
| `hetzner_create_volume` | dangerous | `name`, `size` in GB, `location` |
| `hetzner_attach_volume` | dangerous | `volume_id`, `server_id` |
| `hetzner_detach_volume` | dangerous | `volume_id` |
| `hetzner_grow_volume` | dangerous | `volume_id`, new total `size` in GB |
| `hetzner_rename_volume` | dangerous | `volume_id`, `name` |
| `hetzner_set_volume_protection` | dangerous | `volume_id`, `delete` as true or false |
| `hetzner_delete_volume` | dangerous | `volume_id` |

### Rebuild an existing server

In the TUI or desktop app, select a snapshot or backup under **Hetzner
images**, open **Actions**, and choose **Rebuild existing server**. Select a
server in the same project and review both IDs before typing `rebuild`.
The review checks architecture, primary disk capacity, rebuild protection,
server locks and attached volumes. A server or image change requires a fresh review.

Hetzner powers off the server during the rebuild and replaces its primary
disk with the image. Current disk contents are lost. Attached volumes stay
outside the restore, so verify their mounts on the rebuilt server. The reply
contains status and receipt identifiers. Use the Hetzner Console to manage
access to the rebuilt server.
[Hetzner backups and snapshots](https://docs.hetzner.com/cloud/servers/backups-snapshots/overview/)

In a terminal, run `images rebuild` to review and type the exact target shown.
For a noninteractive confirmation, run the review first and use its printed
`target` and `marker`.

```bash
servonaut hetzner images rebuild 123 456 --account staging
servonaut hetzner images rebuild 123 456 --account staging \
  --confirm staging/server/123/rebuild/staging/image/456 --marker REVIEW_MARKER --json
servonaut hetzner images rebuild-status 123 --account staging --marker REVIEW_MARKER --json
```

**Pending operations**, `images rebuild-status`, and local MCP
`hetzner_get_rebuild_status` only check an existing submission. Use the
original project and recovery reference. If a response was interrupted
before its provider action ID could be saved, Servonaut keeps that server's
rebuild unresolved and blocks another rebuild. Keep the local recovery
reference for Servonaut. In Hetzner Console, look up the original project
and server ID and inspect activity around the time of submission. A
different rebuild action on the same server cannot establish which image
the interrupted request used.

For a rebuild through local MCP, call `hetzner_rebuild_server` to review the
target server and image. After approval, repeat the call with the same
arguments and the single-use confirmation token. Check the receipt through
`hetzner_get_rebuild_status`.

### Local firewall tools

For a write, call the tool without `confirm`. Review the project and changes
with the user, then call the same tool again in that session with the identical
arguments and the single-use token from the preview.
For status, supply the complete receipt or use the exact `firewall_id` to
recover a deletion claim with the original project connection.

| Tool | Guard | Arguments besides optional `account` and write-only `confirm` |
| --- | --- | --- |
| `hetzner_list_firewalls` | readonly | |
| `hetzner_get_firewall` | readonly | `firewall_id` |
| `hetzner_get_firewall_action_status` | readonly | Exactly one of `receipt` or `firewall_id` |
| `hetzner_create_firewall` | dangerous | `name`, `rules` |
| `hetzner_set_firewall_rules` | dangerous | `firewall_id`, complete replacement `rules` |
| `hetzner_apply_firewall` | dangerous | `firewall_id`, `resource` |
| `hetzner_remove_firewall` | dangerous | `firewall_id`, `resource` |
| `hetzner_delete_firewall` | dangerous | `firewall_id` |

For a direct assignment, use `{"type":"server","server_id":123}`. For a
selector assignment, use `{"type":"label_selector","selector":"role=frontend"}`.

### Local Floating IP tools

To submit a write, first call the tool without `confirm`. Have the user
review the project, target, and effects,
then call it again in the same session with the same arguments and the
returned single-use token. A move starts with `hetzner_move_floating_ip`
and finishes with a fresh confirmation of `hetzner_assign_floating_ip`.

| Tool | Guard | Arguments besides optional `account` and write-only `confirm` |
| --- | --- | --- |
| `hetzner_list_floating_ips` | readonly | |
| `hetzner_get_floating_ip` | readonly | `floating_ip_id` |
| `hetzner_list_pending_floating_ip_actions` | readonly | |
| `hetzner_get_floating_ip_action_status` | readonly | `operation`, `target`, optional `marker` |
| `hetzner_allocate_floating_ip` | dangerous | `name`, `family`, `home_location` |
| `hetzner_assign_floating_ip` | dangerous | `floating_ip_id`, `server_id` |
| `hetzner_unassign_floating_ip` | dangerous | `floating_ip_id` |
| `hetzner_move_floating_ip` | dangerous | `floating_ip_id`, `server_id` |
| `hetzner_set_floating_ip_protection` | dangerous | `floating_ip_id`, `delete` as true or false |
| `hetzner_release_floating_ip` | dangerous | `floating_ip_id` |

## DNS zones and record sets

Open **DNS** from Hetzner Manager in the terminal or desktop app, then select
one project and inspect a zone. A zone is selected by its exact name or ID in
that project. Inspect any record set to see the individual values, comments,
TTL and protection. Secondary zones show their status and primary nameservers.
Hetzner reports publication status for its authoritative nameservers. The
view shows separate transfer status as **Unknown**. Manage secondary records
at their primary nameserver.
[Hetzner Cloud zone status](https://hcloud-python.readthedocs.io/en/latest/api.clients.zones.html#hcloud.zones.domain.Zone)
[Hetzner Console DNS capabilities](https://docs.hetzner.com/networking/dns/migration-to-hetzner-console/features-and-differences/)

```bash
servonaut hetzner dns list --account staging --json
servonaut hetzner dns show example.net --account staging
servonaut hetzner dns rrsets example.net --account staging
servonaut hetzner dns rrset example.net @ TXT --account staging
servonaut hetzner dns edit-record example.net @ TXT '"service=old"' \
  --value '"service=new"' --account staging
servonaut hetzner dns set-rrset-ttl example.net @ TXT inherit --account staging
```

Use `@` for the zone apex and relative names such as `www` for other records.
`edit-record` changes one exact value and preserves sibling values and comments.
Supply `--comment` to update the selected comment or `--clear-comment` to remove
it. `set-records` replaces every value and comment in that record set. It takes
a JSON array of objects containing `value` and an optional `comment`. The review
shows the complete before and after sets. Record TTL `inherit` uses the zone's
default and sends JSON `null` to remove an explicit override.

Use `create-zone`, `set-zone-ttl`, `protect-zone`, and `delete-zone` for primary
zones. Record commands include `create-rrset`, `add-record`, `edit-record`,
`remove-record`, `set-records`, `set-rrset-ttl`, `protect-rrset`, and
`delete-rrset`. To remove the final value, review deletion of the whole record
set. Turn off the applicable protection in its own review before deleting a zone
or changing a protected record set.

Interactive commands ask for the exact project-qualified target. For scripts,
run the desired command with `--preview` and save its JSON output. Repeat the
same command with `--review-file REVIEW.json --confirm TARGET`, using
`confirmation_target` from that preview. The selected project and live DNS
state must still match the saved review. Each review can be used only once.
Save that file privately if the review contains sensitive records. For an
unsettled response, use **Pending operations** or
`servonaut hetzner dns pending --account staging --json`, then supply the complete
receipt to `servonaut hetzner dns status --receipt RECEIPT.json`.
Status checks use the original project and never submit a DNS change. When
Hetzner's action cannot be verified, Servonaut leaves the write unresolved
and blocks further changes in that zone. A status check can show current DNS
records while the original outcome is still unknown. Changing the token or
using another profile for the same zone keeps that write restriction in place.
The original project connection is required to read its saved receipt.

If the original outcome remains unverified after inspecting it in Hetzner,
choose **Acknowledge** for that receipt in **Pending operations**, or run
`servonaut hetzner dns acknowledge --account staging --marker SUBMISSION_ID`
in an interactive terminal. Type the exact phrase from the review. This
releases the local hold and preserves the original provider outcome. Review
any later DNS change separately to avoid repeating the original request.
The acknowledgement shows the zone, affected record set and expected DNS
values. An interrupted submission can be reviewed after its submitting
process exits. Check an action with a recorded ID using **Check status**.
If the reply did not identify an action, Servonaut checks the project's
running DNS actions. When the receipt has no zone ID, wait for other running
zone creations in the project as well.
If the action finished and the zone is now absent, a change can be reported
as partial with the original action ID retained.

Local MCP provides DNS zone and record-set reads and receipt checks at the
readonly level. The `hetzner_apply_dns_action` tool requires the dangerous level
and a single-use confirmation token from the exact reviewed project and action.
[Hetzner Cloud DNS API](https://docs.hetzner.cloud/reference/cloud#zones)

## Auto-registration into the fleet

`hetzner_create_server` automatically busts the local Hetzner cache
on success, so the next call to `list_instances` (or any TUI refresh)
sees the new server. The instance dict carries:

- `provider: "hetzner"`
- `is_hetzner: true`
- `username: <config.hetzner.default_username>`
- `ssh_key: <config.hetzner.default_local_ssh_key, literal — not dereferenced>`
- `owned_by_servonaut: false`
- `disposable: false`

Downstream tools (`run_command`, `check_status`, `get_logs`,
`transfer_file`) work on the new server within seconds, with no manual
"add server" flow. Individual Hetzner lifecycle commands use the selected
project and server.

## Troubleshooting

### Inventory pagination limit

Block volume, Storage Box and Cloud Load Balancer inventory reads request up to 100 pages
per listing. A listing that would exceed the limit returns an error. For a
verified larger inventory, set `SERVONAUT_HETZNER_PAGINATION_MAX_PAGES` to a
positive whole number of page requests and retry.

### `unsupported location for server type`

Hetzner deprecates server types per location every ~18 months
(see [Hetzner changelog 2025-09-24](https://docs.hetzner.cloud/changelog#2025-09-24-per-location-server-types)).
If your `default_server_type` is no longer available in
`default_location`, `servonaut hetzner create` will fail with this
error.

Fix: run `servonaut hetzner server-types` to see what's currently
available, then either pass `--type` per call or update
`hetzner.default_server_type` in `~/.servonaut/config.json` to a
non-deprecated type for your default location.

### `No Hetzner Cloud API token configured`

Resolve the token chain manually:

```bash
servonaut hetzner test-connection
# → Hetzner not configured: No Hetzner Cloud API token configured. Set …
```

Place the token at one of:

- `config.hetzner.api_token` (with optional `$ENV_VAR` / `file:` prefix)
- `$HCLOUD_TOKEN`
- `~/.config/hcloud/token`

### SSH host key on first connect

Hetzner does not return the new server's host fingerprint in the
create response. With the default `ssh.host_key_checking` of
`accept-new`, the first connection records the server's key in
`~/.servonaut/known_hosts` without a prompt, under the server's own name
(`hetzner:<location>:<server-id>`) rather than its IP, and later
connections are refused if that key changes. A new server that reuses a
released IP is a different server and gets its own entry. When you rebuild
a server in place, its key changes: Servonaut reports it and gives the
`ssh-keygen -R` command that removes the old entry. See
[SSH host-key verification](configuration.md#ssh-host-key-verification).

### `shutdown` sent but the server stays running

The Hetzner **Shutdown** action (TUI ⚙ Manage toolbar, or the
`hetzner_shutdown` MCP tool) sends an ACPI signal to the guest. On a freshly-booted Hetzner
cloud-init image, **acpid isn't started yet during the first ~3
minutes**, so the signal is dropped and the server stays in `running`
state. The CLI/MCP call returns success because the API accepted the
signal — guest cooperation is what didn't happen.

Two options:

- Wait until the server has fully booted (cloud-init finished,
  `systemctl is-system-running` returns `running`) before issuing
  `shutdown`.
- Use the **Power off** action / `hetzner_power_off` instead —
  that's a hard power-off via the Hetzner API which doesn't depend on
  the guest. Risks in-flight write loss, so prefer `shutdown` on
  settled servers and `power off` on fresh ones or when the guest is
  unresponsive.

## Disposable servers and cleanup

In the Hetzner server wizard, select **Mark as disposable for reviewed cleanup** when creating a server you plan to remove later. The checkbox starts cleared and the creation confirmation shows the selected setting. Only servers with a verified opted-in creation receipt are eligible.

Open **Disposable cleanup** in the Hetzner Manager, or press `u`, then choose the project. **Preview cleanup** lists the exact eligible server IDs, skipped servers and skip reasons. **Apply reviewed** opens the deletion confirmation. Verify the project and server IDs, then type the complete confirmation code.

Keep the plan ID if you need to resume later. Use **Open plan** to select it in the original project after restarting. **Check status** makes read-only checks for unresolved deletions. **Resume remaining** reviews the ready IDs from the original plan and issues a fresh confirmation for **Apply reviewed**.

Use `--disposable` when creating a server you intend to clean up later. For
example, `servonaut hetzner create scratch-1 --account dev --disposable`
creates a server and records its provider ID in a local receipt. Ordinary
server creation leaves this option off. If creation reports an untracked
server or the response was lost, inspect the server individually. A matching
label by itself is insufficient for cleanup.

Review one project before deleting anything:

```sh
servonaut hetzner cleanup preview --account dev
servonaut hetzner cleanup apply REVIEW_ID --account dev
servonaut hetzner cleanup status REVIEW_ID --account dev
servonaut hetzner cleanup resume REVIEW_ID --account dev
```

The preview lists eligible IDs and explains why other servers were skipped.
Apply prompts for the exact confirmation shown by the preview. For
non-interactive use, add `--json` and pass the exact confirmation with
`--confirm CONFIRMATION`. Confirmations expire and can be used once. Keep the
review ID so you can check progress across sessions.

Cleanup processes the reviewed IDs in order. It checks creation receipts,
current server identity and deletion protection before each deletion and
skips servers whose checks fail. Servers created after the review are outside
that review. Renaming a configured project keeps its existing receipts.
Changing the credential or API endpoint requires individual review of the
previously tracked servers.

Cleanup continues with the other reviewed IDs while a deletion is unverified.
Use `status` to check whether the server is gone. An unverified deletion stays
ineligible for another attempt. Use `resume` to review and confirm the
unattempted IDs from the original plan, including servers that could not be
read before deletion.

The MCP tool `hetzner_preview_disposable_cleanup` shows candidates and skipped
servers in one project. Apply and resume are available locally.

## Security notes

- The API token is stored in `~/.servonaut/config.json`, which is
  encrypted at rest if you opt in to a passphrase via the existing
  config-encryption flow (`services/config_crypto.py`,
  AES-256-GCM with PBKDF2-HMAC-SHA256, 600 000 iterations). The token
  is stripped from any config-sync upload to servonaut.dev — see
  `SENSITIVE_FIELDS` in `services/config_sync_service.py`. So even
  if you opt in to config sync, the token stays on this machine.
- The dataclass `__repr__` for `HetznerConfig` is overridden to
  redact `api_token` to `'<set>'` so log lines that interpolate the
  config object never spill the live token to disk.
- The local cache (`~/.servonaut/hetzner_cache.json`) and audit log
  (`~/.servonaut/hetzner_audit.jsonl`) are written with `0o600`
  permissions and `O_NOFOLLOW` to defeat symlink-redirect attacks.
  The cache is written atomically via ``temp + rename`` so a
  concurrent reader never sees a partial JSON.
- Receipt acknowledgement requests are recorded in the provider's configured
  audit log. The receipt's saved disposition shows whether the acknowledgement
  took effect.
- Mutating MCP tools require `mcp.guard_level = dangerous`. The
  blocklist on `run_command` still applies even after a server is
  spun up.
- `hetzner_create_ssh_key` does NOT log the public key text in either
  the local audit or the MCP audit. Only the key name is recorded.
  Upstream API errors that may include public-key fragments are
  truncated to 160 chars in the audit reason.
- `hetzner_create_server` refuses by default to create a server with
  no SSH keys configured (`require_ssh_keys_on_create=true`). The
  reason: Hetzner would otherwise spawn one with a random root
  password the CLI discards, leaving a billed unreachable box.

## Limitations (out of scope)

These are deliberately out of scope:

- AWS create/destroy parity — planned separately.

## Robot dedicated servers

In **Settings → Hetzner**, edit the primary account in **Robot dedicated
servers** or add another Robot account. Use a Robot web-service login created
in the Robot console. Enter its username and password as references such as
`$ROBOT_USERNAME` and `$ROBOT_PASSWORD`, or `file:/path/to/private-file`.
For file references, keep the files local and readable only by your user.
Use **Test connection**, save the account, then enable **Robot dedicated
servers** and save Settings. A successful connection can have zero servers.

Robot accounts are independent of Cloud projects. **Instances** lists Robot
servers with their account and provider, even when another server has the
same name or number. In **Hetzner → Robot servers**, pick the account and
select a server. **Open server** uses the existing SSH workflow and the
selected account's SSH defaults. **Details** shows network information and
queries the server's reset capabilities. Provisioning can be **ready** while
runtime is **stopped** or **unknown**.

Commands that arrive over the [relay](cloud-account.md#mcp-relay) reach Robot
servers too, by name, ID or `account/name`. When another server has the same
name, the command is refused and the answer lists the references to use.

Robot per-server SSH keys, host-key trust and memory follow the web-service
endpoint and login. A label rename or password change preserves that identity.
Refresh the inventory after changing credentials. A different endpoint or login
gets its own records. Older records tied only to a label stay separate.

**Software reset** requests a restart. **Hardware reset** interrupts power
and can lose unsaved data. Each review names the account, server number and
IP. For a hardware reset, type the full account, server number and method.
Both actions depend on what Robot offers for that server.
Saving settings while a reset review is open requires a fresh review. An
accepted receipt confirms only that Robot accepted the request. If the
outcome is unknown, use **Reset receipt** to recover the local marker and
verify the outcome independently in Robot or on the server. The earlier
reset may already have happened. Select **Acknowledge reset** on the
original receipt, or use `acknowledge-reset` in an interactive terminal.
Type the phrase with the selected account, reset method, server number and
marker. The receipt keeps its unknown provider outcome. A later reset
requires a fresh review and confirmation.

Recovery authenticates the current Robot login and verifies the exact server
and its reset methods. A label rename or password rotation keeps access to
linked receipts when the endpoint and username are unchanged. Older receipts
without that login identity require the original credentials. A provider
rate limit displays its retry delay or limit window when supplied.

```sh
servonaut hetzner robot list --account hetzner-robot --json
servonaut hetzner robot show 12345 --account hetzner-robot
servonaut hetzner robot reset-methods 12345 --account hetzner-robot
servonaut hetzner robot reset-software 12345 --account hetzner-robot
servonaut hetzner robot reset-hardware 12345 --account hetzner-robot
servonaut hetzner robot reset-status 12345 --account hetzner-robot
servonaut hetzner robot pending-resets --account hetzner-robot --json
servonaut hetzner robot acknowledge-reset 12345 --account hetzner-robot --marker ORIGINAL_MARKER
```

CLI resets ask you to type the account, server number and method from the
review. Exit status 3 means the reset was declined, and 5 means the submission
outcome is unknown. Keep the receipt's marker for recovery across sessions.

Local stdio MCP offers `hetzner_robot_list_servers`,
`hetzner_robot_get_server`, `hetzner_robot_get_reset_methods`,
`hetzner_robot_get_reset_status` and `hetzner_robot_list_pending_resets`.
For a reset, use `hetzner_robot_review_reset` first and show the review to
the user. With the **dangerous** guard level and explicit user approval,
call the matching `hetzner_robot_reset_software` or
`hetzner_robot_reset_hardware` with the reviewed marker and confirmation
text. Keep both calls in the same local MCP session. Reconnect after changing
Robot accounts or credentials or raising the MCP guard level.

The dangerous guard authorizes the local MCP client to submit the confirmed
request. The client can supply the marker and confirmation text itself, so
the text cannot prove that a person approved it. Use a local workspace or
CLI confirmation when you need to enter the decision yourself. Receipt
acknowledgement is available only on those local surfaces.
