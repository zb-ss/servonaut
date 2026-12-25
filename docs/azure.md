# Azure

Servonaut lists your Azure virtual machines next to your other servers. You can
connect to them with SSH, use Files, Console and server memory, and start, stop
and restart them.

## What it does and does not do

- It lists only the subscriptions you name.
- It never creates or deletes anything. Start, stop and restart run only when you
  ask for them.
- It covers virtual machines, including those of Flexible scale sets. Instances
  of Uniform scale sets are not listed, and scale sets are not managed.
- It does not handle storage or billing.

## Installing the sign-in library

Signing in with **this computer's Azure login** needs the Azure sign-in library.
The desktop app brings it along. With pipx or pip, install the `azure` extra:

```bash
pipx install 'servonaut[azure]'     # or: pipx install --force 'servonaut[azure]'
pip install 'servonaut[azure]'
```

An app registration with a client secret does not need the library.

If the library is missing, **Settings → Azure** shows the command for your
installation. Restart Servonaut afterwards.

## Switching it on

1. Give the login or app registration you will use the **Reader** role on each
   subscription (see [Permissions](#permissions)).
2. Open **Settings → Azure**, switch **Enabled** on and press **Save changes**
   (`ctrl+s`).
3. To see which subscriptions this computer's Azure login can read, press
   **Test connection** (`t`) on the first account before you set it up. Then
   press **Edit** (`e`), add its **Subscription IDs**, choose how to **Sign in with** and press **Save** (`ctrl+s`).
4. Press **Test connection** (`t`). It signs in, says which login answered,
   counts the servers each subscription will list and says whether start, stop
   and restart are allowed.

A subscription ID looks like `11111111-1111-1111-1111-111111111111`. The Azure
portal shows it under **Subscriptions**; with the Azure CLI, run:

```bash
az account list --output table
```

## Signing in

Each account signs in one of two ways. Neither falls back to the other.

### App registration (client secret)

1. In the Azure portal, open **Microsoft Entra ID → App registrations → New
   registration**.
2. From the app's overview page, copy the **Directory (tenant) ID** and the
   **Application (client) ID**.
3. Under **Certificates & secrets → Client secrets**, create a secret and copy
   its **value** (not its ID). Azure shows the value only once, and the secret
   expires.
4. Give the app the **Reader** role on each subscription.

Enter the three values in the account's form. In the **Client secret** field you
can also write `$NAME`, to read the secret from an environment variable, or
`file:` followed by a path, to read it from a file. A saved secret is not shown
again.

Certificates are not supported.

### This computer's Azure login

Install the Azure CLI and run:

```bash
az login
```

Fill in **Directory (tenant) ID** when the subscription is in another directory
than your login's own, or sign in to that directory:

```bash
az login --tenant <directory-id>
```

Servonaut uses the Azure sign-in library's default chain, without the browser
window and the Windows broker. Credentials in environment variables, a workload
identity and a **managed identity come before the Azure CLI login**. **Test
connection** says which one answered. Servonaut stores nothing of this login.

## Permissions

Assign roles on the subscription (**Access control (IAM)** in the portal, or the
commands below). `<app-or-user>` is the application (client) ID, or your own
sign-in name.

**Listing and SSH** need the built-in **Reader** role:

```bash
az role assignment create --assignee <app-or-user> --role Reader \
  --scope /subscriptions/<subscription-id>
```

**Start, stop and restart** need three more actions. Create a custom role that
holds only those and assign it beside Reader. Save this as
`servonaut-power.json`, with your subscription ID:

```json
{
  "Name": "Servonaut power actions",
  "IsCustom": true,
  "Description": "Start, deallocate and restart virtual machines.",
  "Actions": [
    "Microsoft.Compute/virtualMachines/start/action",
    "Microsoft.Compute/virtualMachines/deallocate/action",
    "Microsoft.Compute/virtualMachines/restart/action"
  ],
  "NotActions": [],
  "AssignableScopes": ["/subscriptions/<subscription-id>"]
}
```

```bash
az role definition create --role-definition @servonaut-power.json
az role assignment create --assignee <app-or-user> \
  --role "Servonaut power actions" --scope /subscriptions/<subscription-id>
```

A new role assignment can take a few minutes to work.

The built-in role **Desktop Virtualization Power On Off Contributor** holds the
same three actions, but also much more, such as powering machines off and
changing Azure Virtual Desktop host pools. Prefer the custom role.

To limit access, you can assign both roles on a resource group instead, and name
that group in the account. Network interfaces and public IP addresses must be
readable too, or servers are listed without their addresses. This narrower setup
has not been tested against Azure; **Test connection** shows what it can read.

## Several accounts and directories

The first account is the Azure settings themselves. **Add account** (`n`) adds
more, each with its own sign-in, directory, subscriptions, resource groups and
SSH user. The first account cannot be removed; switch Azure off to stop listing
it.

Use one account per subscription. Two accounts may name the same subscription
only when each names resource groups of its own.

Server names, `label/name` references and the other rules for accounts are in
[Multiple accounts per provider](multiple-accounts.md).

## Resource groups

The **Resource groups** field limits an account to some groups, separated by
commas. Empty means all groups. A group that exists in none of the account's
subscriptions is reported as a mistake, so a typing error does not leave you
with an empty list. When that cannot be checked, because Azure does not answer
or a subscription is left out, the list says which groups were not checked.

## SSH

Servonaut connects to the server's public address, or to its private address
when it has none. The port is 22 unless a connection rule or your SSH config
says otherwise. Through a [bastion](configuration.md#connection-rules) it uses
the private address.

### User name

The first of these wins:

1. the user name of a matching [connection rule](configuration.md#connection-rules);
2. the administrator name the virtual machine was created with;
3. the account's **Default SSH user name**;
4. **Settings → General → Default username**.

### Keys

Choose a key with **Local key…** (`L`) on the server page, or set
**Settings → General → Default SSH key**. Your SSH agent and `~/.ssh/config`
also work. The public key has to be on the server. To add one with the Azure
CLI, which needs more rights than the roles above:

```bash
az vm user update --resource-group <group> --name <server> --username <user> \
  --ssh-key-value "$(< ~/.ssh/id_ed25519.pub)"
```

### Tags

Every server carries the tags `azure-subscription` and `azure-resource-group`.
Spot machines also get `azure-priority=spot`, and scale set members
`azure-scale-set`. The machine's own Azure tags are kept. Connection rules and
scan rules can match on all of them.

## Start, stop and restart

On the server page, press **Start** (`g`), **Stop** (`x`) or **Reboot** (`X`).
Each one asks first.

- **Stop deallocates the server.** The machine is not billed while it is
  stopped, but its disks and other resources still are. A dynamic public IP
  address is released, so the server may get a different one at the next start.
  Data on the temporary disk is lost.
- A server that was shut down from inside, and not deallocated, also shows as
  stopped, although Azure still bills it.
- **Reboot** restarts the virtual machine.
- A Spot machine may not start again when Azure has no spare capacity.

Servonaut waits a few seconds for Azure to report a failure. An operation that
is still running after that is not an error: refresh the list to see the state.
If Azure does not answer at all, Servonaut says that the outcome is unknown.
Check the server's state before you try again.

AI agents get the same actions as the `server_start`, `server_stop` and
`server_reboot` [MCP tools](mcp-tools.md).

## How fresh the list is

The list comes from Azure Resource Graph, which lags behind a change, usually
within a minute or two. After a start, stop or restart from Servonaut, it reads
that server's state from the machine itself for a short while.

## When something goes wrong

The server list is cached. When the sign-in or a listing fails, the last known
servers stay listed and a notice says why. With nothing cached yet, you see only
the notice. When one subscription of several cannot be read, the others are
listed and the notice names that one.

| Test connection says | What to do |
|----------------------|------------|
| No Azure login was found on this computer | Run `az login` |
| The Azure login on this computer was not accepted | Run `az login` again |
| Azure refused the client secret | Paste the secret's value, not its ID |
| The client secret has expired | Create a new secret and save it in the account |
| The client secret could not be read | Set the environment variable, or fix the file path |
| This application ID does not exist in this directory | Check the application ID and the directory ID |
| Azure does not know this directory ID | Check the ID, and `cloud` for government or China |
| This login belongs to a different directory | Enter the subscription's directory ID, or use `az login --tenant` |
| No access to this subscription | Assign Reader, and check the ID and the directory |
| This login may not read virtual machines here | Assign the Reader role |
| Azure does not know this subscription | Check the subscription ID |
| This subscription is disabled | Re-enable it in the Azure portal. Its servers stay in the list as long as Azure still returns them, but Azure refuses to start, stop or restart them |
| Azure has put a warning on this subscription | See the subscription in the Azure portal. Until then it is read-only: listed, but no start, stop or restart |
| This subscription has been deleted | Remove it from the account |
| Azure has made this subscription read-only | Shown when a start, stop or restart is refused. See the subscription in the Azure portal |
| Resource Graph is not registered | Register `Microsoft.ResourceGraph` in the subscription |
| Power actions are not allowed | Assign the power role, if you want those actions |
| Azure is limiting requests | Wait a minute |
| Azure did not answer, or the secure connection failed | Check the network, proxy and certificates |

With `AZURE_IDENTITY_DISABLE_MULTITENANTAUTH` set, the sign-in library ignores
the directory ID of a machine login. The test says so.

## Demo mode and bug reports

[Demo mode](demo-mode.md) replaces server names, addresses, user names,
subscription, directory and application IDs, resource groups and custom account
labels with stand-ins. Accounts cannot be added or edited while demo mode is on.
Bug reports replace the same values and never contain a client secret.

## Settings in the config file

The `azure` block of `config.json` is described in the
[Configuration guide](configuration.md#azure).

An older Servonaut version does not know the newer Azure fields. If it saves the
config, it drops them, the client secret included, and an account that used an
app registration **then signs in with this computer's Azure login**, which may
be allowed to do more. After going back to a newer version, set up the app
registration again in Settings before you use Azure.

Azure Government and Azure operated by 21Vianet (China) can be chosen with
`cloud` in that block. Neither has been tested.
