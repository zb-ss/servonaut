# Google Cloud

Servonaut lists your Compute Engine servers next to your other servers. You can
connect to them with SSH, use Files, Console and server memory, and start, stop
and reboot them.

## What it does and does not do

- It lists only the projects you name. It never searches your organisation for
  more.
- It never creates or deletes anything. Start, stop and reset run only when you
  ask for them.
- It does not read instance metadata, so it does not learn which SSH keys or
  start-up scripts a server has.
- It covers Compute Engine virtual machines only.
- Only the standard `googleapis.com` universe is supported.

## Installing the sign-in library

Signing in needs the Google sign-in library. The desktop app brings it along.
With pipx or pip, install the `gcp` extra:

```bash
pipx install 'servonaut[gcp]'     # or: pipx install --force 'servonaut[gcp]'
pip install 'servonaut[gcp]'
```

If the library is missing, **Settings → Google Cloud** shows the command for
your installation. Restart Servonaut afterwards.

## Switching it on

1. Enable the Compute Engine API in each project (Google Cloud console,
   **APIs and services**).
2. Open **Settings → Google Cloud**, switch **Enabled** on and press **Save**.
3. Select the first account and press **Edit** (`e`). Choose how to sign in,
   add its **Project IDs** and press **Save** (`ctrl+s`).
4. Press **Test connection** (`t`). It signs in, counts the servers of each
   project and says whether start, stop and reset are allowed. It can only
   check that when it finds a server in the project.

Use the project **ID** (such as `shop-prod-1234`), not the project's name or
number.

## Signing in

Each account signs in one of two ways.

**This machine's Google login.** Install the Google Cloud CLI and run:

```bash
gcloud auth application-default login
```

Servonaut uses that login and stores nothing of it. If you set
`GOOGLE_APPLICATION_CREDENTIALS`, the login it names is used. Prefer this way:
newer Google Cloud organisations block the creation of service account keys by
default.

**Service account key file.** Choose a key file on this computer. A service
account key or a gcloud login file (`authorized_user`) is accepted. Other kinds,
such as workload identity configurations, work only through this machine's
Google login. The file is read, never copied or changed. Keep it readable by you
only (`chmod 600`). Servonaut always sends the sign-in to Google's own address,
whatever the file says.

The path of a key file is never synced between devices. After you pull a config
on another computer, choose the file in that account's form. Until then the
account does not fall back to the machine's login.

## Permissions

Create one of these custom roles and grant it in each project.

| Role | Permissions |
|------|-------------|
| Read only (list and SSH) | `compute.instances.list`, `compute.instances.get` |
| Power actions | the two above, plus `compute.instances.start`, `compute.instances.stop`, `compute.instances.reset`, `compute.instances.resume`, `compute.zoneOperations.get` |

The predefined `roles/compute.viewer` also covers listing. Avoid
`roles/compute.instanceAdmin.v1` for power actions: it can also create and
delete servers. Starting a server that runs as a service account may also need
`roles/iam.serviceAccountUser` on that account. If Google asks for another
permission, the message names it.

SSH access is separate from these roles. See [SSH](#ssh).

## Several accounts

The first account is the Google Cloud settings themselves. **Add account** (`n`)
adds more, each with its own sign-in, projects, zones and SSH user. A project can
be listed by one account only. The first account cannot be removed; switch
Google Cloud off to stop listing it.

The **Zones** field limits an account to some zones, such as
`europe-west1-b, us-central1-a`. Empty means all zones.

Two servers may have the same name, for example in two projects. The details
beside the server list, the server page and the question before a stop name the
project, and the search box finds servers by project ID. Where a name fits
several servers, use the ID that the message lists with each project and zone.

Server names, `label/name` references and the other rules for accounts are in
[Multiple accounts per provider](multiple-accounts.md).

## SSH

Servonaut connects to the server's public address, or to its private address
when it has none. The port is 22 unless a connection rule or your SSH config
says otherwise.

### User name

The first of these wins:

1. the user name of a matching [connection rule](configuration.md#connection-rules);
2. the account's **SSH user**;
3. **Settings → General → Default username**.

Servonaut does not guess a user name from Google.

### Keys

Choose a key with **Local key…** (`L`) on the server page, or set
**Settings → General → Default SSH key**. Your SSH agent and `~/.ssh/config`
also work. The public key has to be on the server, in one of two ways.

**Metadata keys.** Add the public key to the project's or the server's SSH keys
in the Google Cloud console. The user name is the one written with the key.

**OS Login.** When OS Login is on, keys in metadata are ignored. Add your key to
your OS Login profile and use the profile's user name, which looks like
`alice_example_com`:

```bash
gcloud compute os-login ssh-keys add --key-file="$HOME/.ssh/id_ed25519.pub"
gcloud compute os-login describe-profile   # shows the user name
```

You also need the role `roles/compute.osLogin`, or `roles/compute.osAdminLogin`
for `sudo`. A server that runs as a service account may also require
`roles/iam.serviceAccountUser` on that account.

### Identity-Aware Proxy

To reach a server without a public address through IAP, use `gcloud` as the
`ProxyCommand` of a connection profile. One profile names one server:

```json
{
  "connection_profiles": [
    {
      "name": "web-1-iap",
      "proxy_command": "gcloud compute start-iap-tunnel web-1 %p --listen-on-stdin --project=shop-prod-1234 --zone=europe-west1-b"
    }
  ],
  "connection_rules": [
    {
      "name": "web-1 through IAP",
      "match_conditions": {"tag:gcp-project": "shop-prod-1234", "name_regex": "^web-1$"},
      "profile_name": "web-1-iap"
    }
  ]
}
```

`gcloud` must be installed and signed in; it does not use the account's key file.
IAP also needs the role `roles/iap.tunnelResourceAccessor` and a firewall rule
that allows TCP port 22 from `35.235.240.0/20`.

Every server carries the tag `gcp-project` with its project ID, and the VM's
labels become its other tags. Connection rules and scan rules can match on them.

## Start, stop and reboot

On the server page, press **Start** (`g`), **Stop** (`x`) or **Reboot** (`X`).
Each one asks first.

- **Stop.** If the server has a temporary public IP address, Google Cloud
  releases it and assigns a different one at the next start. A reserved address
  stays. Google refuses to stop a server with a local SSD this way; its message
  is shown.
- **Reboot** is a reset, like a power cycle. The operating system is not shut
  down first, so unsaved data in memory is lost.
- **Start** also resumes a suspended server.

Servonaut waits a few seconds for Google to report a failure, such as no
capacity in the zone. A failure that comes later is not reported: refresh the
list to see the server's state.

AI agents get the same actions as the `server_start`, `server_stop` and
`server_reboot` [MCP tools](mcp-tools.md).

## When something goes wrong

The server list is cached. When the sign-in or a listing fails, the last known
servers stay listed and a notice says why. With nothing cached yet, you see only
the notice. When one project of several cannot be read, the others are listed
and the notice names that project.

| Test connection says | What to do |
|----------------------|------------|
| No Google login was found on this machine | Run `gcloud auth application-default login` |
| The Google login on this machine has expired or was withdrawn | Run the same command again |
| The Google login named by `GOOGLE_APPLICATION_CREDENTIALS` cannot be used | Fix the file it names, or unset the variable |
| Choose the key file of this account on this device | Edit the account and choose the file |
| The key file cannot be read, or is not a valid Google key file | Check the path, the permissions and the file |
| Google refused this key | Check that the key and its service account still exist and are enabled |
| The clock of this computer is wrong | Set the date and time |
| The Compute Engine API is not enabled | Enable it in the console, wait a minute and test again |
| Billing is not enabled | Enable billing for the project |
| This login may not list servers | Grant the permissions above |
| No such project, or this login cannot see it | Check the project ID and the login |
| Start, stop and reset are not allowed for this login | Grant the power role, if you want those actions |
| Google is limiting requests right now | Wait a minute |
| Google Cloud did not answer, or a secure connection could not be set up | Check the network, proxy and certificates |

## Demo mode and bug reports

[Demo mode](demo-mode.md) replaces server names, addresses, user names, project
IDs and custom account labels with stand-ins. The provider name, zones and
machine types stay as they are. Accounts cannot be added or edited while demo
mode is on. Bug reports leave out key file paths and replace project IDs,
account labels and user names.

## Settings in the config file

The `gcp` block of `config.json` is described in the
[Configuration guide](configuration.md#google-cloud).
