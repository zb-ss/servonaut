# Team vault keys on your servers

*Teams plan.* A team vault holds the SSH keys a team's members connect with.
Its owners and admins bind a key from it to each server the team shares, and
every member then connects to that server with that key. Servonaut decrypts
the team's keys on each member's own device so they can connect, so a member
can also reveal and copy an SSH private key (see
[What members can see](#what-members-can-see)). This page explains how a team
key and your own key work together on a server you own, where the login of a
binding comes from, and how to bind many servers at once.

The vault isn't available on Windows yet. Open it with Servonaut on Linux or macOS.

## Your key and the team's key on the same server

A server you share with a team is listed twice in Servonaut: as your own
server (an AWS, OVH or Hetzner instance, or a custom server) and as the
team's shared server. Each can have its own vault key:

- **The team's key** belongs to the team's shared server. Every member of the
  team connects with it, as the login the binding names.
- **Your own key** belongs to your own server. Only you connect with it. It
  can come from your personal vault or from a team vault you administer.

When you connect to your own server, your own key wins. Setting the team's
key on a server you own therefore does not change how *you* connect to it.
After **Use Vault Key → Everyone in team** on a server of your own, Servonaut
checks your own binding: when it uses another key or another login than the
team key you just set, it offers **Also update your own key for this
server**. **Update mine** moves your own binding to the team's key and login,
with the same pinned host keys; **Keep mine** (the default) leaves it as it
is, and the message says which login you keep connecting as.

A server of your own with no key of yours on this computer connects with the
team's key, and says so.

## Where the login comes from

Every binding stores the login SSH uses with its key. Auto-bind and Use Vault
Key take it from, in this order:

1. for a team's shared server, the login the shared server names (set it on
   the **Teams** screen when you share the server);
2. the server's own record, such as a custom server's username;
3. the username of a matching [connection rule](configuration.md#connection-rules);
4. the SSH defaults of the server's OVH account;
5. otherwise only `default_username` from Settings.

Auto-bind shows where each login comes from, in the review and in the CLI
output (`login from connection rule`, `login from default username`, and so
on). A login that is only the default username gets a note: it is right only
when it matches the server's operating system (for example `ubuntu` on
Ubuntu, `ec2-user` on Amazon Linux, `admin` on Debian). Set the right login in
a connection rule, or on the team's shared server, before you bind.

## Which key Auto-bind picks

For each server, Auto-bind picks the vault key:

1. that is the key file set for the server (**Local SSH keys → Add mapping**, the
   key your own SSH connection to it uses), compared by its public-key
   fingerprint, from its `.pub` file or the key itself when it has no
   passphrase, else by the file's name;
2. named like the server's key pair (an AWS instance's key pair name, or a
   custom server's key file);
3. named like the server.

Names compare without case and without a `.pem` or `.key` extension. The
review says which rule matched. When the key file set for a server is not in
the vault, the server falls back to the other rules and the review notes it:
check that the key it shows really logs in, or import the right key first.

## Binding many servers at once

In the app, open **Vault → Auto-bind keys** and choose the team's vault in
the picker. Only the vaults of teams you own or administer are offered, and
only while the team's shared servers are in your server list (they load with
it; opening the team on the **Teams** screen lists them again). When no team
vault is offered, the status line says why for each one.

On the command line:

```bash
servonaut vault auto-bind --team TEAM --fetch-host-keys --dry-run   # review only
servonaut vault auto-bind --team TEAM --fetch-host-keys             # review, then confirm
```

A binding pins the host keys your computer already trusts for the server.
For a server it has never connected to, **Fetch host keys** (`f` in the app,
`--fetch-host-keys` on the command line) connects to it once. It logs in
with your own access to that server, the way `servonaut ssh` does with your
own server's key file or key pair, records the host key in temporary storage
(never in your known_hosts files) and shows its fingerprint. For an AWS
instance whose console output still holds the first-boot host keys, the key
is checked against them; any other fetched key is marked *not verified*:
compare its fingerprint with the server's console or your provider before
you confirm.

A server that already has a team key keeps it: Auto-bind never replaces one.
Change it with **Use Vault Key** on the server instead.

## Servers behind a bastion

A shared server that is reachable only through a bastion needs the bastion
too. Share the bastion with the team and bind a team vault key to it like
any other server. A member then connects through it when their own
connection rule names the bastion: its `bastion_host` is the bastion's
shared hostname (and `ssh_port` its port), and the rule matches the shared
servers behind it. The hop logs in with the bastion's team key and checks its
pinned host keys; see
[A bastion with a Servonaut Vault key](configuration.md#a-bastion-with-a-servonaut-vault-key).

## Letting members use the team vault

A member can use the team's keys once the vault is shared with their vault
identity (a grant). Owners and admins grant access with **Grants** (`g`) on
the Vault screen, or `servonaut vault grants process`. A member who needs
your approval first, for example because their vault identity changed since
your computer last saw it, is shown with their name, role and safety number.
Approve only after they confirm the same safety number over a channel you
trust. Without a terminal, or with `--yes`, nobody is approved: such members
stay pending until you run it again interactively.

## What members can see

Everyone who can read a team vault can open the private part of any SSH key
in it with **Reveal** (`v` on the Vault screen, or
`servonaut vault show ITEM_ID --vault VAULT_ID --reveal`) and keep a copy,
which still works after they leave the team. App keys are withheld: members
cannot reveal them.
Servonaut shows a note about this before you import an SSH key into a team
vault.

When that is not acceptable:

- give each member their own key, from their personal vault, or
- use SSH certificates, where each device makes its own key and access can be
  revoked: `servonaut ca enable --team TEAM` turns them on, `servonaut ca
  certificates --team TEAM` lists the certificates with their serials, and
  `servonaut ca revoke SERIAL --team TEAM` revokes one.

When a member who could reveal a shared key leaves, rotate that key:

    servonaut vault exposures --vault VAULT_ID --rotate-ssh ITEM_ID --team TEAM --server SERVER_ID

Repeat `--server` for each server that accepts the key. Servonaut rotates the
vault's encryption key first when it is due after the member left, then puts
a new key on every listed server, proves it works, and only then removes the
old one, so a separate `servonaut vault rotate --vault VAULT_ID` is not needed
first. Use `servonaut vault rotate` on its own to rotate the vault's
encryption key without replacing a server key.

## Approving a changed vault identity

When an owner or admin resets their vault identity and then rotates the vault
key or grants you access, the team vault may stay closed on your computer
until you approve their new identity. The same applies to an earlier identity
of a member that this computer never approved. Until then:

- If the identity created a vault version or granted your access, the vault
  stays closed here: its secrets and keys cannot be read or used, and Servonaut
  points you to **Process grants** instead. The item list (without names),
  exposures and `servonaut vault verify-member` still work, and so do other
  vaults.
- If it only saved some items, the vault opens and every other item reads
  normally; the items saved with that identity stay unreadable and say so.

Any member can approve, on their own computer: choose **Process grants**
(`g`) on the Vault screen, or run `servonaut vault grants process` in a
terminal. Each identity is shown with its safety number. Approve only after
someone you trust confirms the same number over a channel you trust. Approving
an earlier identity trusts what was made with it (items, vault versions and
grants); it does not change who the member's current identity is. The
`vault.auto_grant` setting does not limit this: it only decides whether an
owner or admin shares vaults automatically.

`--yes`, running without a terminal, and the background checks never approve
anything: the vault is reported as waiting until you approve interactively.

An earlier identity's owner can no longer show you its number, so ask a
teammate whose computer already trusts it to run
`servonaut vault verify-member MEMBER`. It shows the safety number of each
earlier identity that their computer trusts; for one it does not trust, it says
that the number cannot be confirmed from there.

## When only a reported member can still give you access

This is for a team owner who reset their own vault identity, when the only
members who can still open the team vault had their vault identity reported as
lost or compromised. `servonaut vault status` says so and names them. Nobody
there should reset that identity yet: it holds the last copy of the vault key.

1. Make that member an admin of the team.
2. Ask them to approve your new vault identity and give you access. They need
   a device that still works, or their own recovery key.
3. On your computer, run `servonaut vault grants process --vault VAULT_ID` in a
   terminal. You may first be asked to approve your own earlier identity. Then
   compare the reported member's safety number with them over a channel you
   trust, and accept only if it matches. Only the owner can accept it, and
   `--yes` does not.
4. The vault key is changed right after, and only you get the new one. If
   Servonaut still says to change the key, run
   `servonaut vault rotate --vault VAULT_ID --yes`. If it names an item that
   cannot be verified, remove it as it says, then change the key.
5. The other members wait until you let them in again. Run
   `servonaut vault grants process --vault VAULT_ID`: it asks you about each
   of them, with their safety number, also members you had let in before.
   What you confirm on one computer counts on your others.

Items last saved under the reported identity are listed by id. Your computer
cannot tell whether that member saved them, so check them before you use them.
Afterwards the member resets their vault identity, and you give the new one
access.

## Emergency break-glass keys (team SSH CA)

When SSH CA is enabled for a team, vault owners and admins can import one local
OpenSSH private key as an emergency **break-glass** root key restricted by
strict IPv4/IPv6 source CIDRs (on **Vault → Import SSH key**, or `servonaut vault
import ssh ... --break-glass --from-cidr ...`). You confirm the key name and
normalised CIDRs before storing it, and owners or admins can delete it from the
Vault screen once no open exposures remain.
