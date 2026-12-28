# Troubleshooting

## AWS Credentials

Ensure your AWS credentials are correctly configured:

```bash
aws configure
aws sts get-caller-identity
```

Verify permissions for `ec2:DescribeInstances` and `ec2:DescribeRegions`.

## OVH Actions Report Missing Permissions

A successful connection test confirms that the credential can read your account;
individual operations can require additional permissions. Existing consumer keys
keep the permissions granted when they were created, even after upgrading
Servonaut.

If an operation reports a permission error, open **Settings → OVHcloud → Setup OVHcloud**, request
a new consumer key, and review and approve its permissions on OVH's validation
page before saving it. Keep the previous key until the replacement is working.

OVH Object Storage uses a separate S3 access key and secret, configured in
Settings. Replacing the OVH API consumer key does not replace those S3 credentials.

## Google Cloud Servers Are Missing

Open **Settings → Google Cloud**, select the account and press **Test
connection**. It names what is wrong for each project: the sign-in, a disabled
API, a missing permission or a wrong project ID. See
[When something goes wrong](google-cloud.md#when-something-goes-wrong).

## Object Storage Shows No Buckets

OVH and Hetzner list buckets per region: each regional endpoint only answers
with the buckets that live in its region.

- **OVH** — with no endpoint URL configured, Servonaut asks every OVH region
  and shows each bucket's region in a Region column. The status line names any
  region that could not be searched. Some regions may refuse your keys (for
  example, the Asia-Pacific regions can refuse keys used in Europe); the other
  regions are still listed. An endpoint
  URL set by hand is the only one asked, so leave it empty unless you need a
  specific endpoint.
- **Hetzner** — only the configured region is asked. If your buckets live in
  another location, change the region in Settings.

An empty list states where it looked. If no region has your buckets, check
that the S3 keys belong to the project that owns them.

## SSH Connection Fails

When SSH fails, the terminal window **stays open** showing the error and exit code. Common causes:

1. **Wrong key** — Check `instance_keys` in config, or set `default_key`
2. **Wrong username** — Default is `ec2-user`; Ubuntu AMIs use `ubuntu`, Amazon Linux uses `ec2-user`
3. **No key configured** — Without a key or SSH agent key, SSH falls back to password auth (which EC2 doesn't support)
4. **Security group** — Ensure port 22 is open from your IP

Check the log for the exact SSH command:

```bash
grep "SSH command" ~/.servonaut/logs/servonaut.log
```

## SSH Host Key Has Changed

Servonaut records each server's SSH host key the first time it connects
(trust on first use) and refuses a later connection that presents a
different key. The message names the host and the command that removes the
old key, for example:

```text
SSH host key for web-1.example.com has changed, so the connection was refused.
The server may have been rebuilt or re-keyed, or the connection may be
intercepted. Once you have confirmed the new key is genuine, remove the old one
and reconnect: ssh-keygen -R web-1.example.com -f ~/.servonaut/known_hosts
```

1. **Confirm the new key first** — compare the server's key fingerprint
   with the one shown in your provider's console, or ask whoever rebuilt the
   server. An unexpected change can mean the connection is being
   intercepted.
2. **Run the command from the message** — copy it exactly: cloud instances
   are recorded under a name such as `aws:us-east-1:i-0abc…` rather than
   their address, and the command names the right known_hosts file (yours or
   Servonaut's).
3. **Reconnect** — the new key is recorded on the next connection.

See [SSH host-key verification](configuration.md#ssh-host-key-verification)
for the `ssh.host_key_checking` setting and where keys are stored.

## Bastion Connection Hangs

If the terminal opens but SSH hangs:

1. **No connection profile** — Check that `connection_profiles` and `connection_rules` are set in `~/.servonaut/config.json`
2. **Wrong bastion host** — Verify reachability: `ssh -i key.pem user@bastion-host`
3. **Wrong bastion key** — If the bastion uses a different key, set `bastion_key` in the profile
4. **Private IP unreachable** — The bastion must be able to reach the target's private IP

Console also warns if a connection rule matches but the referenced profile doesn't exist.

## SSH Agent Not Running

If you see "Could not open a connection to your authentication agent":

```bash
eval $(ssh-agent -s)
ssh-add ~/.ssh/your-key.pem
```

## Key Permissions

SSH keys require strict permissions (600 or 400). The tool will warn and offer to fix permissions automatically.

```bash
chmod 600 ~/.ssh/your-key.pem
```

## Too Many Authentication Failures

Servonaut automatically uses `IdentitiesOnly=yes` when specifying a key with `-i`, which prevents the SSH client from trying every key in the agent. If you still hit this:

```bash
ssh-add -D  # Remove all keys from agent
```

## SSH Key Auto-Discovery

Auto-discovery searches `~/.ssh/` using multiple patterns:

- Exact match on AWS key pair name (e.g., `mykey`)
- Key name with `.pem` extension (e.g., `mykey.pem`)
- Common prefixes (e.g., `id_rsa_mykey`, `aws_mykey`)
- Fuzzy matching on filename stems

If keys are stored elsewhere, provide the full path manually via Settings or the key management screen.

## Console Issues

Console runs each command as its own SSH run with `bash -ic` for shell initialization (so tools installed via nvm, rbenv, pyenv are available), in the tab's working folder.

**Full-screen programs** — Programs like `vim`, `htop`, `tmux`, `nano` and `pm2 monit` need a real terminal and are not run in Console. Use SSH connect (press `S`) instead.

**Ctrl+C behavior** — Pressing Ctrl+C stops the running command or stream of the current tab without leaving Console. Press Escape to leave the command input, then again to go back.

**No colours** — Console shows colours only when the setting is on (Settings → Console logs → **Show colours from the server**) and the program sends them. Many tools print colours only to a terminal; look for a force-colour flag such as `--color=always`.

**Colours are hard to read on a light theme** — The 16 basic colours follow the theme. 256-colour and RGB colours are shown as the program sent them; turn colours off in Settings for such output.

**Commands that never end** — Use Ctrl+T to run the typed command in its own tab, or follow a log with `L`. Closing the tab (Ctrl+W) stops the remote process.

## Files Issues

Files connects via SSH to list directory contents. If the server pane fails:

1. **Connection issues** — Same as SSH troubleshooting above
2. **Permissions** — The SSH user must have read access to the directories
3. **Key auto-discovery** — If no key is configured, Files attempts auto-discovery from the instance's `key_name`

**Copying between two servers** — A copy or move from one server to another is streamed through this computer with `tar`. Both servers need `tar`, and the receiving server also needs `find`. Ordinary file modes are kept; setuid and setgid bits are dropped on arrival. File owners, ACLs and extended attributes are not carried over.

- `<server>: tar is not installed` — install `tar` on that server.
- `<server>: find is not installed` — install `find` (the `findutils` package) on the receiving server.
- `The entry is a link; copy the file or folder it points to instead` — a link selected on its own is refused; copy what it points to.
- `the copy holds a device file, which is not accepted` — a folder holding a device file is refused, and nothing is put in place.
- `A link with this name already exists; remove it first` — a link in the target folder is never overwritten; remove it there and copy again. Nothing was changed, and a move keeps its source.
- `The source and the target are the same folder` — the two servers reach the same storage (one host saved twice, or a shared mount), so the target folder is the source's own folder. Nothing was copied or deleted; pick another target folder.
- `The target folder is inside the source folder` — the two servers reach the same storage and the target folder lies inside the folder being copied or moved. Nothing was streamed, copied or deleted; pick a target folder outside the source.
- `could not check whether the target folder is inside the source folder` — the check on the source server failed (for example a subfolder it may not read). The item is refused and nothing is changed; fix the permission or the connection and try again.
- `A link inside the target folder has the same name as an incoming entry; remove it first` — merging into an existing folder never writes through a link. Remove or rename that link on the target and copy again. Nothing was changed, and a move keeps its source.
- `Only N of M entries arrived (a socket or other special file cannot be copied); the originals are kept` — a move of a folder is only finished when every entry arrived. Sockets and similar special files cannot be copied; remove them from the source, or copy instead of move.
- `could not check the copy for device files` — `find` failed on the receiving server; nothing is put in place.
- `<server>: a file changed while it was being copied; try again when it is not being written` — the item failed because a file was written during the copy. A move keeps its source.
- A failure names the server that failed, for example `web-1: No space left on device` or `db-1: Permission denied`. Open Details to see that server's own error.
- A copy of a large amount of data that times out: raise `mcp.transfer_timeout_seconds`.
- A `.servonaut-partial-…` folder in the target folder is where a copy is received. It is removed when the copy ends or is cancelled; one can stay behind if this computer lost power or network mid-copy, and you can delete it. When a failure could not remove it, the item's Details name the folder, the target folder and the server.

Files keeps one shared SSH connection per open server. On Windows, which cannot share connections, Files opens one connection per action, so listing and transfers can start more slowly.

## The Install Script Stops

The install scripts install Servonaut from PyPI with pipx. When that fails,
they show pipx's error and stop without installing anything else: they never
fall back to unreleased code.

If `install.sh` was replacing the macOS desktop app's command, it attempts to
restore the original `~/.local/bin/servonaut` link when installation fails.
It leaves a command another installer has created there in place. A successful
restore prints `Installation failed; the desktop app's servonaut command was restored`.
Fix the pipx error before retrying; the takeover notice is printed only after
an installation succeeds.

Common causes:

1. **PyPI is unreachable** — pip needs `https://pypi.org` and
   `https://files.pythonhosted.org`. Behind a proxy, set `HTTPS_PROXY` before
   running the script. After a temporary network problem, run the script
   again.
2. **pipx uses a Python older than 3.10** — pip then finds no matching
   version of Servonaut. Name a newer Python:
   `pipx install --python python3.12 servonaut`.
3. **pipx itself is broken** — for example after an operating system upgrade
   removed the Python it was installed with. Reinstall pipx, then run
   `pipx reinstall-all` to rebuild the applications it manages.

Once the problem is fixed, run the script again, or install directly:

```bash
pipx install servonaut
```

## An Update Is Pending or servonaut.dev Requires a Newer Version

Check **Settings → Updates** for the offered version, postponement, or
manual pin. If a hosted feature requires a newer client, use the update
instructions for your installation. [Updating Servonaut](updates.md)

## Installed a Release Candidate by Mistake

A version such as `2.28.0rc1` is a release candidate, a preview of the next
release. To go back to the newest stable release, keeping your
configuration:

```bash
pipx install --force servonaut           # pipx, including the install scripts
pip install --force-reinstall servonaut  # pip
```

If you installed with extras, name them again, for example
`pipx install --force 'servonaut[all]'`.

A candidate installed with `pipx install --pip-args=--pre` makes pipx
remember `--pre`, so `pipx upgrade-all` and `pipx reinstall` keep choosing
pre-releases; the `--force` install above clears that. On Windows, if the
installer keeps installing candidates, `SERVONAUT_PRE` is still set in that
PowerShell window: run `Remove-Item Env:SERVONAUT_PRE` or open a new window.

See [Release candidates](release-candidates.md) for how candidates and their
updates work.

## I Lost Every Device and My Recovery Key

Nobody can open your personal vault then, including Servonaut. You can start
over with an empty one.

1. Sign in with `servonaut login`.
2. Reset your vault identity:
   `servonaut vault reset-identity --reason lost_all_devices`. Read what it
   says you would lose, especially team vaults only you can open.
3. Follow `servonaut vault status`: confirm the new identity, then run
   `servonaut vault start-over`. Add `--dry-run` first to see what it removes.
4. Import your SSH keys again, and remove the old public keys from
   `authorized_keys` on your servers.

In the app, the Vault screen offers **I lost every device** for step 2 and, in
its vault list, **Start over** (`N`) for step 3.

If you still have a recovery key that starts with `SVRK1-`, do not reset: run
`servonaut vault recover`. See
[Starting over](cli-reference.md#starting-over-with-an-empty-personal-vault).

## MCP Client Cannot Connect

If your AI agent reports that the `servonaut` MCP server failed to connect,
or shows only "connection closed", start the server by hand:

```bash
servonaut --mcp < /dev/null
```

`MCP SDK not installed` or `MCP SDK 2.x is not supported` means the
environment lacks an MCP SDK that Servonaut can use, for example after
`pipx inject servonaut mcp` added the newest one. Servonaut installs a
supported SDK itself, so reinstall it, naming any other extras you use:

```bash
pipx install --force servonaut          # or 'servonaut[all]'
pip install 'mcp>=1.30.0,<2'            # pip
```

`pipx install` does nothing when Servonaut is already installed, so keep
`--force`.

Then restart the agent, or reconnect its MCP servers, so it starts the
server again. Other start-up errors are written to the log described below.

With startup path repair enabled (the default), start the macOS app once to create
`~/.local/bin/servonaut` while that path is unused. An existing command from
another installation is kept. Run `~/.local/bin/servonaut --mcp-repair` to see
which agents still need a fix. If `~/.local/bin` is not on your `PATH`, keep
using the full path or add that directory to `PATH`.
If pipx later reports `File exists at ~/.local/bin/servonaut` and leaves the
app's link in place, install with `pipx install --force servonaut`.

## A Command-Line Tool Is Not Found in the macOS App

An app opened from the Dock does not get the `PATH` of your terminal, so a
Homebrew-installed tool such as `bw` can look missing. The macOS desktop app
(and an MCP server started by a desktop client) reads your login shell's
`PATH` at startup and also looks in `/opt/homebrew/bin`, `/opt/homebrew/sbin`,
`/usr/local/bin` and `~/.local/bin`, so these tools are found.

Restart the app after you change your shell's `PATH`.

`SERVONAUT_LOGIN_PATH_TIMEOUT_SECONDS` (default `3`) bounds the shell start-up
probe. Raise it if your shell start-up files are very slow; set it to `0` to
turn the probe off.

## Logging

Logs are always written to `~/.servonaut/logs/servonaut.log` and include:

- SSH commands executed
- Terminal emulator detection
- Connection profile resolution
- Cache hit/miss/refresh status
- Error details with stack traces

For verbose stderr output during development:

```bash
servonaut --debug
```
