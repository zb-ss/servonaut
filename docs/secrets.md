# Secrets management *(Solo+)*

Servonaut can keep SSH keys and other named secrets behind a pluggable
provider. Once it is set up, SSH key lookup checks your provider on every
connect, so you keep choosing *SSH* in the TUI and it works. The commands below
are one-time setup. Free accounts keep the plain `~/.ssh` flow with no change.

## Providers

- **Local**: keys live in `~/.servonaut/secrets.json` (mode `0600`, atomic
  writes, the same trust model as `auth.json`). It is available on Solo and
  Teams plans.
- **Bitwarden Secrets Manager (`bws`)**: keys live in a Bitwarden project. You
  can set up your own project, and a team admin can set one up for the team.
  Servonaut reads and writes through the local `bws` binary with your own access
  token. The token never leaves your machine; servonaut.dev stores only the
  project ID and the name of the environment variable that holds the token.

When more than one source applies, the order is the team's provider, then your
personal one, then the local store.

## Set up Bitwarden for yourself

```bash
# 1. Install the bws CLI (one-time)
servonaut secrets install bws         # macOS: brew. Linux: cargo.
# Windows and other systems: prints the upstream install URL.

# 2. Create an access token (https://bitwarden.com/help/personal-access-tokens/)
#    and export it
export BWS_ACCESS_TOKEN=<your-token>

# 3. Pick a project, test the connection and save it as your personal store
servonaut secrets setup

# 4. Check where your secrets are kept (--json for scripts)
servonaut secrets status
```

`servonaut secrets setup` lists the visible projects by name, tests the
connection before saving anything, and stores only the project ID and the
token's variable name. Use `--token-env NAME` if the token is in another
variable, and `--project-id` to skip the picker.

To store a key, use `bws secret create "<name>" "$(cat ~/.ssh/<key>)" --project-id <project-id>`.

For a team, the admin configures the Bitwarden project at
`https://servonaut.dev/account/teams/<slug>/secrets`, and members use their own
`bws` access token.

## Key lookup order

On every SSH connect, Servonaut resolves the key in this order:

1. The active provider, looked up by key name.
2. `~/.ssh` discovery (exact name, `.pem`, fuzzy match).
3. The path stored in `config.json` under `instance_keys[<id>]`, or
   `default_key`.

Keys from a provider are written to `~/.servonaut/keys/<name>` with mode `0600`.

## Related

- [Bitwarden SSH keys](https://github.com/zb-ss/servonaut/blob/master/docs/bitwarden-ssh.md):
  pick a key from your Bitwarden vault for a server.
- [Database credential vault](https://github.com/zb-ss/servonaut/blob/master/docs/db-credential-vault.md):
  store database passwords in the same secret store.
