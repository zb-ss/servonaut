# 6. Updates and versions

This page says how to number a new version of your connector, what its users
have to do to get it, and what must stay the same between versions.

Updates through a marketplace do not exist yet. Today a user updates the
folder and adds the connector again.

## Version numbers

A version is three numbers with dots between: `N.N.N`, for example `1.4.0`.
A number has no leading zero and at most six digits. Nothing else is
accepted: no `v1.4.0`, no `1.4`, no `1.4.0rc1`, no `1.4.0-beta`.

The version stands in two files. Change both:

```toml
# src/servonaut_acme_cloud/connector.toml
version = "1.4.0"
```

```toml
# pyproject.toml
[project]
version = "1.4.0"
```

The connector tells Servonaut the version from `connector.toml`. The check
`start.describe` fails when a connector says another version than its
manifest. The check `package.version` fails when `pyproject.toml` says another
one. It is skipped when `pyproject.toml` takes the version from elsewhere.

## What a user does to get your update

```
cd servonaut-acme-cloud
git pull
.venv/bin/python -m pip install -e .
servonaut connector run . --keep --account acme-cloud
```

A new version changes `connector.toml`, so Servonaut does not use the
connector again until the user has run the last command. The reason is on
[page 4](4-submit-a-connector.md#when-servonaut-does-not-use-your-repaired-connector). It starts the new version once, prints what
it found and asks for the connector's name. `--account` goes on with the
saved account, so no secret is typed again.

Tell your users to run `pip install` again when you changed the dependencies
in `pyproject.toml`.

## What a user sees of a change

Servonaut does not compare a new version with the one before it. It shows
what the new version is, not what changed:

- `servonaut connector run <folder>` prints the hosts the connector says it
  contacts and what it can do.
- A new setting with `required = true` makes every saved account unusable
  until the user has entered a value.

So say in your README or in a changelog what a version adds: a host, a
setting, a capability, a tool, a dependency. A user who reads your source
code before the first use should not have to read all of it again.

## What must not change

- **The id of a server.** Keys, notes and memory of a server are stored
  under its id. If a new version gives the same server another id, its user
  loses them. The check `list.ids-stable` looks at one version only. It can't
  compare two versions.
- **The connector's name** (`family`). Accounts are saved under it. A
  connector with another name is another connector.
- **The keys of settings.** A saved account holds its values by key. A
  renamed key is an empty setting.

Changing the publisher is a special case: see
[page 7](7-publish-under-your-own-name.md#take-over-a-connector-of-your-service).

## Try a version before you give it to others

There is no separate channel for test versions, and no version form for
them. Use a second copy of the folder, on a branch, and try it with
`servonaut connector run .` without `--keep`. That saves nothing and leaves
the added connector as it is.

## The helper package

`pyproject.toml` of a new project asks for `servonaut-connector>=1.0,<2`.
An environment keeps the version of the helper that was installed into it.
A user gets a newer helper with
`.venv/bin/python -m pip install -U servonaut-connector`.

If your connector needs something a newer helper brought, raise the lower
bound in `pyproject.toml` and give that change a new version of its own.

## The contract number

`contract = 1` in `connector.toml` names the contract the connector was
written for. Servonaut uses a connector only when this number is the one it
speaks. For any other number it says that the connector needs a newer
version of Servonaut.

## The checks change too

`servonaut connector test . --json` prints `"suite"`, the number of the set
of checks. It rises when a check is added or made stricter. A connector that
passed can then fail without any change of its own.

Run the test again after you update Servonaut. The CI file of a new project
installs the current Servonaut in every run, so it shows such a failure on
your next push.
