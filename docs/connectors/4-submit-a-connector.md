# 4. Submit a connector

Publishing in a marketplace is not open yet. Today there is nothing to submit
a connector to, and this page promises no date.

This page says what exists today: how you and other people add a connector
to Servonaut from a folder, and how to get a connector ready to be shared.

## Get a connector ready

Your project's `AGENTS.md` ends with the list "Done means all of this". A
connector is ready when every point of it is true. Before other people use
it, also:

- Set `source` in `connector.toml` to the address of your source code. The
  check `package.placeholders` warns until you do.
- Say in the README which rights the credential needs, where a user creates
  it, and what "stop" does at this provider.
- Look through the project once more for anything real. Do not put a
  credential, or any real address, account number or server name (example
  addresses are `10.0.0.x`, `2001:db8::x` and netmasks), into code,
  tests, fixtures or the evidence file.
- If no real account was used for a test, the README says "not yet tested
  with a real account".

## Build the wheel and the lock file

```
servonaut connector build .
```

This packs your package into `dist/<name>.whl` and prints the text of a
submission file with two hashes: one of the wheel and one of
`requirements.lock`. It packs the files itself, in one fixed way. No build tool
runs, nothing of your project is executed and nothing is downloaded, so the
same files give the same hashes on every computer.

The wheel holds the package folder, the licence files of the project folder
and the lock file's pins. It does not hold your tests or your README.

`requirements.lock` pins every dependency, with hashes. Without dependencies
it is empty, and the command writes it. With dependencies you make it, with
[uv](https://docs.astral.sh/uv/), and commit it:

```
uv pip compile pyproject.toml --universal --generate-hashes --no-annotate --no-header -o requirements.lock
```

A lock pins packages of PyPI only. A project that takes a dependency from a
folder or an address, as `connector new --helper` makes it, can't be built.
Make the lock again after you change the dependencies.

Commit with the line ends your files have here. If Git changes them on the
way, the packed bytes and so the hash differ.

The submission text leaves `commit` empty for you to fill in. Publishing is
not open yet, so there is nowhere to send it today.

## Add a connector from a folder

This is how anybody uses a connector today: you, to try your own, or another
person, with a copy of your source code. The connector needs an environment
of its own in its folder. It never runs in the Python of Servonaut.

```
cd servonaut-acme-cloud
python3 -m venv .venv
.venv/bin/python -m pip install -e .
servonaut connector run . --keep
```

The last command needs a terminal. It asks for the secret settings, starts
the connector once and prints what it found: the hosts the connector says it
contacts, what it can do and the servers it listed. A setting that is not a
secret is given as `--set KEY=VALUE`. `--label` names the account; the
default is the connector's name.

If the connector did not work, it is not added. If it works, Servonaut shows
this text and asks for the connector's name:

```
This connector is a program written by someone else. Servonaut has not reviewed this copy.

What it gets from Servonaut:
  - the settings you enter for it, and nothing from your other accounts
  - a folder of its own for its files
  - your proxy and certificate settings (a proxy address with a user name or password only
    when the saved account allows it)

What Servonaut does not do:
  - It does not separate the connector from your other files and programs. It runs as you,
    like any program you start. It can read and change the files you can, including your
    SSH keys and Servonaut's own files, use your network, and talk to programs you run.
  - It does not limit which addresses the connector contacts. The addresses it names are
    what it says it uses.
  - It does not check the servers the connector lists. A connector decides the address and
    the user name that Servonaut connects to. Keep host key checking on.

Continue only if you trust the author and the source.
Type the connector's name (acme-cloud) to continue:
```

After the name it prints `Added Acme Cloud (unreviewed).` Servonaut shows
the mark `(unreviewed)` after the title. What it means is on
[page 5](5-what-is-checked.md#what-unreviewed-means).

Tell the people who use your connector to read your source code first, or to
have someone read it for them. Nothing else stands between your code and
their files.

## See and remove the added connectors

```
servonaut connector list
servonaut connector remove acme-cloud
```

`list` shows each connector with its version, the folder it runs from, its
accounts and any problem. An account that can be used is `ready`. `--json`
prints the same as JSON.

`remove` takes out the connector, its accounts, their cached servers and
their private folders, after you typed its name. `--yes` skips the question.
`--keep-settings` removes the connector only and keeps the accounts. The
project folder is never touched.

## When Servonaut does not use your repaired connector

- **You changed `connector.toml`.** Servonaut runs only the manifest that was
  added. It says that the connector has changed since it was added. Run
  `servonaut connector run <folder> --keep` again. With `--account NAME` it
  goes on with a saved account; without it you enter the settings again.
- **You changed code only.** A process that is running keeps the old code.
  Servonaut stops a process that was idle for five minutes. To be sure,
  close Servonaut and start it again.
- **It failed several times.** After three failures in five minutes,
  Servonaut waits ten minutes before it starts the connector again. Closing
  Servonaut and starting it again ends the wait.
- **You moved the folder.** Servonaut remembers the folder and its Python.
  Run `servonaut connector run <folder> --keep` again.

## What is not there yet

- A marketplace. Servonaut has `connector search` and `connector install` for
  it, and they say that it is not open yet.
- A way to send a submission, and a review of it.
- A way to prove a publisher name. See
  [Publish under your own name](7-publish-under-your-own-name.md).

This guide describes only what exists.
