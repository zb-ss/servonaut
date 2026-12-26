# 1. What a connector is

A connector lets Servonaut work with the servers of one hosting provider.
This page takes you from nothing to a connector that runs and passes its
tests. That part takes a few minutes. The rest of the page says what a
connector is, what it gets from Servonaut and what it can't do.

The pages of this guide:

1. What a connector is (this page)
2. [Write a connector](2-write-a-connector.md)
3. [Test a connector](3-test-a-connector.md)
4. [Submit a connector](4-submit-a-connector.md)
5. [What is checked, and what is not](5-what-is-checked.md)
6. [Updates and versions](6-updates-and-versions.md)
7. [Publish under your own name](7-publish-under-your-own-name.md)

## Make a working connector in five commands

You need Servonaut, Python 3.11 or newer and a terminal. You don't need an
account at any provider.

The first command makes a project. `acme-cloud` is the name of the connector;
use your provider's name. `--yes` takes the default answer to every question.

```
$ servonaut connector new acme-cloud --yes
Made servonaut-acme-cloud. AGENTS.md in it says how to build the connector.
Next:
  cd servonaut-acme-cloud
  python3 -m venv .venv
  .venv/bin/python -m pip install -e '.[test]'
  servonaut connector test .
```

Type the commands it printed. On Windows it prints the Windows forms.

```
$ cd servonaut-acme-cloud
$ python3 -m venv .venv
$ .venv/bin/python -m pip install -e '.[test]'
$ servonaut connector test .
passed   package.layout
passed   package.manifest
...
passed   process.ends
46 passed, 0 failed, 1 warning, 2 skipped
```

The third command downloads `pytest` and the helper package
`servonaut-connector`. The command that made the project downloads nothing
and installs nothing. The last command takes about a minute.

The one warning is expected: the project still names a made-up provider. The
check `package.placeholders` passes when the connector is yours.

## What you have now

You have a complete connector for a provider that does not exist. Its API
address ends in `.test`. The project also holds a **stand-in**: a small
program that answers like that provider's API, on your own computer. The
tests run the connector against the stand-in, so they need no account and no
network.

Your work is to change both, in small steps, from the made-up provider to the
real one. The tests pass after each step.
[Write a connector](2-write-a-connector.md) is the next page.

## What Servonaut does with a connector

- It **lists** the servers of each account the user has saved for the
  connector. They appear beside the servers of the providers that are built
  in. With an address, the user connects to them over SSH, transfers files
  and reads logs.
- It reads the **state** of one server.
- It **starts**, **stops** and **reboots** a server, when the connector says
  it can.
- It offers the connector's **extra tools** to AI agents, if it has any.

## What a connector is, technically

A connector is a Python package that runs as a local MCP server. MCP (Model
Context Protocol) is a protocol in which a program offers named tools to a
client. The client here is Servonaut. The two talk over the connector's
standard input and standard output.

Servonaut starts one process per account, with the Python of the connector's
own environment:

```
<python> -I -X utf8 -u -B -m <module>
```

It starts the process when it first needs it. It stops a process that was
not used for five minutes, and starts it again later.

You don't write any MCP code. The helper package `servonaut-connector` does
that part. You write a few plain Python functions.

## What a connector gets, and what it does not

A connector gets from Servonaut:

- the settings the user entered for it, as environment variables, and nothing
  from the user's other accounts;
- a folder of its own for each account: `HOME` and the temporary folder point
  into it, and the process starts there;
- the user's proxy and certificate settings (a proxy address with a user name
  or password only when the user allows it for the account);
- a fixed `PATH` and the language settings. No other variable of the user's
  environment is passed on.

**A connector runs as the user, with the user's rights.** Servonaut does not
separate it from the user's other files and programs. It can read and change
the files the user can, including SSH keys and Servonaut's own files. It can
use the network and talk to other programs. The clean environment and the
private folder keep things tidy. They are no sandbox.

Two more things Servonaut does not do:

- It does not limit which addresses a connector contacts. The `hosts` in
  `connector.toml` are what the connector says it uses.
- It does not check the servers a connector lists. A connector decides the
  address and the user name that Servonaut connects to.

So a user has to trust the author. Write a connector that deserves it.

## What a connector can't do

Version 1 of the contract has these capabilities, and no others:

| Capability | Meaning |
|---|---|
| `list` | List the servers. Every connector has it. |
| `state` | Read one server's state. |
| `power.start`, `power.stop`, `power.reboot` | One capability for each action. |
| `tools` | Extra tools for AI agents. |

Servonaut does not create or delete servers through a connector, and shows no
billing.

## Who can use your connector today

Publishing in a marketplace is not open yet. Today a person adds a connector
from a folder on their computer. Servonaut shows such a copy with the mark
`(unreviewed)` after its title. See
[Submit a connector](4-submit-a-connector.md).

## Reference: the contract

Read this part only if you write a connector without the helper, or want to
know what the helper sends. The number of this contract is `1`.

### The four tools

| Tool | Arguments | Answer |
|---|---|---|
| `servonaut_describe` | none | `{"contract": 1, "family": "acme-cloud", "version": "0.1.0", "capabilities": ["list", "state"]}` |
| `servonaut_list_servers` | `cursor` (optional) | `{"servers": [...], "complete": true, "problems": [...], "next_cursor": "..."}` |
| `servonaut_server_state` | `id` | `{"state": "running"}` |
| `servonaut_power` | `id`, `action`: `start`, `stop` or `reboot` | `{"accepted": true}` |

Every connector offers the first two. It offers the third with `state` and
the fourth with any `power.` capability.

An answer is the tool result's structured content. No tool declares an output
schema. `servonaut_describe` answers at once: do slow work, such as signing
in, on the first call that needs it.

`complete` is `true` or `false` on every page of a listing. `false` means
that some servers could not be listed. Servonaut then shows the servers but
does not save them, so it forgets no server that is only hidden by a fault.
A problem is `{"scope": "north", "code": "provider_unavailable", "message":
"..."}`. `next_cursor` is there when more servers follow, and is new on every
page.

A failure is a normal tool result with `isError` and this content:

```json
{"error": {"code": "rate_limited", "message": "The provider's request limit is reached.", "retry_after_seconds": 60}}
```

The codes: `auth_failed`, `permission_denied`, `rate_limited`, `not_found`,
`conflict`, `invalid_settings`, `unsupported`, `provider_unavailable`,
`internal`.

### One server

| Field | Rule |
|---|---|
| `id` | Required. Text, at most 512 characters, no control character. The provider's permanent id. |
| `name` | Required. Text; cut at 255 characters. |
| `state` | Required. `running`, `stopped`, `pending`, `shutting-down`, `terminated` or `unknown`. |
| `type`, `region` | Text; cut at 128 characters. |
| `public_ip`, `private_ip` | An IPv4 or IPv6 address, without a zone id. |
| `hostname` | A host name, at most 253 characters. |
| `ssh_username` | A letter or `_`, then letters, digits, `_`, `.` or `-`; at most 64 characters. |
| `ssh_port` | A whole number from 1 to 65535. |
| `tags` | Text to text. At most 100 tags; a key up to 512 and a value up to 1024 characters. A tag beyond that is dropped. |

What the states mean:

| State | The server |
|---|---|
| `running` | Is on |
| `stopped` | Is off and can be started |
| `pending` | Is starting, rebooting or being created |
| `shutting-down` | Is going down |
| `terminated` | Is destroyed and does not come back |
| `unknown` | Can't be told |

For a temporary state without a direction, such as "maintenance", "migrating"
or "locked", what the user can do with the server decides: `running` when the
documentation says it runs, `stopped` when it says it is off, else `unknown`.
Such a state is not `pending`.

The SSH user of a server is the one of the user's own connection rule when one
matches, else `ssh_username`, else the one in Servonaut's settings (Settings →
General, `ec2-user` as shipped). A connector can't change the user's choices.
Send `ssh_username` when the provider's images have one known user.

Servonaut leaves out the whole server, and reports it, when `id`, `name` or
`state` is missing, when a value is not of its field's type, or when `id`, an
address, `hostname`, `ssh_username` or `ssh_port` breaks its rule. It keeps the
server when a text is only too long or a state word is new to it: `name`,
`type` and `region` are cut, an unknown `state` becomes `unknown` and a tag
beyond the limits is dropped.

The helper package checks before that and is kinder: an address, host name,
port or user name that doesn't fit is left out, and the server stays. Only a
server whose `id` can't be used is left out. A `state` that is not one of the
six, or a value of the wrong type, is an error of the whole listing.

Servonaut makes its own id of a server from the connector's name and `id`. An
`id` with characters other than letters, digits, `.`, `_` and `-` is replaced
there by a hash.

### Limits

These are the defaults. A user can change some in their configuration, within
fixed bounds. `servonaut connector test` always uses the defaults.

| What | Limit |
|---|---|
| Servers in one answer | 500 |
| Length of a cursor | 1024 characters |
| Pages, servers, size and problems of one listing | 100 pages, 20,000 servers, 32 MiB, 50 problems |
| Size of one message | 8 MiB |
| Time to start and describe itself | 20 seconds; above 5 seconds is a warning |
| Time for a state read, a whole listing, a power action, an extra tool | 20, 60, 30 and 60 seconds |
| Messages that are not answers | 600 a minute |
| Lines on standard output that are not MCP | 50 |
| Extra tools | 64 |
| Longest `retry_after_seconds` that is used | 3600 |

A connector that goes over a limit of messages or output is stopped.
