# 2. Write a connector

At the end of this page you have a connector for your provider that passes
its tests against a stand-in. How long it takes depends on the provider's
API and on how good its documentation is.

You need Servonaut, Python 3.11 or newer and the provider's API
documentation. An account at the provider is useful for the last test, but
not needed.

## Start the project: `servonaut connector new <name>`

```
servonaut connector new acme-cloud
```

The name is lower-case letters and digits, with single dashes between, at
most 32 characters. Names that Servonaut uses itself are reserved, for
example `aws`, `server` and `list`, and so is each of them followed by a
dash. The command tells you at once when a name can't be used.

It then asks six questions. Press Enter to take the answer in brackets. Each
question is also an option, so a script or an agent can answer without a
terminal.

| Option | Question | Default |
|---|---|---|
| `--title` | Title the user sees | the name with capital letters: `Acme Cloud` |
| `--publisher` | Publisher name | `community` |
| `--auth` | How the API signs in: `bearer` (a token), `header`, `basic` or `signed` | `bearer` |
| `--address` | API address: `fixed`, or `own` (each user enters theirs) | `fixed` |
| `--power` | Start, stop and reboot servers: `yes` or `no` | `yes` |
| `--license` | Licence | `MIT` |

More options: `--source` is the https address of your source code, for
`connector.toml`. `--yes` takes every default. `--folder` names the folder; the
default is `./servonaut-<name>`, and a folder that is not empty is refused.
`--helper` takes the helper package from a folder or an address instead of
PyPI. Use it when `pip` can't find `servonaut-connector`. It writes that path
or address into `pyproject.toml`: before you publish, put the version range of
PyPI back and remove `[tool.hatch.metadata]`. `connector test` warns about it
and `connector build` refuses it.

The command writes files and nothing else. It makes no environment, installs
nothing and uses no network. It ends with code 2 when it made nothing.

## The files of a project

```
servonaut-acme-cloud/
  AGENTS.md                 how to build the connector, for you or an AI agent
  CLAUDE.md                 one line that points to AGENTS.md
  README.md                 for the people who will use your connector
  LICENSE, .gitignore
  pyproject.toml            the Python package
  docs/evidence.md          where the provider's documentation says each thing
  src/servonaut_acme_cloud/
    __init__.py             the connector: the file you edit
    __main__.py             three lines, never edited
    connector.toml          the manifest: what the connector is and needs
  tests/
    fake_api.py             the stand-in for the provider's API
    fixtures/*.json         example answers of the API
    test_connector.py       tests for pytest
  .github/workflows/test.yml   runs both tests on GitHub
```

## The order of work, and the one rule

`AGENTS.md` in your project says how to work, step by step. It is written
for a person and for an AI agent. If you work with an agent, tell it to read
that file first. Its main rule:

> **Never invent an endpoint, a field, a status word, a header or a limit.**

The reason is on [page 5](5-what-is-checked.md#what-the-tests-can-not-find).
The order: write the evidence first, copy real examples, change the stand-in,
change the connector, change `connector.toml`, change the README. Run the
tests after every step: see [Test a connector](3-test-a-connector.md).

## The connector file

This is `src/servonaut_acme_cloud/__init__.py` of a new project, complete:

```python
from servonaut_connector import Connector, Server, by_page
from servonaut_connector import bearer

connector = Connector(__name__)
api = connector.api(
    "https://api.acme-cloud.test/v1",
    auth=bearer("token"),  # the key of the setting, not the token
    paging=by_page(page_param="page", size_param="per_page", per_page=100),
)
state = connector.states(
    {"active": "running", "off": "stopped", "new": "pending", "stopping": "shutting-down"}
)
ACTIONS = {"start": "power_on", "stop": "shutdown", "reboot": "reboot"}
REGIONS = ["north", "south"]


def server(item: dict) -> Server:
    return Server(
        id=str(item["id"]), name=item["name"], state=state(item["status"]),
        type=item.get("size"), region=item.get("region"), public_ip=item.get("ipv4"),
        private_ip=item.get("private_ipv4"),
    )


@connector.list_servers
def list_servers():
    for region in connector.setting("regions") or REGIONS:
        with connector.scope(region):
            for item in api.items("/servers", "servers", region=region):
                yield server(item)


@connector.server_state
def server_state(id: str) -> str:
    return state(api.get(f"/servers/{id}")["server"]["status"])


@connector.power
def power(id: str, action: str) -> None:
    api.post(f"/servers/{id}/actions", {"type": ACTIONS[action]})
```

Keep `from servonaut_connector import ...` the first import of the package.
`help(Connector.api)` lists every option of the client.

## Listing servers: ids, states, regions and pages

`list_servers` returns or yields one `Server` for each server. Its fields and
their rules are in the [reference](1-what-a-connector-is.md#one-server).

- **Id.** `id` is the provider's permanent id of the server, as text. Never
  the name, never an address. Servonaut stores keys, notes and memory of a
  server under it.
- **State.** `connector.states({...})` maps the provider's status words to
  the six states. A word that is not in the table becomes `unknown`, and the
  connector's log names it once.
- **Regions.** If the API lists servers per region, project or zone, list
  each inside `with connector.scope(name):`. When one part fails, the others
  are still listed, the listing is marked as not complete and a problem names
  the part. A refused credential, a reached request limit and a wrong setting
  concern the whole account: they fail the listing.
- **Pages.** `api.items` follows every page with the paging you gave to
  `connector.api`: `by_page`, `by_offset`, `by_cursor` or `by_link`. Without
  `paging` it reads one answer only. The list ends at the first empty page.
  When an answer names the number of items, say where (`total="meta.total"`)
  and the last request is saved. Set `trust_short_pages=True` only when the
  documentation says that only the last page holds fewer items.
- **One address per zone.** When each zone has its own host, make one
  `connector.api` for each, list every host under `hosts`, and give each call
  a short `timeout`: one listing has 60 seconds for all zones together.

## Power actions

The function gets the id and `start`, `stop` or `reboot`. It returns nothing.
When the provider refuses, raise `ProviderError("conflict", "...")` with a
short sentence of your own.

Do not send a request that changes something more than once. Do not retry a
power request. `api.post`, `put`, `patch` and `delete` send one request,
whatever the answer is.

List only the actions you built under `capabilities`. Say in the README what
"stop" does at this provider: it asks the system to shut down, or it cuts the
power.

## Errors: what the helper does for you

`connector.api` turns the provider's answer into the contract's error code:

| The provider answers | Code |
|---|---|
| 401 | `auth_failed` |
| 403 | `permission_denied` |
| 404 | `not_found` |
| 409, 423 | `conflict` |
| 429 | `rate_limited`, with the seconds from `Retry-After` |
| 500 and above, nothing in time, no connection, something that is not JSON | `provider_unavailable` |
| any other 4xx | `internal` |

`codes={422: "conflict"}` changes the table for your provider.

For the waiting time, `Retry-After` is read first. When the provider says it
elsewhere, `retry_after` names another header, with `retry_after_is` for its
form, or is a function that gets the answer (`status`, `headers`, `data`) and
returns the seconds, or None:
`retry_after=lambda answer: answer.data.get("retry_after")`.

A request that signs each call uses `signed(sign)`. `sign` gets the `method`,
the `url`, the `host`, `path_and_query` as it is sent (percent-encoded), the
`body` as bytes and the `headers`, and sets headers.

When a limit answer says no time at all, the helper answers `rate_limited` for
5 seconds without asking the provider again.

The message is a fixed sentence with the status, such as "The API answered
401." Do not put the text of a provider's answer or of an exception into a
message: providers repeat credentials in their answers. An exception in your
own code becomes `internal` with a fixed sentence; its type and place go to
the log.

The client also: gives every request a time limit (`timeout`, 10 seconds);
waits once, for at most 3 seconds, when a read meets the request limit;
accepts `https` only; follows no redirect to another host; refuses an answer
over 8 MiB; and refuses a host that `connector.toml` does not list. This host
rule is the helper's own care. The app does not enforce it.

## Settings: how a value reaches your code

A setting is declared under `[[settings]]` in `connector.toml`. The user
enters its value in Servonaut. The connector gets it in the environment
variable named by `env`, and `connector.setting("key")` reads it. A setting
that the user left empty has no variable at all; `connector.setting` then
gives `None`.

| `kind` | The user enters | `connector.setting` gives |
|---|---|---|
| `text`, `url`, `choice` | one line; for `choice`, one of `choices` | text |
| `secret` | a secret | text; hidden from answers and logs |
| `list` | several texts | a list of texts |
| `bool` | on or off | `True` or `False` |
| `file` | the full path of a file | the path, as text |

`bearer`, `header` and `basic` take the keys of settings, never the values.
A secret made while running, such as a session token, goes through
`connector.hide(value)`. `connector.save(name, text)` and
`connector.load(name)` keep a small file in the connector's own folder,
`connector.home`. Do not `print`: use `connector.log`.

## `connector.toml`: the rule of every field

The file is at most 65,536 bytes. Keys the app does not know are ignored.
The first field that is wrong is reported by its name.

| Field | Rule |
|---|---|
| `contract` | `1` |
| `id` | `<publisher>/<family>`; both have the form of a connector's name |
| `family` | the part of `id` after the `/`; not a reserved name |
| `title` | one line of 1 to 64 characters; see [page 7](7-publish-under-your-own-name.md#the-title) |
| `version` | `N.N.N`; see [page 6](6-updates-and-versions.md) |
| `summary` | one line of 1 to 200 characters |
| `license` | one licence identifier, such as `MIT` or `Apache-2.0` |
| `source` | the `https` address of the source code, at most 200 characters, without a query |
| `capabilities` | from the [list](1-what-a-connector-is.md#what-a-connector-cant-do); `list` is required |
| `hosts` | 1 to 32 hosts the connector contacts: lower-case names with a dot, no IP address, no port. `{key}` stands for the host of a `url` setting |
| `[runtime]` `python` | `>=3.N`, for example `>=3.11` |
| `[runtime]` `module` | the package's name: a lower-case letter, then lower-case letters, digits and `_` |
| `[[settings]]` | at most 32. `key` (like `module`, at most 32 characters), `label` (at most 64), `kind`, `env`; optional `required`, `help` (at most 200) and, for `choice` only, `choices` |
| `[[tools]]` | at most 64. `name` and `effect`: `read` or `write` |

A title, label, summary or help text is one line without control characters,
without a space at either end and without two spaces in a row.

`env` is capital letters, digits and `_`, at most 64 characters, and begins
with a letter. It can't be a variable the system uses, such as `PATH` or
`HOME`, nor begin with `LC_`, `LD_`, `DYLD_`, `PYTHON`, `SERVONAUT_` or
`SSL_`. No two settings share a `key` or an `env`.

## Extra tools for AI agents

A tool is a function under `@connector.tool("name")`, with typed arguments
and one line of description as its docstring. List it under `[[tools]]` and
add `tools` to `capabilities`; the two go together. A name is a lower-case
letter, then lower-case letters, digits and `_`, at most 31 characters, and
does not begin with `servonaut_`.

Servonaut offers a tool to agents as `<family>_<name>`. It is not offered
when that is longer than 48 characters or is the name of a tool of Servonaut.

## End the programs you start

Do not start other programs. If your connector starts one all the same, end
it before the connector ends. The connector itself ends when its standard
input closes; the helper does that part.

On Linux, Servonaut finds and ends what a connector left behind. On macOS
and Windows a program that a connector leaves behind may go on running after
the connector has ended.
