# servonaut-connector

Write a Servonaut connector as a few plain Python functions. A connector lets
the Servonaut app list, start, stop and reboot the servers of one provider. The
package is the MCP server around your functions: paging, error codes, waiting
after a rate limit and keeping secrets out of answers and logs. Python 3.11 or
newer.

## A complete connector

Five files, for a provider called Tiny Cloud:

```
servonaut-tinycloud/
  pyproject.toml
  servonaut_tinycloud/
    __init__.py
    __main__.py
    connector.toml
  tests/
    test_tinycloud.py
```

`pyproject.toml`:

```toml
[build-system]
requires = ["hatchling"]
build-backend = "hatchling.build"

[project]
name = "servonaut-tinycloud"
version = "1.0.0"
requires-python = ">=3.11"
dependencies = ["servonaut-connector>=1,<2"]

[project.optional-dependencies]
test = ["servonaut-connector[test]"]
```

`servonaut_tinycloud/connector.toml` says what the connector is. Every field
here is required, apart from the tables you don't need:

```toml
contract = 1
id = "community/tinycloud"      # your publisher name / family
family = "tinycloud"            # the provider: the part after the "/"
title = "Tiny Cloud"
version = "1.0.0"
summary = "Lists servers and starts, stops and reboots them."
license = "MIT"
source = "https://github.com/example/servonaut-tinycloud"
capabilities = ["list", "state", "power.start", "power.stop", "power.reboot"]
# Every host the connector contacts: names, not IP addresses, without a port.
hosts = ["api.tinycloud.test"]

[runtime]
python = ">=3.11"
module = "servonaut_tinycloud"  # the package's name

[[settings]]
key = "token"                   # what connector.setting("token") and bearer("token") name
label = "API token"             # what the user sees
kind = "secret"                 # text, secret, url, choice, list, bool or file
env = "TINYCLOUD_TOKEN"         # the variable it arrives in
required = true
```

`servonaut_tinycloud/__init__.py`:

```python
"""Tiny Cloud for Servonaut."""
from servonaut_connector import Connector, Server, bearer, by_page

connector = Connector(__name__)
api = connector.api(
    "https://api.tinycloud.test/v1",
    auth=bearer("token"),  # the key of the setting, not the token
    # Without paging only what the first answer holds is listed.
    paging=by_page(page_param="page", size_param="per_page", per_page=100),
)
state = connector.states({"active": "running", "off": "stopped"})


@connector.list_servers
def list_servers():
    for item in api.items("/servers", "servers"):
        yield Server(
            id=str(item["id"]), name=item["name"],
            state=state(item["status"]), public_ip=item.get("ip"),
        )


@connector.server_state
def server_state(id: str) -> str:
    return state(api.get(f"/servers/{id}")["server"]["status"])


@connector.power
def power(id: str, action: str) -> None:
    api.post(f"/servers/{id}/{action}")
```

`servonaut_tinycloud/__main__.py`:

```python
from . import connector

connector.run()
```

`tests/test_tinycloud.py` tests the connector without an account, against a
stand-in of the provider that runs on your computer. You write its addresses in
`routes`; the helper points the connector at it (through the variable
`SERVONAUT_CONNECTOR_TEST_API`), so the connector keeps the real address:

```python
import pytest

from servonaut_connector.testing import FakeProvider, FakeReply

pytest_plugins = ["servonaut_connector.testing.pytest_plugin"]


class FakeTinyCloud(FakeProvider):
    accounts = ({"TINYCLOUD_TOKEN": "fake-token-0123456789"},)
    credential_names = ("TINYCLOUD_TOKEN",)
    credential_in = ("header:authorization",)  # nowhere else
    authorization = "Bearer {TINYCLOUD_TOKEN}"  # the header as a whole
    states = {"running": "active", "stopped": "off"}
    count = 250  # more than one page

    def routes(self, request, account):
        pieces = request.path.strip("/").split("/")  # v1, servers, id, action
        if pieces == ["v1", "servers"]:
            page = int(request.query.get("page", "1"))
            size = int(request.query.get("per_page", "25"))
            found = self.servers(account)[(page - 1) * size:page * size]
            return FakeReply(200, {"servers": [self.render(item) for item in found]})
        server = self.find(account, pieces[2])
        if server is None:
            return None  # answered with 404
        if request.method == "POST":
            self.apply_power(account, server.id, pieces[3])
            return FakeReply(202, {})
        return FakeReply(200, {"server": self.render(server)})

    def render(self, server):
        return {
            "id": int(server.id), "name": server.name,
            "status": self.word(server), "ip": server.public_ip,
        }


@pytest.fixture
def kit_provider():
    return FakeTinyCloud()


@pytest.fixture
def kit_connector(kit_fake):
    from servonaut_tinycloud import connector
    return connector


def test_list_and_stop(kit):
    result = kit.list_servers()
    assert result["complete"] and len(result["servers"]) == 250
    first = result["servers"][0]["id"]
    assert kit.power(first, "stop") == {"accepted": True}
    assert kit.state(first) == {"state": "stopped"}
```

## Run it

```
python -m venv .venv
. .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -e ".[test]"
python -m pytest
```

The app and other MCP clients start a connector with `python -m <package>`,
here `python -m servonaut_tinycloud`, with the settings as environment
variables. In a terminal it prints nothing and waits for an MCP client; end it
with Ctrl+D (Windows: Ctrl+Z, Enter). Use this way of starting it everywhere:
only then is what your package prints while it is imported kept off standard
output, which belongs to the protocol. Make `from servonaut_connector import ...`
the first import of your package for the same reason.

Before you publish, build the wheel and check that it holds `connector.toml`
and `__main__.py`.

## What happens to a wrong value

A wrong **type** (`Server(id=5)`, `ssh_port="22"`) is a mistake in your code
and fails. A wrong **value** comes from the provider and doesn't cost the user
the list: an address, host name, port or SSH user name that doesn't fit is left
out, a long name, type or region is cut, and a server whose id can't be used is
left out with the listing reported as incomplete. An id can't hold a space,
`?`, `#`, `\`, `%2e`, `%2f`, an invisible or control character or a `.` or
`..` part: encode it, and decode it where you use it.

In your tests (the `kit` fixture) each of these is an error that names the
server, the field and the value, and so is an exception in your code.

## Requests

A query goes into `params`, and `timeout` and `headers` count for one call:
`api.get("/servers", params={"region": "fra1"})`. `post`, `put`, `patch` and
`delete` take a body as the second argument, or a form with `form={...}`.
`check=` of `connector.api` and a function given as `retry_after=` get the same
`Answer`: `.status`, `.headers` and `.data`, which is None for an empty answer.

## When the outcome is not known

A change is sent once. When it may have been carried out, the user is told
that the outcome is not known: no answer, a status of 500 or above, `301` to `303`, a
page instead of the API's answer. A short plain answer such as `OK` counts as
accepted. In `@connector.power`, once the provider took a change, whatever
fails later in the same call says the same, apart from a `ProviderError` you
raise yourself.

The app waits only so long, so one list call and one state read end after 15
seconds and one power action after 25. A part of the list that was not read is
reported and the list reads as incomplete, so give each part its own
`connector.scope`.

## The stand-in

`kit.fake.provider` is your class, so change it for one test there:
`kit.fake.provider.count = 0`, then `kit.fake.provider.reset()`. Its docstring,
`help(FakeProvider)`, names what you can override and call. The scenarios
`power_slow`, `power_error` and `power_refused` of `kit.fake.scenario` touch
only requests that call `apply_power`, so a sign-in request goes through.

A provider that refuses with status 200 sets `good_status_refusal`, the body
it sends then. The scenario `refusal` answers every request with it, and
`power_refusal` answers only a power action with it, without carrying it out.

## Secrets and files

Settings of kind `secret` are hidden from answers and logs. For a secret made
at run time, such as a session token:

```
token = connector.hide(sign_in())
connector.save("token", token)     # hidden, and written for your user only
token = connector.load("token")    # hidden again; None when there is no file
```

`save` takes text. Headers you give to `connector.api` or to a call are hidden
too, when they are long enough to be a secret.

Files are in `connector.home`, the folder `.servonaut-connector/<family>` below
the home folder. The app gives each account a home folder of its own; other MCP
clients don't, so there two accounts of one provider share these files.

## Extra tools

A tool is a function with typed arguments (`str`, `int`, `float`, `bool`,
`list`, or `str | None`), listed under `[[tools]]` in `connector.toml`. An AI
agent chooses the arguments, so text with `/ ? # \ %` or a control character,
and `.` and `..`, are refused. `@connector.tool("name", free_text=("note",))`
accepts any text for `note`; quote it with `urllib.parse.quote(note, safe="")`
before it goes into a path.

## More

`help(Connector.api)` lists the client's options: sign-in (`bearer`, `header`,
`basic`, `signed`), paging (`by_page`, `by_offset`, `by_cursor`, `by_link`),
time limits and rate limits. When the provider refuses something, raise
`ProviderError("conflict", "...")`; the client does this for HTTP errors, and
its errors carry the HTTP `status`. A mistake in the connector or its
manifest is a `SetupError`.
