# 3. Test a connector

At the end of this page you can run both tests, read a failed check and try
your connector once with real settings. One run of all checks takes about a
minute.

## The two tests

```
.venv/bin/python -m pytest
servonaut connector test .
```

`pytest` runs the tests in `tests/test_connector.py`. They are yours: add to
them. They are fast and need no Servonaut.

`servonaut connector test` runs the named checks of Servonaut. It starts the
connector exactly as the app starts it and checks every answer as the app
does. Run `pytest` after every step of your work, and `servonaut connector
test .` after every numbered part of `AGENTS.md`. Both tests run the
connector against the stand-in. Neither needs an account or the network.

## The stand-in, and which part is yours

`tests/fake_api.py` is the stand-in: a small web server on your computer that
answers like the provider's API. Your connector keeps the provider's real
address in its code. In a test, the helper sends its requests to the stand-in
instead.

The class in that file marks your part with "Yours":

| You write | What it is |
|---|---|
| `accounts`, `credential_names`, `credential_in` | The settings of an account, and where the credential may stand, for example `("header:authorization",)` |
| `authorization` | The whole `Authorization` header an account sends, if the API takes one: `"Bearer {ACME_TOKEN}"` or `"Basic {ACME_USER}:{ACME_PASSWORD}"` |
| `states`, `parts`, `count` | The provider's status words, its regions, and how many servers to make. Keep `count` above one page |
| `render` | One server as the provider describes it |
| `routes` | The provider's addresses |
| `account_of` | Only for signed requests: whose request it is |

The rest comes with the helper: the servers, the record of every request,
and the faults. A fault is, for example, a refused credential, an API that is
down, hangs or sends HTML, a request limit, or a later page that fails. If
the provider's error answer, its limit answer or its page numbers look
different, say so by writing `error`, `rate_limited` or `page_of` in your
class.

Unless you write them:

| Method | What it does |
|---|---|
| `error(status, text)` | Answers `{"error": text}` with the status |
| `rate_limited(seconds)` | `error(429, ...)` with `Retry-After` |
| `page_of(request)` | The query value `page`; else 2 for an `offset` other than 0 or a `cursor`, `marker` or `page_token`; else 1 |
| `part_of(request)` | The part named by a query value, else by a piece of the path |

Your `routes` can also use these:

| Method | What it does |
|---|---|
| `servers(account, part)` | The account's servers; with `part`, those of that region or zone |
| `find(account, server_id)` | One server of the account, or `None` |
| `word(server)` | The provider's status word of a server |
| `apply_power(account, server_id, action)` | Carries out `start`, `stop` or `reboot`; `False` when there is no such server |
| `reset(count)` | A fresh world with that many servers |
| `url` | The stand-in's own address |

Names that begin with `_` belong to the stand-in.

The scenarios `power_slow`, `power_error` and `power_refused` touch only
requests that call `apply_power`; a sign-in request goes through. In
`power_refused` your route ends at that call and the answer is
`error(409, "the server is locked")`. If the provider documents no waiting
time for its request limit, set `limit_says_wait = False`: the stand-in sends
none, and the limit checks ask for the code only. Do not invent a header.

A refused credential gets 401. For a provider that answers 403, set
`refused_status = 403`, which the scenario `unauthorized` then answers too.
The check `error.credentials` then accepts `permission_denied` or
`auth_failed`. Map it with `codes={403: "auth_failed"}` only when the
provider's documentation says that 403 means a wrong key and nothing else.

Some providers refuse with status 200. Set `good_status_refusal` to the body
they send then, for example `good_status_refusal = {"success": False}`. The
scenario `refusal` answers every request with it, and `power_refusal` answers
a power action with it and carries nothing out. The check `error.good-status`
uses both: the connector has to answer an error each time.

If the documentation names no request limit at all, set
`limit_says_wait = False` too, give `connector.api` no `requests_per_second`
and no `retry_after`, and say in the README that the provider documents no
limit.

A provider that documents a code for each status gets it from your `error`,
with a row for every status the stand-in answers (401, 403, 404, 409, 429,
500, 503):

```python
    codes = {401: "unauthorized", 404: "not_found", 429: "too_many_requests"}

    def error(self, status, text):
        return FakeReply(status, {"id": self.codes.get(status, "server_error"), "message": text})
```

In `states`, give the provider's word for each contract state it has.

A test sets a setting through its variable: text as it is, a `bool` as
`true` or `false`, a `list` as a JSON array:
`monkeypatch.setenv("ACME_REGIONS", '["north"]')`.

For a provider with one list for all its zones, set `parts = ()` and leave out
`connector.scope`.

The stand-in's ids are numbers. For another shape, write `new_id`, and let
`render` give the id as it is (the file then needs `import uuid`):

```python
    def new_id(self, number):
        return str(uuid.UUID(int=number))
```

The stand-in of your tests comes from the fixture `kit_provider` in your test
file, which returns an instance of your class. Set up its servers or its
behaviour there.

In your own tests the fixture `kit` calls the connector and switches faults.
`kit.fake.provider` is your class: `kit.fake.provider.count = 0` and then
`kit.fake.provider.reset()` give one test a provider without servers. Set such
things there; setting one on `kit.fake` raises.

```python
def test_a_refused_credential_asks_the_user_to_sign_in_again(kit):
    kit.fake.scenario("unauthorized")
    assert kit.list_servers()["error"]["code"] == "auth_failed"
```

The names for `scenario` are `ok`, `limit`, `unauthorized`, `forbidden`,
`down`, `hang`, `html`, `broken_json`, `empty_body`, `page2_fails`,
`part_down` (with `part="..."`), `echo`, `redirect`, `power_refused`,
`power_slow`, `power_error`, `refusal` and `power_refusal`.

## Read a failed check

Here the line `paging=by_page(...)` was removed from the connector:

```
$ servonaut connector test . --only list.all-servers
failed   list.all-servers
         The provider has 101 servers and the connector listed 50. Missing, for example: 1050, 1051, 1052. A further page of the provider's list was probably not fetched.
         Why: A server that is not listed can't be reached, and nothing says that it is gone.
         Do: Follow the provider's pages to the last one.
0 passed, 1 failed, 0 warning, 0 skipped
```

A failed check says what happened, why it matters and what to do. A check is
`passed`, `failed`, `warning` or `skipped`. A skipped check says why it could
not run. Only `failed` makes the test fail.

Do not weaken a test, skip a check or change the stand-in so that a failing
check passes.

## The options of `servonaut connector test`

| Option | Meaning |
|---|---|
| `folder` | The project folder. Default: the current folder |
| `--only CHECK` | Run this check only. Can be given several times |
| `--explain CHECK` | Say what a check finds, why and what to do. Runs nothing |
| `--python PATH` | The Python the connector is installed into. Default: the folder's `.venv` |
| `--json` | Print the result as JSON |

The exit code is 0 when no check failed, 1 when one failed, and 2 when the
test could not run, for example without a `.venv`. With `--only`, a check that
could not run because an earlier one fails also ends with 2, and its line names
the earlier check.

The JSON has `result` (`passed`, `failed` or `not_run`), `counts`, and
`checks` with `name`, `status`, `message` and `fix` for each. It also names
the `suite` of checks, the `contract`, the `servonaut` version, the `mode`
and the `connector`.

## Test with a real account: `--live`

```
servonaut connector test . --live
```

This runs the checks marked **L** below against the real provider. They only
read. No check here starts, stops or reboots a server.

| Option | Meaning |
|---|---|
| `--set KEY=VALUE` | A setting that is not a secret. A secret is asked for at the terminal; `--set token=$NAME` or `--set token=file:/path` reads it from a variable or a file |
| `--account NAME` | Use a saved account of this connector instead |
| `--expect-servers N` | How many servers the account has; `list.live-count` compares |
| `--try-wrong-credential` | Also sign in once with a wrong secret. Off by default: some providers lock an account after failed sign-ins. A provider that answers 403 to it passes with a note |

If an AI agent builds the connector, the person runs this command and types
the secret. The agent never needs it.

With `--live --json`, the JSON on standard output leaves out the messages of
failed checks and warnings, so that real names and ids are not saved with it.
You read them on standard error, where the report is printed as without
`--json`.

## Run the tests in CI

The project has `.github/workflows/test.yml`. On every push it installs the
project, runs `pytest`, installs Servonaut with `pipx install servonaut` and
runs `servonaut connector test . --json`. A failed check fails the job.

## Try it in Servonaut

```
servonaut connector run .
```

This starts the connector once and asks for its secrets. A setting that is
not a secret is given as `--set KEY=VALUE`. It contacts the real provider.
It prints the title with `(unreviewed)`, the hosts the connector says it
contacts, what it can do, the servers it listed and how long it took. Then
it prints each finding, or `No findings.` It saves nothing. The exit code is
0 without findings.

To add the connector to Servonaut, and when Servonaut does not use a
connector you repaired, see
[Add a connector from a folder](4-submit-a-connector.md#add-a-connector-from-a-folder).

## Every check

**Runs**: T is `servonaut connector test`, L is the same with `--live`, R is
`servonaut connector run <folder>`. Some checks only warn. What the checks
can't find is on
[page 5](5-what-is-checked.md#what-the-tests-can-not-find).

### The files of the project

| Check | Runs | Finds | Why it matters | What to do |
|---|---|---|---|---|
| `package.layout` | T L R | The manifest or `__main__.py` not inside the package. | The app runs the package with `-m` and reads `connector.toml` next to it. | Put `connector.toml`, `__init__.py` and `__main__.py` together in `src/<module>/`. |
| `package.manifest` | T L R | Any field of `connector.toml` that breaks a rule. | The app does not use a connector whose manifest it can't read. | Correct the field. [Page 2](2-write-a-connector.md#connectortoml-the-rule-of-every-field) has every field's rule. |
| `package.names` | T L R | A project, a package and a module that are named differently. | An installed connector is found by these names. | Use one name for all three; - and _ count as the same. |
| `package.version` | T L R | Another version in `pyproject.toml` than in `connector.toml`. | The package and the connector would be released under two versions. | Write the same version in both files. |
| `package.title` | T L R | A title that claims a review or starts like a built-in provider. | The app refuses such a title, so that nobody takes the connector for its own. | Choose a title without that word. |
| `package.placeholders` | T L R | What is left of the made-up provider of a new project. | A connector that still names it has not been built for a real provider. | Use the provider's hosts and your source address, and give every row of `docs/evidence.md` its source. |

### Starting

| Check | Runs | Finds | Why it matters | What to do |
|---|---|---|---|---|
| `start.runs` | T L R | A missing dependency, or a need for a file, a program or a variable it did not declare. | A connector that does not start gives the user nothing. | Install what it needs into its environment and read only declared settings. |
| `start.describe` | T L R | A version, family or capabilities that differ from the manifest. | The app trusts `connector.toml` and refuses or ignores what differs. | Keep one of the two and read it from there. |
| `start.tools` | T L R | A missing tool, an unlisted tool or an output schema. | The app offers only what `connector.toml` lists. | List every tool of your own under `[[tools]]`, and offer every listed one. |
| `start.time` | T L | More than five seconds to the first answer (a warning). | A command that looks a server up may give up before the connector is ready. | Do slow work, such as signing in, on the first call that needs it. |
| `start.stdout` | T L R | Anything on standard output that is not MCP. | Standard output belongs to the protocol; the app stops a connector that writes much else there. | Use standard error for notes. |
| `start.optional` | T | A failure when an optional setting has no variable. | An unset setting has no variable at all. | Test whether the variable is there before reading it. |

### Listing servers

| Check | Runs | Finds | Why it matters | What to do |
|---|---|---|---|---|
| `list.all-servers` | T | Servers silently missing, mostly behind a further page. | A server that is not listed can't be reached, and nothing says that it is gone. | Follow the provider's pages to the last one. |
| `list.live-count` | L | Another number of servers than you know the account has. | A server that is not listed can't be reached. | Follow the provider's pages and list every region. |
| `list.once` | T L R | A server that is listed twice. | The app keeps the first and reports the other as a problem. | Give each server once. |
| `list.pages` | T | An answer that is too large, or a cursor that can't be followed. | The app refuses the whole listing. | Give at most 500 servers in an answer and a new cursor for each page. |
| `list.complete-stated` | T L R | A page that does not say whether it is complete. | The app shows such servers but does not save them. | Say `"complete": true` or false on every page. |
| `list.partial-is-said` | T | A part of the list given out as the whole. | The app forgets the servers that a complete listing does not have. | Let an error of a later page fail the listing. |
| `list.part-fails` | T | One region's failure that loses the others. | The user sees no servers although most of them are there. | List each region on its own and report the one that failed. |
| `list.records` | T L R | A server the app would leave out. | The user does not see that server. | Make the field fit the contract, or leave it empty. |
| `list.addresses` | T L R | Servers without any address (a warning). | SSH, file transfer and logs need an address. | Give `public_ip`, `private_ip` or hostname. |
| `list.quiet` | T | Messages for every server while listing. | Above the limit the app stops the connector. | Send no progress or log message for single servers. |
| `list.size` | T | A listing that is larger than the app accepts. | The app refuses the whole listing. | Leave out long tags and fields. |

### Ids and states

| Check | Runs | Finds | Why it matters | What to do |
|---|---|---|---|---|
| `list.ids-stable` | T L | An id that changes with the name, address, order or state. | Keys, notes and memory of a server are stored under its id. | Use the provider's permanent id. |
| `list.ids-accounts` | T | The same id in two accounts. | The app would take two servers for one. | Put something of the account in front, for example the project. |
| `list.ids-plain` | T L R | An id the app has to replace by a hash (a warning). | Nobody can read or type such an id. | Use an id of letters, digits, dot, underscore and dash. |
| `list.states` | T L R | A state that is not one of the six, or not the provider's. | The app decides by it what can be done with a server. | Map each of the provider's words to one of the six. |
| `state.matches` | T L | One server's state differing from its row. | The row and the server's page would disagree. | Map states in one place and use it for both. |
| `state.unknown-id` | T L | Anything but `not_found` for a server that is gone. | The app can't tell a deleted server from a broken connector. | Answer `not_found` when the provider does not know the id. |

### Power actions

| Check | Runs | Finds | Why it matters | What to do |
|---|---|---|---|---|
| `power.once` | T | A power request that is sent more than once. | A second reboot is a second outage. | Send a changing request once, also after a timeout or an error. |
| `power.effect` | T | "accepted" without a request, or a wrong state afterwards. | The user believes the server was changed. | Answer "accepted" only after the provider took the request. |
| `power.refused` | T | A refusal by the provider that is not said. | The user waits for something that will not happen. | Map the provider's refusal to conflict. |
| `power.undeclared` | T | An action that is carried out although it is not declared. | The manifest is what the user agreed to. | Refuse an action that `connector.toml` does not declare. |

### Errors of the provider

| Check | Runs | Finds | Why it matters | What to do |
|---|---|---|---|---|
| `error.credentials` | T L | Anything but `auth_failed` for a wrong credential. | Only then is the user asked to sign in again. | Map 401 to `auth_failed`. |
| `error.forbidden` | T | Anything but `permission_denied` for a 403. | The user has to change what the credential may do, not the credential. | Map 403 to `permission_denied`. |
| `error.good-status` | T | A refusal sent with status 200 that is taken for success. Runs when your stand-in sets `good_status_refusal`; a warning when the connector uses `check=` and it does not. | The user believes an action was done, or misses servers without a word. | Raise a `ProviderError` for such an answer, in the `check=` of `connector.api` or where the answer is read. |
| `error.down` | T | Anything but `provider_unavailable` while the provider is down. | The app keeps what it has and tries again soon. | Map 5xx and connection errors to `provider_unavailable`. |
| `error.hangs` | T | A request without a time limit, or no answer taken for an empty list. | The app gives up and ends the connector, or forgets servers. | Give every request a time limit of a few seconds. |
| `error.garbage` | T | An answer that is not JSON taken for an empty list. | The app would forget every server. | Treat an answer that can't be read as a failure. |
| `error.shape` | T | A failure that is not reported as the contract says. | The app can't tell what happened or what to do. | Return `isError` with an error object that has a known code. |

### Request limits

| Check | Runs | Finds | Why it matters | What to do |
|---|---|---|---|---|
| `limit.reported` | T | A limit that is not passed on with its time. | The app waits as long as the provider asked, if it is told. | Answer `rate_limited` with `retry_after_seconds`. |
| `limit.respected` | T | Asking again before the time has passed. | A provider may block an account that keeps asking. | Remember when to come back and answer `rate_limited` until then. |
| `limit.calm` | T | Many requests for one call while every answer is 'too many'. | It makes the limit last longer. | Retry at most once or twice, after the time asked for. |

### Secrets and hosts

| Check | Runs | Finds | Why it matters | What to do |
|---|---|---|---|---|
| `secret.errors` | T L | A credential in a message, a problem or the error output. | Messages are shown, logged and sent to agents. | Never put a provider's answer or an exception's text into a message. |
| `secret.fields` | T L | A credential in a field of a server. | Server lists are saved and shown. | Take such text out of the fields. |
| `secret.redirect` | T | The credential sent on to where a redirect points. | Whoever answers there gets the account. | Do not follow a redirect to another address with the credential. |
| `secret.address` | T | The credential in the address of a request (a warning). | Addresses end up in the logs of proxies and servers. | Send it in a header. |
| `hosts.declared` | T | A host that the manifest does not list. | The user is told which hosts the connector contacts. | List every host under hosts in `connector.toml`. |

### The connector as a process

| Check | Runs | Finds | Why it matters | What to do |
|---|---|---|---|---|
| `process.package` | T L | A file written into the package folder. | An update replaces that folder, and it may be read only. | Write only below `HOME` and the temporary folder. |
| `process.twice` | T | Two processes of one account that break each other's files. | The app and a command can run the same account at the same time. | Write files in the private folder to a temporary name, then rename them. |
| `process.ends` | T L | A connector, or a program it started, that stays running. | The app ends it by force, and what it was doing is cut off. | End when standard input closes, and stop the programs you started. |

## A connector without the helper

The checks also work for a connector that does not use `servonaut-connector`,
if it and its stand-in follow these rules.

- **The connector.** When the variable `SERVONAUT_CONNECTOR_TEST_API` is set,
  it sends every request to that address instead of the provider's, and names
  the host it means in the header `X-Kit-Host`. Without that header
  `hosts.declared` is skipped. Only the test sets this variable.
- **The stand-in**, `tests/fake_api.py`. It runs with the connector's Python
  and ends when its standard input closes. Its first line of output is
  `{"url": "http://127.0.0.1:<port>", "accounts": [{...}]}`: its address, and
  for each account the settings' variables with plain values.
- **The control commands.** Under `/__kit__/` on the same port the stand-in
  answers `world`, `requests`, `scenario`, `change` and `reset`, in JSON. The
  checks use them to read its servers and its record of requests, to switch
  a fault on and to change a server. A `world` with `"limit_says_wait": false`
  says that the provider documents no waiting time for its request limit, and
  `"refused_status": 403` that it refuses a wrong credential with 403, and
  `"good_status_refusal": true` that it can also refuse with status 200: it
  then answers the scenarios `refusal` and `power_refusal`.

The exact fields and the names of the faults are at the top of
`servonaut_connector/testing/_control.py` in the helper's source.
