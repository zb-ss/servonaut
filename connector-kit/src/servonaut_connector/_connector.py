"""The object an author's package makes: ``connector = Connector(__name__)``."""

from __future__ import annotations

import contextlib
import inspect
import json
import os
import re
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path
from typing import Any, TypeVar

from servonaut_connector import _manifest, _stdio, _tools
from servonaut_connector._api import Answer, Api, RetryAfter
from servonaut_connector._auth import Auth
from servonaut_connector._calls import Calls
from servonaut_connector._errors import ProviderError, SetupError
from servonaut_connector._home import private_folder
from servonaut_connector._listing import Listings
from servonaut_connector._paging import Following, Numbered
from servonaut_connector._records import STATES, Server
from servonaut_connector._scrub import scrubber

F = TypeVar("F", bound=Callable[..., Any])
V = TypeVar("V", str, bytes)

_LOG_LINES_PER_MINUTE = 60
_LOG_LINE_MAX = 500
_PLAIN_WORD = re.compile(r"[A-Za-z0-9 _.-]{1,40}")
_WORDS_LOGGED = 20
# A longer saved text is a cache, not a secret; searching for all its lines in
# every answer would cost too much.
_HIDDEN_TEXT_MAX = 8192


class Connector(Calls):
    """One connector. It reads ``connector.toml`` next to the package's file.

    ``connector = Connector(__name__)``
    """

    def __init__(self, package: str) -> None:
        file = getattr(sys.modules.get(package), "__file__", None)
        if file is None:
            raise SetupError("Write Connector(__name__) in the package's __init__.py.")
        self._folder = Path(file).resolve().parent
        self._manifest = _manifest.load(self._folder)
        self._handlers: dict[str, Callable] = {}
        self._tool_handlers: dict[str, tuple[Callable, dict, frozenset[str]]] = {}
        self._listings = Listings(scrubber, self._faults)
        self._apis: list[Api] = []
        self._lock = threading.Lock()  # one author call at a time
        self._testing = False
        self._ends: float | None = None  # when the running call must be done
        self._taken = False  # a change of the running power call may be done
        self._logged: list[float] = []
        self._unknown_words: set[str] = set()
        self._reported_fields: set[str] = set()
        self._register_secrets()

    # -- settings and files ------------------------------------------------

    def setting(self, key: str) -> Any:
        """The value of a setting: text, ``bool`` or ``list``; ``None`` if not set.

        ``connector.setting("regions") or ["fra1"]``
        """
        declared = self._manifest.settings.get(key)
        if declared is None:
            # The argument is not quoted: it may be a value instead of a key.
            raise SetupError(
                "connector.setting(): that is not the key of a setting in "
                "connector.toml. Declare it under [[settings]] or correct the key."
            )
        value = os.environ.get(declared.env)
        if value is None:
            if declared.required:
                raise ProviderError(
                    "invalid_settings", f"The setting '{declared.label}' is not set.",
                )
            return None
        return self._typed(declared, value)

    def _typed(self, declared: _manifest.Setting, value: str) -> Any:
        wrong = ProviderError(
            "invalid_settings", f"The setting '{declared.label}' can't be read.",
        )
        if declared.kind == "secret":
            scrubber.add(value)
        if declared.kind == "bool":
            if value not in ("true", "false"):
                raise wrong
            return value == "true"
        if declared.kind != "list":
            return value
        try:
            items = json.loads(value)
        except ValueError:
            raise wrong from None
        if not isinstance(items, list) or not all(isinstance(item, str) for item in items):
            raise wrong
        return items

    def _register_secrets(self) -> None:
        for declared in self._manifest.settings.values():
            if declared.kind == "secret":
                scrubber.add(os.environ.get(declared.env, ""))

    def hide(self, value: V) -> V:
        """Keep a secret made at run time out of answers and logs.

        ``token = connector.hide(login())``. Takes text or bytes and gives the
        value back. The settings of kind ``secret`` are hidden without it.
        """
        if isinstance(value, str) and value in self._manifest.settings:
            raise SetupError(
                "connector.hide() takes a secret value, not the key of a setting. "
                f"To read that setting call connector.setting({value!r})."
            )
        if not isinstance(value, (str, bytes)):
            raise SetupError("connector.hide() takes text or bytes.")
        scrubber.add(value)
        return value

    @property
    def home(self) -> Path:
        """The connector's own folder: ``connector.home / "token"``.

        ``<HOME>/.servonaut-connector/<family>``, only for your user, made on
        first use. A link in its place is refused. The app gives every account
        a HOME of its own. Other MCP clients don't: there, two accounts of one
        family share this folder, so don't keep a signed-in session in it
        under a name that does not tell the accounts apart.
        """
        return private_folder(self._manifest.family)

    def save(self, name: str, text: str) -> Path:
        """Write a file in ``home`` safely: ``connector.save("token", token)``.

        The file is replaced as a whole and only your user can read it (0600).
        The text is also hidden from answers and logs, as by :meth:`hide`; a
        text over 8192 characters is not.
        """
        if not isinstance(text, str):
            raise SetupError("connector.save() takes text; decode bytes first.")
        target = self._file(name)
        handle, temporary = tempfile.mkstemp(dir=target.parent, prefix=".save-")
        try:
            self._hide_text(text)
            with os.fdopen(handle, "wb") as stream:
                stream.write(text.encode("utf-8"))
            _replace(temporary, target)
        finally:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(temporary)
        return target

    def load(self, name: str) -> str | None:
        """The text of a file in ``home``; ``None`` if there is none.

        ``token = connector.load("token")``. The text is hidden from answers
        and logs, as by :meth:`save`. A file that is not text is ``None`` too.
        """
        try:
            text = self._file(name).read_bytes().decode("utf-8")
        except FileNotFoundError:
            return None
        except UnicodeDecodeError:
            self.log("connector.load: the file is not text and is not used.")
            return None
        self._hide_text(text)
        return text

    def _file(self, name: str) -> Path:
        if not name or Path(name).name != name or name.startswith(".") or "\\" in name:
            raise SetupError("connector.save and load take a plain file name, without folders.")
        return self.home / name

    def _hide_text(self, text: str) -> None:
        if len(text) <= _HIDDEN_TEXT_MAX:
            scrubber.add(text)
        else:
            self.log("A long file is not hidden as a whole: hide() the secrets in it.")

    def log(self, text: str) -> None:
        """One line to standard error: ``connector.log("token renewed")``."""
        now = time.monotonic()
        self._logged = [moment for moment in self._logged if now - moment < 60]
        if len(self._logged) > _LOG_LINES_PER_MINUTE:
            return
        self._logged.append(now)
        line = scrubber.line(str(text), _LOG_LINE_MAX)
        if len(self._logged) > _LOG_LINES_PER_MINUTE:
            line = "Too many log lines: more are left out for a minute."
        print(line, file=sys.stderr, flush=True)

    # -- what the author declares ------------------------------------------

    def api(
        self, base_url: str, *, auth: Auth | None = None,
        paging: Numbered | Following | None = None, timeout: float = 10.0,
        codes: Mapping[int, str] | None = None, retry_after: RetryAfter = "Retry-After",
        retry_after_is: str = "seconds", requests_per_second: float | None = None,
        max_wait_seconds: float = 3.0, headers: Mapping[str, str] | None = None,
        check: Callable[[Answer], None] | None = None,
    ) -> Api:
        """An HTTP client for one provider address.

        ``api = connector.api("https://api.example.com/v1", auth=bearer("token"))``

        ``auth``: ``bearer``, ``header``, ``basic`` or ``signed``.
        ``paging``: ``by_page``, ``by_offset``, ``by_cursor`` or ``by_link``,
        used by ``api.items``. ``timeout``: seconds one call may take.
        ``codes``: the error code for a status, ``{422: "conflict"}``.
        ``retry_after``: where the answer says when the request limit ends.
        ``Retry-After`` is always read first. After it, a header named here,
        and ``retry_after_is`` what a number in it means: ``"seconds"`` to
        wait, or ``"timestamp"``, a Unix time (an HTTP date is read in both).
        Or a function that gets the answer (``.status``, ``.headers``,
        ``.data``) and returns the seconds to wait, or None:
        ``retry_after=lambda answer: answer.data.get("retry_after")``.
        ``requests_per_second``: the helper spaces requests out.
        ``max_wait_seconds``: the longest wait before one retry of a read.
        ``headers``: sent with every request.
        ``check``: a function that gets every answer of a good status, the same
        object as ``retry_after``, and raises ``ProviderError`` when the answer
        is a refusal. ``.data`` is None for an empty answer.

        A query goes into ``params={...}`` of a call. A change sends JSON, ``api.post(path, {...})``, or a form,
        ``api.post(path, form={...})``: send what the documentation shows.
        """
        client = Api(
            self, base_url, auth=auth, paging=paging, timeout=timeout, codes=codes,
            retry_after=retry_after, retry_after_is=retry_after_is,
            requests_per_second=requests_per_second,
            max_wait_seconds=max_wait_seconds, headers=headers, check=check,
        )
        self._apis.append(client)
        return client

    def list_servers(self, function: F) -> F:
        """``@connector.list_servers`` returns or yields every server."""
        _require_plain(function, "list_servers", may_yield=True)
        self._handlers["list"] = function
        return function

    def server_state(self, function: F) -> F:
        """``@connector.server_state`` gives one server's state for its id.

        It returns one of the states of ``Server``; translate the provider's
        word with :meth:`states`.
        """
        _require_plain(function, "server_state")
        self._handlers["state"] = function
        return function

    def power(self, function: F) -> F:
        """``@connector.power`` does ``start``, ``stop`` or ``reboot`` for an id.

        It returns nothing. When the provider refuses, raise ``ProviderError``.
        Once the provider took a change, a later failure in the same call tells
        the user that the outcome is not known; a ``ProviderError`` you raise
        yourself is passed on as it is.
        """
        _require_plain(function, "power")
        self._handlers["power"] = function
        return function

    def tool(self, name: str, *, free_text: Iterable[str] = ()) -> Callable[[F], F]:
        """``@connector.tool("resize")``: an extra tool named in connector.toml.

        An agent chooses the arguments. Text with ``/ ? # \\ %`` or a control
        character, ``.`` and ``..`` are refused, so that a value put into a
        path can't reach another address. ``free_text=("note",)`` accepts any
        text for those arguments: quote such a value before it goes into a
        path, with ``urllib.parse.quote(value, safe="")``.
        """
        def register(function: F) -> F:
            if name not in self._manifest.tools:
                raise SetupError(
                    f"Tool {name!r} is not in connector.toml. Add it under [[tools]].",
                )
            _require_plain(function, f"tool({name!r})")
            schema = _tools.input_schema(name, function)
            opened = _tools.check_free_text(name, schema, free_text)
            self._tool_handlers[name] = (function, schema, opened)
            return function

        return register

    def scope(self, name: str) -> contextlib.AbstractContextManager[None]:
        """One part of the listing: ``with connector.scope(region):``.

        A part that fails is reported and the others are still listed. An error
        you catch yourself outside a scope is not reported: the list would read
        as complete.
        """
        return self._listings.scope(name)

    def states(self, words: Mapping[Any, str]) -> Callable[[Any], str]:
        """A translation of the provider's status words, numbers or flags.

        ``state = connector.states({"active": "running"}); state("active")``
        """
        table = dict(words)
        if not all(value in STATES for value in table.values()):
            raise SetupError(
                f"connector.states: use only {', '.join(STATES)} on the right side.",
            )

        def translate(word: Any) -> str:
            try:
                found = table.get(word)
            except TypeError:  # not hashable: a list or a table
                found = None
            if found is None:
                self._log_unknown(word)
            return found or "unknown"

        return translate

    def _log_unknown(self, word: Any) -> None:
        """Tell the author once which status word is missing in the table.

        It is the provider's text, so only a plain, short word without a secret
        is written; it never goes into an answer.
        """
        text = str(word) if isinstance(word, (str, int)) else ""
        if _PLAIN_WORD.fullmatch(text) and scrubber.clean(text) == text:
            said = f"the status word '{text}'"
        else:
            said = "an unknown status that is not a plain word"
        if said in self._unknown_words or len(self._unknown_words) >= _WORDS_LOGGED:
            return
        self._unknown_words.add(said)
        self.log(f"connector.states does not list {said}. It is shown as unknown.")

    def run(self) -> None:
        """Serve MCP on standard input and output. ``__main__.py`` calls it.

        Start the connector with ``python -m <package>``: only then is what
        the package prints while it is imported kept off the protocol.
        """
        streams = _stdio.protect()
        try:
            self._check_handlers()
        except SetupError as error:
            _stdio.leave(error)
            raise
        self._log_unused()
        from servonaut_connector import _mcp

        _mcp.serve(self, streams)

    def _declared(self) -> dict[str, bool]:
        """Which functions the manifest's capabilities ask for."""
        capabilities = self._manifest.capabilities
        return {
            "list": "list" in capabilities,
            "state": "state" in capabilities,
            "power": any(item.startswith("power.") for item in capabilities),
        }

    def _check_handlers(self) -> None:
        decorators = {"list": "list_servers", "state": "server_state", "power": "power"}
        for name, is_needed in self._declared().items():
            if is_needed and name not in self._handlers:
                raise SetupError(
                    f"connector.toml declares a capability but no function has "
                    f"@connector.{decorators[name]}. Add it or remove the capability.",
                )
        for name in set(self._manifest.tools) - set(self._tool_handlers):
            raise SetupError(f'Tool {name!r} has no function. Add @connector.tool("{name}").')

    def _log_unused(self) -> None:
        decorators = {"state": "server_state", "power": "power"}
        for name, is_needed in self._declared().items():
            if not is_needed and name in self._handlers:
                self.log(
                    f"connector.toml declares no capability for @connector."
                    f"{decorators[name]}, so the function is not used.",
                )

    def _busy(self) -> bool:
        return self._lock.locked()

    def _reset(self) -> None:
        """Forget what earlier calls left behind; for tests."""
        self._listings.clear()
        self._logged.clear()
        self._unknown_words.clear()
        self._reported_fields.clear()
        for client in self._apis:
            client._reset()


def _require_plain(function: Callable, decorator: str, may_yield: bool = False) -> None:
    """Refuse a function that only returns something to run later.

    The helper calls a handler in a thread of its own and awaits nothing: an
    ``async def`` would never run, and be taken for done.
    """
    targets = (function, getattr(function, "__call__", None))
    if any(inspect.iscoroutinefunction(t) or inspect.isasyncgenfunction(t) for t in targets):
        raise SetupError(
            f"@connector.{decorator}: write a plain 'def', not 'async def'. "
            "The helper runs it in a thread.",
        )
    if not may_yield and any(inspect.isgeneratorfunction(t) for t in targets):
        raise SetupError(f"@connector.{decorator}: the function can't use 'yield'.")


def _replace(source: str, target: Path) -> None:
    for attempt in range(5):
        try:
            os.replace(source, target)
            return
        except PermissionError:  # Windows: another process has the file open
            if attempt == 4:
                raise
            time.sleep(0.05)
