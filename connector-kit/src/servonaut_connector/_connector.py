"""The object an author's package makes: ``connector = Connector(__name__)``."""

from __future__ import annotations

import contextlib
import json
import math
import os
import re
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any

from servonaut_connector import _manifest, _stdio, _tools
from servonaut_connector._errors import ProviderError, SetupError
from servonaut_connector._home import private_folder
from servonaut_connector._listing import Listings
from servonaut_connector._records import STATES, Server
from servonaut_connector._scrub import scrubber

if TYPE_CHECKING:
    from servonaut_connector._api import Api

_LOG_LINES_PER_MINUTE = 60
_LOG_LINE_MAX = 500
_ACTIONS = ("start", "stop", "reboot")
_FAILED = "The connector failed. Its log says where."
_PLAIN_WORD = re.compile(r"[A-Za-z0-9 _.-]{1,40}")
_WORDS_LOGGED = 20


class Connector:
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
        self._tool_handlers: dict[str, tuple[Callable, dict]] = {}
        self._listings = Listings(scrubber)
        self._apis: list["Api"] = []
        self._lock = threading.Lock()  # one author call at a time
        self._logged: list[float] = []
        self._unknown_words: set[str] = set()
        self._register_secrets()

    # -- settings and files ------------------------------------------------

    def setting(self, key: str) -> Any:
        """The value of a setting: text, ``bool`` or ``list``; ``None`` if not set.

        ``connector.setting("regions") or ["fra1"]``
        """
        declared = self._manifest.settings.get(key)
        if declared is None:
            raise SetupError(
                f"{key!r} is not a setting in connector.toml. Declare it under "
                "[[settings]] or correct the name."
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

    def secret(self, value: str) -> str:
        """Hide a value made at run time: ``token = connector.secret(login())``."""
        scrubber.add(value)
        return value

    @property
    def home(self) -> Path:
        """The connector's own folder: ``connector.home / "token"``.

        ``<HOME>/.servonaut-connector/<family>``, only for your user, made on
        first use. A link in its place is refused.
        """
        return private_folder(self._manifest.family)

    def save(self, name: str, data: bytes | str) -> Path:
        """Write a file in ``home`` safely: ``connector.save("token", t)``.

        The file is replaced as a whole and only your user can read it (0600).
        """
        if Path(name).name != name or name.startswith(".") or "\\" in name:
            raise SetupError("connector.save takes a plain file name, without folders.")
        folder = self.home
        target = folder / name
        handle, temporary = tempfile.mkstemp(dir=folder, prefix=".save-")
        try:
            with os.fdopen(handle, "wb") as stream:
                stream.write(data.encode("utf-8") if isinstance(data, str) else data)
            _replace(temporary, target)
        finally:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(temporary)
        return target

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

    def api(self, base_url: str, **options: Any) -> "Api":
        """An HTTP client for one provider address.

        ``api = connector.api("https://api.example.com/v1", auth=bearer("token"))``
        """
        from servonaut_connector._api import Api

        client = Api(self, base_url, **options)
        self._apis.append(client)
        return client

    def list_servers(self, function: Callable[[], Iterable[Server]]) -> Callable:
        """``@connector.list_servers`` returns or yields every server."""
        self._handlers["list"] = function
        return function

    def server_state(self, function: Callable[[str], str]) -> Callable:
        """``@connector.server_state`` reads one server's state by its id."""
        self._handlers["state"] = function
        return function

    def power(self, function: Callable[[str, str], None]) -> Callable:
        """``@connector.power`` does ``start``, ``stop`` or ``reboot`` for an id."""
        self._handlers["power"] = function
        return function

    def tool(self, name: str) -> Callable:
        """``@connector.tool("resize")``: an extra tool named in connector.toml."""
        def register(function: Callable) -> Callable:
            if name not in self._manifest.tools:
                raise SetupError(
                    f"Tool {name!r} is not in connector.toml. Add it under [[tools]].",
                )
            self._tool_handlers[name] = (function, _tools.input_schema(name, function))
            return function

        return register

    def scope(self, name: str) -> contextlib.AbstractContextManager[None]:
        """One part of the listing: ``with connector.scope(region):``."""
        return self._listings.scope(name)

    def states(self, words: Mapping[str, str]) -> Callable[[Any], str]:
        """A translation of the provider's status words.

        ``state = connector.states({"active": "running"}); state("active")``
        """
        table = dict(words)
        wrong = sorted(value for value in table.values() if value not in STATES)
        if wrong:
            raise SetupError(
                f"connector.states: use only {', '.join(STATES)} on the right side.",
            )

        def translate(word: Any) -> str:
            found = table.get(word) if isinstance(word, str) else None
            if found is None:
                self._log_unknown(word)
            return found or "unknown"

        return translate

    def _log_unknown(self, word: Any) -> None:
        """Tell the author once which status word is missing in the table.

        It is the provider's text, so only a plain, short word without a secret
        is written; it never goes into an answer.
        """
        plain = isinstance(word, str) and _PLAIN_WORD.fullmatch(word) is not None
        if plain and scrubber.clean(word) == word:
            said = f"the status word '{word}'"
        else:
            said = "an unknown status that is not a plain word"
        if said in self._unknown_words or len(self._unknown_words) >= _WORDS_LOGGED:
            return
        self._unknown_words.add(said)
        self.log(f"connector.states does not list {said}. It is shown as unknown.")

    def run(self) -> None:
        """Serve MCP on standard input and output. ``__main__.py`` calls it."""
        streams = _stdio.protect()
        self._check_handlers()
        from servonaut_connector import _mcp

        _mcp.serve(self, streams)

    def _check_handlers(self) -> None:
        capabilities = self._manifest.capabilities
        needed = {
            "list": "list" in capabilities,
            "state": "state" in capabilities,
            "power": any(item.startswith("power.") for item in capabilities),
        }
        decorators = {"list": "list_servers", "state": "server_state", "power": "power"}
        for name, is_needed in needed.items():
            if is_needed and name not in self._handlers:
                raise SetupError(
                    f"connector.toml declares a capability but no function has "
                    f"@connector.{decorators[name]}. Add it or remove the capability.",
                )
        for name in set(self._manifest.tools) - set(self._tool_handlers):
            raise SetupError(f'Tool {name!r} has no function. Add @connector.tool("{name}").')

    # -- calls, for the protocol and the test module -----------------------

    def _describe(self) -> dict:
        return {
            "contract": _manifest.CONTRACT, "family": self._manifest.family,
            "version": self._manifest.version,
            "capabilities": list(self._manifest.capabilities),
        }

    def _tool_list(self) -> dict[str, tuple[str, dict, str | None]]:
        """Each tool's description, input schema and effect."""
        nothing = {"type": "object", "properties": {}}
        cursor = {"type": "object", "properties": {"cursor": {"type": "string"}}}
        one = {"type": "object", "properties": {"id": {"type": "string"}}, "required": ["id"]}
        act = {
            "type": "object", "required": ["id", "action"],
            "properties": {"id": {"type": "string"}, "action": {"enum": list(_ACTIONS)}},
        }
        found: dict[str, tuple[str, dict, str | None]] = {
            "servonaut_describe": ("What this connector is and can do.", nothing, "read"),
            "servonaut_list_servers": ("List the servers, a page at a time.", cursor, "read"),
        }
        capabilities = self._manifest.capabilities
        if "state" in capabilities:
            found["servonaut_server_state"] = ("Read one server's state.", one, "read")
        if any(item.startswith("power.") for item in capabilities):
            found["servonaut_power"] = ("Start, stop or reboot one server.", act, "write")
        for name, (function, schema) in self._tool_handlers.items():
            text = (function.__doc__ or name).strip().split("\n")[0]
            found[name] = (scrubber.line(text, 500), schema, self._manifest.tools[name])
        return found

    def _call(
        self, name: str, arguments: dict, gone: threading.Event | None = None,
    ) -> tuple[dict, bool]:
        """One tool call: the data to send and whether it failed. Never raises.

        ``gone`` is set when the caller no longer waits for the answer.
        """
        try:
            return self._answer(name, arguments, gone), False
        except ProviderError as error:
            return _failure(error), True
        except BaseException as error:  # noqa: B036 - nothing may reach the protocol
            self.log(f"{_stdio.describe_error(error, str(self._folder))} (in {name[:40]!r})")
            return {"error": {"code": "internal", "message": _FAILED}}, True

    def _answer(self, name: str, arguments: dict, gone: threading.Event | None) -> dict:
        if name not in self._tool_list():
            raise ProviderError("unsupported", "This connector has no such tool.")
        if name == "servonaut_describe":
            return self._describe()
        with self._lock:
            # A call that was given up while it waited must not act later.
            if gone is not None and gone.is_set():
                raise ProviderError("provider_unavailable", "The call was cancelled.")
            self._register_secrets()
            if name == "servonaut_list_servers":
                return self._list(arguments.get("cursor"))
            if name == "servonaut_server_state":
                return self._state(_server_id(arguments))
            if name == "servonaut_power":
                return self._power(_server_id(arguments), arguments.get("action"))
            return self._extra(name, arguments)

    def _list(self, cursor: Any) -> dict:
        if cursor is not None and not isinstance(cursor, str):
            raise ProviderError("conflict", "This listing is no longer open. List again.")
        return self._listings.page(cursor, self._handlers["list"])

    def _state(self, server_id: str) -> dict:
        state = self._handlers["state"](server_id)
        return {"state": state if state in STATES else "unknown"}

    def _power(self, server_id: str, action: Any) -> dict:
        if action not in _ACTIONS or f"power.{action}" not in self._manifest.capabilities:
            raise ProviderError("unsupported", "This connector can't do that.")
        self._handlers["power"](server_id, action)
        return {"accepted": True}

    def _extra(self, name: str, arguments: dict) -> dict:
        function, schema = self._tool_handlers[name]
        _tools.check_arguments(schema, arguments)
        result = function(**arguments)
        if result is None:
            result = {"ok": True}
        elif not isinstance(result, dict):
            result = {"result": result}
        data = scrubber.data(result)
        json.dumps(data, allow_nan=False)
        return data

    def _busy(self) -> bool:
        return self._lock.locked()

    def _reset(self) -> None:
        """Forget what earlier calls left behind; for tests."""
        self._listings.clear()
        self._logged.clear()
        self._unknown_words.clear()
        for client in self._apis:
            client._reset()


def _server_id(arguments: dict) -> str:
    """The id of a call. One that could change a request's path is refused."""
    value = arguments.get("id")
    unsafe = (
        not isinstance(value, str)
        or not 0 < len(value) <= 512
        or re.search(r"[\x00-\x20\x7f?#\\]|%2[eEfF]", value) is not None
        or any(part in (".", "..") for part in value.split("/"))
    )
    if unsafe:
        raise ProviderError("not_found", "There is no such server.")
    return value


def _failure(error: ProviderError) -> dict:
    found: dict = {"code": error.code, "message": scrubber.line(str(error.message), 500)}
    if error.retry_after_seconds is not None:
        # Rounded up, so that nobody asks too early.
        found["retry_after_seconds"] = math.ceil(error.retry_after_seconds * 10) / 10
    return {"error": found}


def _replace(source: str, target: Path) -> None:
    for attempt in range(5):
        try:
            os.replace(source, target)
            return
        except PermissionError:  # Windows: another process has the file open
            if attempt == 4:
                raise
            time.sleep(0.05)
