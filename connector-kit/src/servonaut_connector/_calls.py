"""The calls of a connector, as the protocol and the test module make them."""

from __future__ import annotations

import contextlib
import json
import math
import os
import re
import threading
import time
from collections.abc import Iterator
from typing import Any

from servonaut_connector import _manifest, _stdio, _tools
from servonaut_connector._api import _UNSURE
from servonaut_connector._errors import ProviderError, SetupError
from servonaut_connector._records import STATE_RULE, STATES, Fault, Server, id_problem
from servonaut_connector._scrub import scrubber

_ACTIONS = ("start", "stop", "reboot")
# The app waits 30 seconds for a power action: its requests end before that.
_POWER_SECONDS = 25.0
# The app waits 20 seconds for a listing or a state read, then stops the process.
_CALL_SECONDS = 15.0
_PACKAGE = os.path.dirname(os.path.abspath(__file__)) + os.sep
_FAILED = "The connector failed. Its log says where."
_FAILED_AFTER = f"The provider took the request, then the connector failed. {_UNSURE}"
_CUT_FIELDS = ("name", "type", "region")
_SHOWN = 80


class Calls:
    """What :class:`~servonaut_connector.Connector` answers. Not used on its own."""

    _manifest: _manifest.Manifest
    _testing: bool  # set by the test module: mistakes are raised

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
        for name, (function, schema, _) in self._tool_handlers.items():
            text = (function.__doc__ or name).strip().split("\n")[0]
            found[name] = (scrubber.line(text, 500), schema, self._manifest.tools[name])
        return found

    def _call(
        self, name: str, arguments: dict, gone: threading.Event | None = None,
    ) -> tuple[dict, bool]:
        """One tool call: the data to send and whether it failed.

        ``gone`` is set when the caller no longer waits for the answer. Only in
        an author's tests does anything but an answer come out of it.
        """
        try:
            return self._answer(name, arguments, gone), False
        except ProviderError as error:
            return _failure(error), True
        except BaseException as error:  # noqa: B036 - nothing may reach the protocol
            if self._testing:
                raise
            self._log_failure(error, name)
            return {"error": {"code": "internal", "message": _FAILED}}, True

    def _log_failure(self, error: BaseException, name: str) -> None:
        self.log(f"{_stdio.describe_error(error, str(self._folder))} (in {name[:40]!r})")

    @contextlib.contextmanager
    def _limit(self, seconds: float) -> Iterator[None]:
        """No request of the call made inside lasts beyond ``seconds``."""
        self._ends = time.monotonic() + seconds
        try:
            yield
        finally:
            self._ends = None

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
        with self._limit(_CALL_SECONDS):
            return self._listings.page(cursor, self._handlers["list"])

    def _state(self, server_id: str) -> dict:
        with self._limit(_CALL_SECONDS):
            state = self._handlers["state"](server_id)
        if state not in STATES:
            raise SetupError(f"@connector.server_state: the {STATE_RULE}")
        return {"state": state}

    def _power(self, server_id: str, action: Any) -> dict:
        if action not in _ACTIONS or f"power.{action}" not in self._manifest.capabilities:
            raise ProviderError("unsupported", "This connector can't do that.")
        self._taken = False
        try:
            with self._limit(_POWER_SECONDS):
                self._carry_out(server_id, action)
        except ProviderError as error:
            # One the author raised says what happened; one of the helper does not.
            if self._taken and _by_helper(error):
                raise _outcome_open(error) from None
            raise
        except BaseException as error:  # noqa: B036 - as in _call
            if not self._taken or self._testing:
                raise
            self._log_failure(error, "servonaut_power")
            raise ProviderError("internal", _FAILED_AFTER) from None
        return {"accepted": True}

    def _carry_out(self, server_id: str, action: str) -> None:
        result = self._handlers["power"](server_id, action)
        if result is not None:
            # Never "accepted": it may be a refusal, or work that never ran.
            getattr(result, "close", lambda: None)()
            raise SetupError(
                "@connector.power must return nothing. Raise ProviderError when the "
                "provider refuses.",
            )

    def _extra(self, name: str, arguments: dict) -> dict:
        function, schema, free_text = self._tool_handlers[name]
        _tools.check_arguments(schema, arguments, free_text)
        result = function(**arguments)
        if result is None:
            result = {"ok": True}
        elif not isinstance(result, dict):
            result = {"result": result}
        data = scrubber.data(result)
        json.dumps(data, allow_nan=False)
        return data

    def _faults(self, server: Server, faults: list[Fault]) -> None:
        """Values of one server that don't fit: an error in tests, else a log line."""
        if self._testing:
            raise SetupError(_fault_text(server, faults[0]))
        for fault in faults:
            if fault.field in self._reported_fields:
                continue
            self._reported_fields.add(fault.field)
            if fault.field == "id":
                outcome = "The server is not listed."
            else:
                outcome = "It is cut." if fault.field in _CUT_FIELDS else "It is left out."
            self.log(f"list_servers: a server's {fault.field} {fault.problem}. {outcome}")


def _by_helper(error: BaseException) -> bool:
    """Whether the helper's own code raised ``error``, not the author's."""
    trace = error.__traceback__
    while trace is not None and trace.tb_next is not None:
        trace = trace.tb_next
    return trace is not None and trace.tb_frame.f_code.co_filename.startswith(_PACKAGE)


def _outcome_open(error: ProviderError) -> ProviderError:
    """The same failure after a change: no waiting time, which would invite a retry."""
    message = error.message
    if not message.endswith(_UNSURE):
        message = f"{message} {_UNSURE}"
    return ProviderError(error.code, message, status=error.status)


def _fault_text(server: Server, fault: Fault) -> str:
    def shown(value: Any) -> str:
        # Cleaned before it is quoted and shortened, or a secret could slip by.
        return repr(scrubber.clean(str(value))[:_SHOWN])

    return (
        f"Server {shown(server.id)} (name {shown(server.name)}): "
        f"{fault.field} {shown(fault.value)} {fault.problem}."
    )


def _server_id(arguments: dict) -> str:
    """The id of a call, by the same rule as a listed one."""
    value = arguments.get("id")
    if not isinstance(value, str) or id_problem(value):
        raise ProviderError("not_found", "There is no such server.")
    return value


def _failure(error: ProviderError) -> dict:
    found: dict = {"code": error.code, "message": scrubber.line(str(error.message), 500)}
    if error.retry_after_seconds is not None:
        # Rounded up, so that nobody asks too early.
        found["retry_after_seconds"] = math.ceil(error.retry_after_seconds * 10) / 10
    return {"error": found}
