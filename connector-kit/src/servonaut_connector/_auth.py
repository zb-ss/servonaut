"""How requests are authenticated. These take setting keys, never values.

``connector.api(url, auth=bearer("token"))``
"""

from __future__ import annotations

import base64
from collections.abc import Callable, MutableMapping
from dataclasses import dataclass
from typing import TYPE_CHECKING

from servonaut_connector._errors import ProviderError, SetupError
from servonaut_connector._scrub import scrubber

if TYPE_CHECKING:
    from servonaut_connector._connector import Connector

_SIGNATURE_MIN = 16
_TOKEN_MIN = 8


@dataclass(frozen=True)
class RequestToSign:
    """A request before it is signed; your signing function sets ``headers``.

    ``def sign(request: RequestToSign) -> None:``
    """

    method: str
    url: str  # the provider's address, also in a test
    host: str
    path_and_query: str
    body: bytes
    headers: MutableMapping[str, str]


class Auth:
    """A way to sign in. Only ``bearer``, ``header``, ``basic`` and ``signed`` make one."""

    _keys: tuple[str, ...]  # settings it needs
    _apply: Callable[["Connector", RequestToSign], None]

    def __init__(self) -> None:
        raise SetupError("Make a sign-in with bearer(), header(), basic() or signed().")

    @classmethod
    def _made(
        cls, keys: tuple[str, ...], apply: Callable[["Connector", RequestToSign], None],
    ) -> "Auth":
        made = object.__new__(cls)
        made._keys, made._apply = keys, apply
        return made


def _value(connector: "Connector", key: str) -> str:
    """A setting as it can be sent in a header."""
    value = connector.setting(key)
    label = connector._manifest.settings[key].label
    if value is None:
        raise ProviderError("invalid_settings", f"The setting '{label}' is not set.")
    value = str(value).strip()
    if not value.isascii() or not value.isprintable():
        raise ProviderError(
            "invalid_settings", f"The setting '{label}' holds a character that can't be sent.",
        )
    return value


def _secret_value(connector: "Connector", key: str) -> str:
    value = _value(connector, key)
    scrubber.add(value)
    return value


def bearer(setting: str) -> Auth:
    """``Authorization: Bearer <the setting>``: ``auth=bearer("token")``."""

    def apply(connector: "Connector", request: RequestToSign) -> None:
        request.headers["Authorization"] = f"Bearer {_secret_value(connector, setting)}"

    return Auth._made((setting,), apply)


def header(name: str, setting: str) -> Auth:
    """The setting in a header of its own: ``auth=header("X-Api-Key", "token")``."""

    def apply(connector: "Connector", request: RequestToSign) -> None:
        request.headers[name] = _secret_value(connector, setting)

    return Auth._made((setting,), apply)


def basic(user_setting: str, password_setting: str) -> Auth:
    """HTTP basic sign-in: ``auth=basic("user", "password")``."""

    def apply(connector: "Connector", request: RequestToSign) -> None:
        user = _value(connector, user_setting)
        password = _secret_value(connector, password_setting)
        encoded = base64.b64encode(f"{user}:{password}".encode()).decode("ascii")
        scrubber.add(encoded)
        request.headers["Authorization"] = f"Basic {encoded}"

    return Auth._made((user_setting, password_setting), apply)


def _hide_header(value: str) -> None:
    """A header the author's function set, and the token in "Bearer <token>"."""
    if len(value) >= _SIGNATURE_MIN:
        scrubber.add_passing(value)
    _, _, token = value.partition(" ")
    if len(token) >= _TOKEN_MIN:
        scrubber.add_passing(token.strip())


def signed(sign: Callable[[RequestToSign], None]) -> Auth:
    """Your own signature: ``auth=signed(sign)``, where ``sign`` sets headers.

    Each header it sets is hidden from answers and logs, and so is what follows
    the first space in one, such as the token of ``Bearer <token>``.
    """

    def apply(connector: "Connector", request: RequestToSign) -> None:
        before = dict(request.headers)
        sign(request)
        for name, value in request.headers.items():
            if before.get(name) != value:
                _hide_header(value)

    return Auth._made((), apply)
