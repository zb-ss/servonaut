"""Write a Servonaut connector as a few plain functions.

    from servonaut_connector import Connector, Server
    connector = Connector(__name__)
"""
# First of all: nothing the author's code prints may reach the protocol.
from servonaut_connector import _stdio

_stdio.protect_if_starting()

from servonaut_connector._api import Answer, Api  # noqa: E402
from servonaut_connector._auth import (  # noqa: E402
    Auth,
    RequestToSign,
    basic,
    bearer,
    header,
    signed,
)
from servonaut_connector._connector import Connector  # noqa: E402
from servonaut_connector._errors import ProviderError, SetupError  # noqa: E402
from servonaut_connector._paging import by_cursor, by_link, by_offset, by_page  # noqa: E402
from servonaut_connector._records import Server  # noqa: E402

__all__ = [
    "Answer",
    "Api",
    "Auth",
    "Connector",
    "ProviderError",
    "RequestToSign",
    "Server",
    "SetupError",
    "basic",
    "bearer",
    "by_cursor",
    "by_link",
    "by_offset",
    "by_page",
    "header",
    "signed",
]
