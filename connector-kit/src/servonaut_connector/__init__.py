"""Write a Servonaut connector as a few plain functions.

    from servonaut_connector import Connector, Server
    connector = Connector(__name__)
"""
# First of all: nothing the author's code prints may reach the protocol.
from servonaut_connector import _stdio

_stdio.protect_if_starting()

from servonaut_connector._auth import basic, bearer, header, signed  # noqa: E402
from servonaut_connector._connector import Connector  # noqa: E402
from servonaut_connector._errors import ProviderError  # noqa: E402
from servonaut_connector._paging import by_cursor, by_link, by_offset, by_page  # noqa: E402
from servonaut_connector._records import Server  # noqa: E402

__all__ = [
    "Connector",
    "ProviderError",
    "Server",
    "basic",
    "bearer",
    "by_cursor",
    "by_link",
    "by_offset",
    "by_page",
    "header",
    "signed",
]
