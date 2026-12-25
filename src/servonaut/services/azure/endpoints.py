"""Where Azure is, and which addresses may receive a token or a secret.

Each cloud has its own sign-in host and management (ARM) address. Both can be
redirected with an environment variable under the rule of
:mod:`servonaut.utils.endpoints`; the token's scope always names the real ARM
address.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urlsplit

from servonaut.utils.endpoints import (
    EndpointOverrideError,
    endpoint_or_default,
    validate_endpoint_url,
)

API_URL_ENV = "SERVONAUT_AZURE_API_URL"
LOGIN_URL_ENV = "SERVONAUT_AZURE_LOGIN_URL"

# The response shapes the backend reads are those of these API versions.
COMPUTE_API_VERSION = "2025-04-01"
RESOURCE_GRAPH_API_VERSION = "2024-04-01"
SUBSCRIPTIONS_API_VERSION = "2022-12-01"
AUTHORIZATION_API_VERSION = "2022-04-01"

_DEFAULT_PORTS = {"http": 80, "https": 443}


@dataclass(frozen=True)
class Cloud:
    name: str
    login_host: str
    arm_url: str


_CLOUDS: Dict[str, Cloud] = {
    entry.name: entry
    for entry in (
        Cloud("public", "login.microsoftonline.com", "https://management.azure.com"),
        Cloud("usgov", "login.microsoftonline.us", "https://management.usgovcloudapi.net"),
        Cloud("china", "login.chinacloudapi.cn", "https://management.chinacloudapi.cn"),
    )
}


def cloud(name: str) -> Cloud:
    """The cloud called *name*: ``public``, ``usgov`` or ``china``.

    Raises:
        ValueError: Any other name, also an empty one: the config hands over an
            empty name for one it does not know, and a guess could send a
            client secret to the sign-in host of the wrong cloud.
    """
    found = _CLOUDS.get(name)
    if found is None:
        raise ValueError("The Azure cloud must be public, usgov or china.")
    return found


def arm_url(cloud_name: str) -> str:
    """The management address, without a trailing slash.

    Raises:
        ValueError: The cloud name is unknown (see :func:`cloud`).
        EndpointOverrideError: The override is not an acceptable URL.
    """
    return endpoint_or_default(API_URL_ENV, cloud(cloud_name).arm_url)


def login_url(cloud_name: str) -> str:
    """The sign-in address, without a trailing slash.

    Raises:
        ValueError: The cloud name is unknown (see :func:`cloud`).
        EndpointOverrideError: The override is not an acceptable URL.
    """
    return endpoint_or_default(LOGIN_URL_ENV, f"https://{cloud(cloud_name).login_host}")


def token_scope(cloud_name: str) -> str:
    """The scope of a management token. An override never changes it.

    Raises:
        ValueError: The cloud name is unknown (see :func:`cloud`).
    """
    return f"{cloud(cloud_name).arm_url}/.default"


def same_origin(url: str, base: str) -> bool:
    """Whether *url* has the scheme, host and port of *base*.

    For addresses that an answer names (a next page, an operation): the token
    follows one only when this is true. Anything an HTTP client could read
    differently from this check is refused.
    """
    wanted = _origin(base)
    return wanted is not None and _origin(url) == wanted


def _origin(url: Any) -> Optional[Tuple[str, str, int]]:
    if not isinstance(url, str):
        return None
    try:
        parts = urlsplit(validate_endpoint_url(url, source="address", allow_query=True))
    except EndpointOverrideError:
        return None
    scheme = parts.scheme.lower()
    port = parts.port if parts.port is not None else _DEFAULT_PORTS[scheme]
    return scheme, parts.hostname or "", port
