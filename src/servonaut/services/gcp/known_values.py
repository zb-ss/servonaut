"""The values that tell whose Google Cloud this is, for hiding them on screen.

The config names the projects; the identity of a service account is only in
its key file, so this module reads the key files. It does that through the
guarded reader of :mod:`servonaut.services.gcp.auth`, which opens nothing but a
small regular file.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Tuple

from servonaut.config.gcp_accounts import configured_gcp_accounts, identifying_values
from servonaut.services.gcp.auth import key_file_summary
from servonaut.services.gcp.errors import GcpError

if TYPE_CHECKING:
    from servonaut.config.schema import AppConfig


def known_values(config: "AppConfig") -> Tuple[str, ...]:
    """Every account's project ids and key file identity, without repeats.

    Accounts count whether or not Google Cloud is switched on. Reads files, so
    a caller on the UI thread should run it on a worker. A key file that cannot
    be used gives no identity; this never raises for one.
    """
    identities = [
        _identity(account.credentials_path)
        for account in configured_gcp_accounts(config)
        if account.credentials_path
    ]
    return identifying_values(config, identities)


def _identity(path: str) -> str:
    """The key file's service account e-mail, or ``""``."""
    try:
        return key_file_summary(path).identity
    except GcpError:
        return ""
