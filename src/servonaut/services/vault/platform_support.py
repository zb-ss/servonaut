"""Whether the vault can work on this computer.

It can't on native Windows: its local files and its private SSH agent depend on
POSIX ownership and permissions. Linux, macOS and WSL are not affected.

This is the only place that asks. :class:`~.command_service.VaultCommandService`
and :class:`~.identity_store.IdentityStore` refuse to be built, so no vault
operation can start; the surfaces ask :func:`vault_unsupported` to say why and
to leave out controls that could not act.
"""
from __future__ import annotations

import sys

from .errors import VaultUserError

VAULT_UNSUPPORTED_CODE = "vault_unsupported_platform"
VAULT_UNSUPPORTED_MESSAGE = (
    "The vault isn't available on Windows yet. Open it with Servonaut on Linux or macOS."
)


class VaultUnsupportedPlatform(VaultUserError):
    """The vault was asked for on a computer where it can't work."""

    code = VAULT_UNSUPPORTED_CODE

    def __init__(self) -> None:
        super().__init__(VAULT_UNSUPPORTED_MESSAGE)


def vault_unsupported() -> bool:
    """True only on native Windows."""
    return sys.platform == "win32"


def require_vault_platform() -> None:
    """Refuse before anything is read, written, sent or asked."""
    if vault_unsupported():
        raise VaultUnsupportedPlatform()


def vault_missing_reason(otherwise: str) -> str:
    """Why there is no vault to use: the platform, else the caller's *otherwise*."""
    return VAULT_UNSUPPORTED_MESSAGE if vault_unsupported() else otherwise
