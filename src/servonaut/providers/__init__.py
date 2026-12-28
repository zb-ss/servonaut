"""Server providers: what each one is and how its rows are recognised.

Importing this package registers the contract providers that ship with the app.
"""

from __future__ import annotations

from servonaut.providers.builtin import register_builtin
from servonaut.providers.descriptors import (
    AWS,
    BUILTIN_ONLY,
    FAMILY_MAX_LENGTH,
    FAMILY_RE,
    NEVER_REGISTERED,
    SHARED,
    UNKNOWN,
    ProviderAccount,
    ProviderDescriptor,
    accounts_source,
    descriptor_for,
    families,
    is_aws_row,
    is_legacy_row,
    register_provider,
    registered,
    row_family,
    title_for,
    unregister_provider,
)

__all__ = [
    "AWS",
    "BUILTIN_ONLY",
    "FAMILY_MAX_LENGTH",
    "FAMILY_RE",
    "NEVER_REGISTERED",
    "SHARED",
    "UNKNOWN",
    "ProviderAccount",
    "ProviderDescriptor",
    "accounts_source",
    "descriptor_for",
    "families",
    "is_aws_row",
    "is_legacy_row",
    "register_builtin",
    "register_provider",
    "registered",
    "row_family",
    "title_for",
    "unregister_provider",
]

register_builtin()
