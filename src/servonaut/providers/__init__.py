"""Server providers: what each one is and how its rows are recognised."""

from __future__ import annotations

from servonaut.providers.descriptors import (
    AWS,
    BUILTIN_ONLY,
    NEVER_REGISTERED,
    SHARED,
    UNKNOWN,
    ProviderDescriptor,
    descriptor_for,
    families,
    is_aws_row,
    is_legacy_row,
    row_family,
    title_for,
)

__all__ = [
    "AWS",
    "BUILTIN_ONLY",
    "NEVER_REGISTERED",
    "SHARED",
    "UNKNOWN",
    "ProviderDescriptor",
    "descriptor_for",
    "families",
    "is_aws_row",
    "is_legacy_row",
    "row_family",
    "title_for",
]
