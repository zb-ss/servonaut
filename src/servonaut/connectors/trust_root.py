"""What a release of the app trusts about the connector marketplace.

These are pinned in the code and change with a release. A setting or an
environment variable may move where the files are fetched from, never the keys.

It stands outside the marketplace package so that the app can ask whether the
marketplace is open without loading it.
"""

from __future__ import annotations

from types import MappingProxyType
from typing import Mapping

#: Key id to the 32 bytes of an Ed25519 key that may sign a key list. Empty
#: until the marketplace has its key; while it is, nothing is fetched.
RECOVERY_KEYS: Mapping[str, bytes] = MappingProxyType({})

#: The lowest key list version this release uses; 0 for none.
MIN_KEYS_VERSION = 0

#: The addresses of packages in the index are built from this.
CANONICAL_ORIGIN = "https://connectors.servonaut.dev"
