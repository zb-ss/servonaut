"""The values that tell whose Azure this is, for hiding them on screen."""

from __future__ import annotations

from typing import TYPE_CHECKING, Tuple

from servonaut.config.azure_accounts import identifying_values

if TYPE_CHECKING:
    from servonaut.config.schema import AppConfig


def known_values(config: "AppConfig") -> Tuple[str, ...]:
    """Every account's ids and names from the config, without repeats.

    Accounts count whether or not Azure is switched on. Reads no file, and no
    client secret is among the values.
    """
    values = identifying_values(config)
    return tuple(dict.fromkeys((*values["ids"], *values["names"])))
