"""Choose the interface language before the screens are imported."""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path

from ._lookup import ENGLISH, active_language, install_language

logger = logging.getLogger(__name__)

LANGUAGE_VARIABLE = "SERVONAUT_LANGUAGE"
MAX_CONFIG_BYTES = 10 * 1024 * 1024


def _configured_language(config_path: Path | None) -> str | None:
    """Read the ``language`` key without loading, migrating or writing config."""
    # Imported here so the translation functions stay free of other modules.
    from servonaut.config.manager import CONFIG_PATH

    try:
        path = Path(config_path).expanduser() if config_path else CONFIG_PATH
        if not path.is_file():
            return None
        with path.open("rb") as stream:
            data = stream.read(MAX_CONFIG_BYTES + 1)
        if len(data) > MAX_CONFIG_BYTES:
            logger.warning("Config file is too large to read the language from")
            return None
        config = json.loads(data.decode("utf-8-sig"))
    except (OSError, ValueError, RuntimeError) as exc:
        logger.warning("Cannot read the language setting (%s)", type(exc).__name__)
        return None
    language = config.get("language") if isinstance(config, dict) else None
    return language if isinstance(language, str) else None


def install_configured_language(config_path: Path | None) -> str:
    """Install the language from the environment or the config file.

    Args:
        config_path: The ``--config`` file, or None for the default one.

    Returns:
        The code of the language now active.
    """
    code = os.environ.get(LANGUAGE_VARIABLE) or _configured_language(config_path)
    install_language(code or ENGLISH)
    return active_language()
