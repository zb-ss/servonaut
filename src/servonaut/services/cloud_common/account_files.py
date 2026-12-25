"""The files a provider keeps for one account, beside the server cache.

A listing that fails shows the cache, so it must not keep the servers of
something an account no longer names. A file that cannot be changed is logged,
never raised.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Collection

from servonaut.config.accounts import account_cache_path
from servonaut.utils.atomic_file import write_json_atomic

logger = logging.getLogger(__name__)


def account_file(name: str, key: str) -> Path:
    """The file *name* of the account *key*, in the server cache's folder."""
    from servonaut.services.cache_service import CacheService

    base_path = str(Path(CacheService.CACHE_PATH).with_name(name))
    return Path(account_cache_path(base_path, key)).expanduser()


def delete_file(path: Path) -> None:
    """Remove *path*; a file that is not there is fine."""
    try:
        path.unlink(missing_ok=True)
    except OSError as exc:
        logger.warning("Failed to delete a cloud cache file: %s", type(exc).__name__)


def drop_rows_by_tag(path: Path, tag: str, values: Collection[str]) -> None:
    """Take out of a server cache the rows whose *tag* is one of *values*.

    The cache keeps its age. One that cannot be rewritten is deleted: better no
    cache than one that still shows the dropped servers.
    """
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        data["instances"] = [
            row for row in data["instances"]
            if row.get("tags", {}).get(tag) not in values
        ]
        # A kept problem text may be about something that is gone.
        data.pop("problem", None)
        write_json_atomic(path, data)
    except FileNotFoundError:
        return
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
        logger.warning("Failed to rewrite a cloud server cache: %s", type(exc).__name__)
        delete_file(path)
