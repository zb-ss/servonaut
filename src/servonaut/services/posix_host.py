"""Whether a server is known to use a POSIX shell.

A read-only command runs without asking only on such a server. The answer
comes from evidence Servonaut already holds and runs no command: the OS facts
in the server's memory. The OS module records the first word of ``uname -a``
as ``kernel`` (the kernel name, such as ``Linux`` or ``Darwin``). Instance rows
from the providers carry no field that states the operating system, so none
is used. Anything not shown to be POSIX counts as not known, and so does OS
memory that is past its time to live.
"""
from __future__ import annotations

import logging
from typing import Any, Mapping, Optional

logger = logging.getLogger(__name__)

# Kernel names of systems whose login shell is a POSIX shell by default.
_POSIX_KERNEL_NAMES = frozenset({
    "linux", "darwin", "freebsd", "openbsd", "netbsd", "dragonfly", "sunos",
})


def _os_facts(modules: Any) -> Optional[Mapping[str, Any]]:
    if not isinstance(modules, Mapping):
        return None
    stored = modules.get("os")
    observed = stored.get("observed") if isinstance(stored, Mapping) else None
    return observed if isinstance(observed, Mapping) else None


def posix_host(instance: Optional[Mapping[str, Any]], memory_service: Any) -> bool:
    """Does the fresh OS memory of *instance* name a POSIX kernel?

    True only when the OS module is within its time to live and its kernel
    name is one of :data:`_POSIX_KERNEL_NAMES`.
    """
    if not instance or memory_service is None:
        return False
    from servonaut.services.memory.provider import instance_provider

    instance_id = str(instance.get("id") or "").strip()
    if not instance_id:
        return False
    provider = instance_provider(instance)
    try:
        if memory_service.is_memory_disabled(instance_id, str(instance.get("name") or "")):
            return False
        stale = memory_service.stale_modules(instance_id, provider)
        if not isinstance(stale, (list, tuple, set, frozenset)) or "os" in stale:
            return False
        facts = _os_facts(memory_service.get_all_modules(instance_id, provider))
    except Exception:  # noqa: BLE001 — unsure means "not known"
        logger.debug("OS memory of %s could not be read", instance_id, exc_info=True)
        return False
    if facts is None:
        return False
    # The evidence is the kernel name from fresh OS memory: the OS probe runs
    # no command that tells login shells apart, so none is probed here.
    # Memory records no server address, so a re-pointed custom name is trusted
    # only until its OS memory goes stale.
    kernel = facts.get("kernel")
    return isinstance(kernel, str) and kernel.strip().lower() in _POSIX_KERNEL_NAMES
