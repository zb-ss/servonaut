"""Whether a server is known to use a POSIX shell.

A read-only command runs without asking only on such a server. The answer
comes from evidence Servonaut already holds and runs no command: the OS facts
in the server's memory. Instance rows from the providers carry no field that
states the operating system, so none is used. Anything not shown to be POSIX
counts as not known.
"""
from __future__ import annotations

import logging
import re
from typing import Any, Mapping, Optional

logger = logging.getLogger(__name__)

# Kernel or system names of environments that run on Windows.
_NOT_POSIX_MARKERS = ("windows", "mingw", "msys", "cygwin")
# A kernel release as ``uname -r`` prints it (5.15.0-91, 13.2-RELEASE, 23.1.0).
_KERNEL_RELEASE = re.compile(r"^\d+\.\d+")


def _os_facts(modules: Any) -> Optional[Mapping[str, Any]]:
    if not isinstance(modules, Mapping):
        return None
    stored = modules.get("os")
    observed = stored.get("observed") if isinstance(stored, Mapping) else None
    return observed if isinstance(observed, Mapping) else None


def posix_host(instance: Optional[Mapping[str, Any]], memory_service: Any) -> bool:
    """Does the stored OS memory of *instance* show a POSIX system?

    True when the OS module recorded a kernel release (the probe's ``uname``
    ran) or a distribution id, and none of the recorded names is a Windows environment.
    """
    if not instance or memory_service is None:
        return False
    from servonaut.services.memory.provider import instance_provider

    instance_id = str(instance.get("id") or "").strip()
    if not instance_id:
        return False
    try:
        if memory_service.is_memory_disabled(instance_id, str(instance.get("name") or "")):
            return False
        facts = _os_facts(memory_service.get_all_modules(instance_id, instance_provider(instance)))
    except Exception:  # noqa: BLE001 — unsure means "not known"
        logger.debug("OS memory of %s could not be read", instance_id, exc_info=True)
        return False
    if facts is None:
        return False
    names = [str(facts.get(key) or "") for key in ("kernel", "machine", "id", "pretty_name")]
    if any(marker in name.lower() for name in names for marker in _NOT_POSIX_MARKERS):
        return False
    kernel = str(facts.get("kernel") or "")
    return bool(_KERNEL_RELEASE.match(kernel) or str(facts.get("id") or "").strip())
