"""Route keys of personal Bitwarden SSH refs.

This is the single place that decides the key a ref lives under
(``/api/v1/me/instances/{provider}/{instance_id}/ssh-ref``). Cloud instances
use their lower-cased provider and their id; a row that names none is keyed,
under ``aws``, only when it is an EC2 instance.
A custom server uses provider ``custom`` and the id Servonaut Vault bindings
use, whatever its provider label says. Refs saved earlier for a custom server
labelled aws, ovh or hetzner live under ``{label}/custom-<name>``, and those
with no provider label (or ``custom``) under ``custom/custom-<name>`` (the
legacy key); it is still read and removed.

Kept import-light on purpose: heavier modules are imported inside functions so
this module can be imported from anywhere without cycles.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from typing import Any, Dict, Iterable, Mapping, NamedTuple, Optional

from servonaut.providers.descriptors import is_aws_row
from servonaut.utils.validation import (
    ValidationError,
    validate_provider,
    validate_server_id,
)

logger = logging.getLogger(__name__)

# The labels under which a custom server's ref was saved by earlier releases.
# Fixed: accepting another provider must not add a key to read or delete.
_LEGACY_LABELS = frozenset({"aws", "ovh", "hetzner"})
# The ids earlier releases could save a ref under: no other one has a legacy key.
_LEGACY_ID_RE = re.compile(r"[A-Za-z0-9_\-]{1,64}")


class RefKey(NamedTuple):
    provider: str
    instance_id: str


@dataclass(frozen=True)
class RefTarget:
    primary: RefKey
    legacy: Optional[RefKey] = None

    @property
    def keys(self) -> tuple[RefKey, ...]:
        if self.legacy is None:
            return (self.primary,)
        return (self.primary, self.legacy)


@dataclass(frozen=True)
class StoredRef:
    key: RefKey
    row: dict


class CustomRefsUnsupportedError(RuntimeError):
    """The service does not accept refs for custom servers yet."""


def ref_target(instance: Mapping[str, Any]) -> Optional[RefTarget]:
    """The key(s) for an inventory row, or None when it cannot hold a ref."""
    if not isinstance(instance, Mapping):
        return None
    raw_id = instance.get("id") or instance.get("instance_id")

    # A team-shared row copies the team's whole record, so it can say
    # ``is_custom`` and share a name with one of the user's own servers; it
    # never selects a personal custom-server key.
    if instance.get("is_custom") is True and instance.get("is_shared") is not True:
        from servonaut.services.vault.personal_targets import (
            CUSTOM_PROVIDER,
            custom_binding_id,
        )

        try:
            primary = RefKey(CUSTOM_PROVIDER, custom_binding_id(instance.get("name")))
        except ValueError:
            return None
        label = str(instance.get("provider") or "").strip().lower()
        # Earlier releases saved an unlabelled server under ``custom``.
        legacy: Optional[RefKey] = None
        if (
            (label in ("", CUSTOM_PROVIDER) or label in _LEGACY_LABELS)
            and isinstance(raw_id, str)
            and _LEGACY_ID_RE.fullmatch(raw_id)
        ):
            legacy = RefKey(label or CUSTOM_PROVIDER, raw_id)
        return RefTarget(primary, legacy)

    provider = str(instance.get("provider") or "")
    if not provider:
        if not is_aws_row({**instance, "id": raw_id}):
            return None
        provider = "aws"
    try:
        return RefTarget(
            RefKey(
                validate_provider(provider),
                validate_server_id(str(raw_id or "")),
            )
        )
    except ValidationError:
        return None


def rollup_index(rows: Iterable[Any]) -> Dict[RefKey, dict]:
    """Index roll-up rows by (lower-cased provider, instance id)."""
    index: Dict[RefKey, dict] = {}
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        key = RefKey(
            str(row.get("provider") or "").strip().lower(),
            str(row.get("instance_id") or ""),
        )
        index[key] = row  # type: ignore[assignment]
    return index


async def read_ref(service: Any, target: RefTarget) -> Optional[StoredRef]:
    """First stored ref among the target's keys (new key wins)."""
    for key in target.keys:
        row = await service.get_personal_instance_ref(key.provider, key.instance_id)
        if row is not None:
            return StoredRef(key, row)
    return None


async def save_ref(
    service: Any,
    target: RefTarget,
    ssh_credential_ref: Dict[str, Any],
    ssh_credential_provider: str,
) -> RefKey:
    """Save under the primary key; returns the key the ref now lives under."""
    from servonaut.services.api_client import APIError

    async def _put(key: RefKey) -> None:
        await service.put_personal_instance_ref(
            provider=key.provider,
            instance_id=key.instance_id,
            ssh_credential_ref=ssh_credential_ref,
            ssh_credential_provider=ssh_credential_provider,
        )

    try:
        await _put(target.primary)
    except APIError as exc:
        if exc.status != 404 or target.primary.provider != "custom":
            raise
        # A legacy key under ``custom`` is refused by the same service, so
        # only a differently-labelled legacy key is worth a second PUT.
        legacy = target.legacy
        if legacy is None or legacy.provider == target.primary.provider:
            raise CustomRefsUnsupportedError(
                "the service does not accept refs for custom servers"
            ) from exc
        await _put(legacy)
        return legacy

    if target.legacy is not None:
        try:
            await service.delete_personal_instance_ref(
                provider=target.legacy.provider,
                instance_id=target.legacy.instance_id,
            )
        except Exception as exc:  # noqa: BLE001 - best-effort cleanup
            logger.debug("legacy ref removal failed: %s", type(exc).__name__)
    return target.primary


async def delete_ref(service: Any, target: RefTarget) -> bool:
    """Delete under every key; the first failure is re-raised afterwards."""
    first_error: Optional[BaseException] = None
    deleted = False
    for key in target.keys:
        try:
            if await service.delete_personal_instance_ref(
                provider=key.provider, instance_id=key.instance_id
            ):
                deleted = True
        except Exception as exc:  # noqa: BLE001 - re-raised below
            if first_error is None:
                first_error = exc
    if first_error is not None:
        raise first_error
    return deleted
