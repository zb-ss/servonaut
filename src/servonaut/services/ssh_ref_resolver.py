"""SSH ref resolution chain: CA → native Vault → BW → local ~/.ssh.

Resolution order (matches the locked wire contract in bw_ssh_config_service):

    1. CA / native Vault — ``VaultCommandService.resolve_ssh()``
    2. Personal — ``BwSshConfigService.get_personal_instance_ref()``
    3. Team     — ``TeamService.get_team_server_ssh_ref()`` (only when
                  ``teams_supplier`` is set and the instance is a shared server)
    4. Local    — ``SSHService.get_key_path()`` / ``discover_key()``
    5. None     — if nothing matched

Any tier that raises an ``APIError`` (e.g. 403 Forbidden) is logged at
WARNING and skipped; the chain continues to the next tier.  A 404 from a
tier means "no ref stored" (not a failure) and also advances the chain.
"""

from __future__ import annotations

import inspect
import logging
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any, Callable, List, Literal, Optional

from servonaut.services.shared_servers import has_team_access, is_shared_row, team_key_fallback
from servonaut.utils.code_load import code_load_failure, code_load_failure_message

logger = logging.getLogger(__name__)

ResolutionSource = Literal["ca", "vault", "personal", "team", "local"]


@dataclass(frozen=True)
class ResolvedSshRef:
    """Result of :meth:`SshRefResolver.resolve`.

    Exactly one of (``item_id`` / ``local_key_path``) is populated,
    depending on ``source``.
    """

    source: ResolutionSource
    """Which tier produced this ref."""

    item_id: Optional[str] = None
    """Bitwarden item UUID.  Set when ``source`` is ``'personal'`` or ``'team'``."""

    vault_url: Optional[str] = None
    """Bitwarden vault URL from the ref payload.  May be ``None`` even for BW
    sources when the personal/global default is used."""

    collection_id: Optional[str] = None
    """Bitwarden collection UUID from the ref payload.  Optional."""

    local_key_path: Optional[str] = None
    """Absolute path to an ``~/.ssh`` key file.  Set only when ``source`` is
    ``'local'``."""

    team_slug: Optional[str] = None
    """Team slug.  Set only when ``source`` is ``'team'``."""

    server_id: Optional[str] = None
    """SharedServer row id used to fetch the team ref.  Set only when
    ``source`` is ``'team'``."""

    vault_id: Optional[str] = None
    """Native vault id for ``'vault'`` sources."""

    vault_item_id: Optional[str] = None
    """Native vault item id for ``'vault'`` sources."""

    login_user: Optional[str] = None
    """Signed binding login for a native vault or CA source."""

    host_keys: Optional[list[str]] = None
    """Signed host-key pins associated with a native vault binding."""

    binding: Optional[dict[str, Any]] = None
    """The verified native binding, never an unverified server payload."""

    lease: Any = None
    """Opaque runtime-owned connection lease for native vault or CA access."""

    identity_agent: Optional[str] = None
    identity_file: Optional[str] = None
    certificate_path: Optional[str] = None
    known_hosts_path: Optional[str] = None
    public_key: Optional[str] = None


class VaultResolutionError(RuntimeError):
    """A configured native Vault credential could not be resolved safely.

    The message is written by the resolver and never holds server text, so it
    is safe to show when no more specific cause is available.
    """

    user_message_safe = True


class SshRefResolver:
    """Walk personal → team → local to resolve an SSH credential for an instance.

    The resolver is *defensive by design*: API errors from any tier are caught,
    logged at WARNING, and the chain continues.  Only a 404 (no ref stored) is
    treated as "tier has nothing" and silently advances to the next.

    Args:
        bw_ssh_config_service: :class:`BwSshConfigService` instance (personal tier).
        team_service: :class:`TeamService` instance (team tier).
        ssh_service: :class:`SSHService` instance (local fallback).
        teams_supplier: Zero-arg callable that returns the list of teams the
            caller belongs to (used to iterate the team tier).  When ``None``
            the team tier is entirely skipped.
    """

    def __init__(
        self,
        bw_ssh_config_service: object,
        team_service: object,
        ssh_service: object,
        teams_supplier: Optional[Callable[[], List[dict]]] = None,
        vault_runtime: object | None = None,
    ) -> None:
        self._bw = bw_ssh_config_service
        self._team_svc = team_service
        self._ssh_svc = ssh_service
        self._teams_supplier = teams_supplier
        self._vault_runtime = vault_runtime

    async def resolve(self, instance: dict) -> Optional[ResolvedSshRef]:
        """Resolve an SSH credential for *instance*.

        Args:
            instance: Servonaut instance dict with at minimum ``'id'``.  The
                ``'provider'`` key, lowercased, is used for the personal
                tier; when absent, only an EC2 instance is looked up, under
                ``'aws'``.  Custom servers are looked up under provider
                ``custom`` and the Vault-binding route id; one labelled
                aws/ovh/hetzner is also read under its earlier key.  Rows of
                other providers skip the personal tier.

        Returns:
            :class:`ResolvedSshRef` from the first tier that matches, or
            ``None`` if no tier could resolve a credential.
        """
        # --- Tier 1/2: certificate then native-vault binding ---
        ref = await self._try_native(instance)
        if ref is not None:
            return ref

        # --- Tier 3: personal BW ref ---
        ref = await self._try_personal(instance)
        if ref is not None:
            return ref

        # --- Tier 4: team BW ref ---
        ref = await self._try_team(instance)
        if ref is not None:
            return ref

        # --- Tier 3: local ~/.ssh fallback ---
        ref = self._try_local(instance)
        if ref is not None:
            return ref

        return None

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    async def _try_native(self, instance: dict) -> Optional[ResolvedSshRef]:
        """Ask the Vault runtime to resolve a verified CA or native binding.

        The runtime owns network reads, identity pins, ciphertext decryption,
        and the private-agent lifetime.  A shared-server row's
        ``credential_binding`` is supplied in *instance*, so this path never
        performs a second Team-service fetch merely to discover it.
        """
        binding = instance.get("credential_binding")
        binding_present = (
            isinstance(binding, Mapping)
            and binding.get("source") == "servonaut_vault"
        )
        if instance.get("is_hetzner_robot") and not binding_present:
            return None  # The companion does not accept Robot personal binding targets.
        if self._vault_runtime is None:
            if binding_present:
                from servonaut.services.vault.platform_support import vault_missing_reason

                raise VaultResolutionError(vault_missing_reason("native Vault runtime is unavailable"))
            return None
        resolver = getattr(self._vault_runtime, "resolve_ssh", None)
        if not callable(resolver):
            if binding_present:
                raise VaultResolutionError("native Vault runtime is unavailable")
            return None
        try:
            result = resolver(instance)
            lease = await result if inspect.isawaitable(result) else result
        except Exception as exc:  # A configured native binding fails closed.
            if failure := code_load_failure(exc):
                raise VaultResolutionError(code_load_failure_message(failure)) from exc
            # Imported here, like the rest of the vault: not everyone who resolves a key uses it.
            from servonaut.services.vault.app_update import find_app_update
            from servonaut.services.vault.errors import vault_failure_reason

            if newer := find_app_update(exc):
                raise VaultResolutionError(vault_failure_reason(newer)) from exc
            raise VaultResolutionError("Native Vault SSH credential could not be verified") from exc
        if lease is None:
            if binding_present:
                raise VaultResolutionError("Native Vault SSH credential is unavailable")
            return None
        source = getattr(lease, "source", None)
        if isinstance(lease, dict):
            source = lease.get("source", source)
        if source not in {"ca", "vault"}:
            if binding_present:
                raise VaultResolutionError("Native Vault SSH credential returned an invalid source")
            logger.warning("Native Vault SSH resolution returned an invalid source")
            return None

        def value(name: str, default: Any = None) -> Any:
            return lease.get(name, default) if isinstance(lease, dict) else getattr(lease, name, default)

        identity_file = value("identity_file")
        if not isinstance(identity_file, str) or not identity_file:
            raise VaultResolutionError("Native Vault SSH credential is missing its public identity file")
        binding = value("binding")
        if binding is not None and not isinstance(binding, dict):
            if binding_present:
                raise VaultResolutionError("Native Vault SSH credential returned an invalid binding")
            logger.warning("Native Vault SSH resolution returned an invalid binding")
            return None
        return ResolvedSshRef(
            source=source,
            vault_id=value("vault_id"),
            vault_item_id=value("vault_item_id", value("item_id")),
            login_user=value("login_user"),
            host_keys=list(value("host_keys", []) or []),
            binding=binding,
            team_slug=value("team_slug", instance.get("team_slug")),
            server_id=value("server_id", instance.get("shared_server_id") or instance.get("id")),
            lease=lease,
            identity_agent=value("identity_agent"),
            identity_file=identity_file,
            certificate_path=value("certificate_path"),
            known_hosts_path=value("known_hosts_path"),
            public_key=value("public_key"),
        )

    async def _try_personal(self, instance: dict) -> Optional[ResolvedSshRef]:
        """Attempt resolution via the personal BW ref endpoint.

        Keying comes from :func:`servonaut.services.ssh_ref_keying.ref_target`.
        Cloud rows use their lower-cased provider (``aws`` for an EC2 instance
        that names none) and id.
        A custom server is looked up under provider ``custom`` and the route id
        Vault bindings use; one labelled aws, ovh or hetzner is also read under
        its earlier key when the new key holds nothing.

        Skips silently when:
        - the row cannot hold a ref (other providers, invalid ids).
        - The API returns 404 (no ref stored).

        Logs a WARNING and skips when the API returns any other error.
        """
        from servonaut.services.api_client import APIError
        from servonaut.services.ssh_ref_keying import read_ref, ref_target

        target = ref_target(instance)
        if target is None:
            return None
        provider, instance_id = target.primary

        try:
            stored = await read_ref(self._bw, target)
        except APIError as exc:
            logger.warning(
                "Personal BW ref lookup failed for %s/%s (status=%s): %s",
                provider,
                instance_id,
                exc.status,
                exc.message,
            )
            return None
        except Exception as exc:  # noqa: BLE001
            logger.warning(
                "Unexpected error in personal BW ref lookup for %s/%s: %s",
                provider,
                instance_id,
                exc,
            )
            return None

        payload = stored.row if stored is not None else None

        if payload is None:
            # 404 → no ref stored; advance to next tier
            return None

        # Old server payloads did not carry a provider.  They remain valid
        # Bitwarden refs; a present non-Bitwarden provider must never invoke
        # the ``bw`` binary, because its item id is not a Bitwarden item.
        provider_name = payload.get("ssh_credential_provider")
        if provider_name is not None and provider_name != "bitwarden_pm":
            return None
        cred_ref = payload.get("ssh_credential_ref") or {}
        if not isinstance(cred_ref, dict) or not cred_ref.get("item_id"):
            return None
        return ResolvedSshRef(
            source="personal",
            item_id=cred_ref.get("item_id"),
            vault_url=cred_ref.get("vault_url"),
            collection_id=cred_ref.get("collection_id"),
            local_key_path=None,
            team_slug=None,
            server_id=None,
        )

    async def _try_team(self, instance: dict) -> Optional[ResolvedSshRef]:
        """Attempt resolution via team BW ref endpoints.

        Only attempted when ``teams_supplier`` is set and the instance carries
        ``is_shared=True`` plus ``team_slug``.  Iterates all teams and returns
        the first hit.
        """
        from servonaut.services.api_client import APIError

        if self._teams_supplier is None:
            return None

        is_shared = instance.get("is_shared") is True
        if not is_shared:
            return None

        team_slug = instance.get("team_slug")
        if not team_slug:
            return None

        server_id = instance.get("shared_server_id") or instance.get("id")
        if not server_id:
            return None

        try:
            teams: List[dict] = self._teams_supplier()
        except Exception as exc:  # noqa: BLE001
            logger.warning("teams_supplier() raised: %s", exc)
            return None

        for team in teams:
            slug = team.get("slug") or team.get("name")
            if slug != team_slug:
                continue
            try:
                payload = await self._team_svc.get_team_server_ssh_ref(slug, str(server_id))
            except APIError as exc:
                logger.warning(
                    "Team BW ref lookup failed for %s/servers/%s (status=%s): %s",
                    slug,
                    server_id,
                    exc.status,
                    exc.message,
                )
                continue
            except Exception as exc:  # noqa: BLE001
                logger.warning(
                    "Unexpected error in team BW ref lookup for %s/%s: %s",
                    slug,
                    server_id,
                    exc,
                )
                continue

            if payload is None:
                continue

            provider_name = payload.get("ssh_credential_provider")
            if provider_name is not None and provider_name != "bitwarden_pm":
                continue
            cred_ref = payload.get("ssh_credential_ref") or {}
            if not isinstance(cred_ref, dict) or not cred_ref.get("item_id"):
                continue
            return ResolvedSshRef(
                source="team",
                item_id=cred_ref.get("item_id"),
                vault_url=cred_ref.get("vault_url"),
                collection_id=cred_ref.get("collection_id"),
                local_key_path=None,
                team_slug=slug,
                server_id=str(server_id),
            )

        return None

    def _try_local(self, instance: dict) -> Optional[ResolvedSshRef]:
        """Attempt resolution via local ``~/.ssh`` discovery.

        Resolution order:

        1. ``instance['ssh_key']`` — when present and pointing at an existing
           path on disk.  Custom servers (and Hetzner instances) carry the
           key path directly on the instance dict; the AWS-style
           ``get_key_path`` / ``discover_key`` lookups can't find these
           because ``instance['key_name']`` for a custom server is itself
           the full path, not an AWS key-pair name.
        2. ``get_key_path(instance_id)`` — checks ``instance_keys`` map then
           ``config.default_key``.
        3. ``discover_key(key_name)`` — globs ``~/.ssh`` for AWS key-pair
           naming patterns.
        """
        from pathlib import Path

        direct = instance.get("ssh_key")
        if instance.get("is_hetzner_robot"):
            direct = self._ssh_svc.get_key_path(str(instance.get("id") or ""), account_default=direct)
        if direct:
            try:
                expanded = Path(str(direct)).expanduser()
                if expanded.exists():
                    return ResolvedSshRef(
                        source="local",
                        item_id=None,
                        vault_url=None,
                        collection_id=None,
                        local_key_path=str(expanded),
                        team_slug=None,
                        server_id=None,
                    )
            except (OSError, ValueError) as exc:
                logger.debug("instance['ssh_key']=%r not usable: %s", direct, exc)

        instance_id = str(instance.get("id") or "")
        key_path: Optional[str] = None

        if instance_id:
            try:
                key_path = self._ssh_svc.get_key_path(instance_id)
            except Exception as exc:  # noqa: BLE001
                logger.debug("get_key_path(%r) raised: %s", instance_id, exc)

        if not key_path:
            key_name = instance.get("key_name")
            if key_name:
                try:
                    key_path = self._ssh_svc.discover_key(key_name)
                except Exception as exc:  # noqa: BLE001
                    logger.debug("discover_key(%r) raised: %s", key_name, exc)

        if not key_path:
            return None

        return ResolvedSshRef(
            source="local",
            item_id=None,
            vault_url=None,
            collection_id=None,
            local_key_path=key_path,
            team_slug=None,
            server_id=None,
        )


async def resolve_target(
    resolver: Any, instance: dict, team_rows: Iterable[Mapping[str, Any]] = (),
) -> tuple[dict, Optional[ResolvedSshRef]]:
    """``(row, ref)``: *resolver*'s :meth:`SshRefResolver.resolve` for
    *instance*, with a team's key as a fallback.

    When nothing resolves for a server of the user's own whose key pair
    they have no key for here, and a team in *team_rows* shares the same
    server with its vault key or SSH certificate, *row* is that team's row
    and *ref* its credential (see ``shared_servers.team_key_fallback``): the
    connection then goes where the team's key points, with its login.
    Otherwise *row* is *instance*.

    Raises:
        Exception: as :meth:`SshRefResolver.resolve`; a team's configured
            vault key that cannot be used fails closed here too.
    """
    resolved = await resolver.resolve(instance)
    if resolved is not None:
        return instance, resolved
    team = team_key_fallback(instance, team_rows, None)
    if team is None:
        return instance, None
    resolved = await resolver.resolve(team)
    if resolved is None:
        return instance, None
    return team, resolved


def _team_with_key(
    instance: Mapping[str, Any], team_rows: Iterable[Mapping[str, Any]],
) -> Optional[dict]:
    """The team row whose key applies to *instance*: its own row, or the one an own server falls back to."""
    if is_shared_row(instance):
        return dict(instance) if has_team_access(instance) else None
    return team_key_fallback(instance, team_rows, None)


def _identity_needed_message(team: Optional[Mapping[str, Any]], surface: str) -> str:
    """What to do when a team's key needs this computer's Vault identity.

    *surface* is ``"tui"`` (names the Vault screen), ``"cli"`` (names the
    command) or ``"any"`` (both, for code that serves every surface).
    """
    label = str((team or {}).get("team_name") or (team or {}).get("team_slug") or "").strip()
    who = f"Team {label}" if label else "A team"
    from servonaut.services.vault import platform_support

    if platform_support.vault_unsupported():
        return f"{who} shares this server with its own key. {platform_support.VAULT_UNSUPPORTED_MESSAGE}"
    lead = f"{who} shares this server with its own key, which needs this computer's Servonaut Vault identity"
    if surface == "cli":
        return f"{lead}: set it up with `servonaut vault setup` (or unlock it), then connect again."
    if surface == "any":
        return (f"{lead}: set it up (or unlock it) on Servonaut's Vault screen or with "
                "`servonaut vault setup`, then try again.")
    return f"{lead}. Open Vault and choose Setup (or unlock it there), then connect again."


def team_key_hint(
    instance: Mapping[str, Any], team_rows: Iterable[Mapping[str, Any]], vault_runtime: Any,
    surface: str = "cli",
) -> Optional[str]:
    """What to do when no key resolved for *instance* but a team's key could have.

    A team's vault key or SSH certificate (on the team's row, or the one a
    server of the user's own falls back to) needs a Servonaut Vault identity
    on this computer. Without an unlocked one, the advice to place a key in
    ``~/.ssh`` is the wrong one. None when no team key applies or the vault
    identity is ready (then the team gives this user no access here).
    *surface* is ``"cli"`` (names the command) or ``"tui"`` (names the screen).
    """
    team = _team_with_key(instance, team_rows)
    if team is None or getattr(vault_runtime, "is_unlocked", False) is True:
        return None
    return _identity_needed_message(team, surface)


def _lacks_vault_identity(exc: BaseException) -> bool:
    """Whether *exc*, or a cause it was raised from, says no Vault identity is unlocked here."""
    from servonaut.services.vault.team_vault_client import VaultIdentityMissingError

    seen: set[int] = set()
    current: Optional[BaseException] = exc
    while current is not None and id(current) not in seen:
        if isinstance(current, VaultIdentityMissingError):
            return True
        seen.add(id(current))
        current = current.__cause__
    return False


def native_failure_message(
    exc: BaseException, instance: Mapping[str, Any], team_rows: Iterable[Mapping[str, Any]] = (),
    *, surface: str = "tui", lead: str = "The configured Vault SSH credential could not be used",
    vault_advice: bool = True,
) -> str:
    """The sentence shown when resolving a native Vault credential for *instance* failed with *exc*.

    A missing or locked Vault identity names the next step for *surface*
    (``"tui"``, ``"cli"`` or ``"any"``); anything else reads ``"<lead> (<reason>)."``,
    with a reason that is never a Python class name.
    """
    from servonaut.services.vault.errors import vault_failure_reason

    if _lacks_vault_identity(exc):
        return _identity_needed_message(_team_with_key(instance, team_rows), surface)
    suffix = " Open Vault to unlock or approve this device." if surface == "tui" and vault_advice else ""
    return f"{lead} ({vault_failure_reason(exc)}).{suffix}"
