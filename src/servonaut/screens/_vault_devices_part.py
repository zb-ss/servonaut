"""The Vault screen's part in adding a computer with the newer format."""
from __future__ import annotations

import asyncio
import logging
from collections.abc import Mapping, Sequence
from typing import Any, Optional

from textual.screen import ModalScreen

from servonaut.i18n import tr, trn
from servonaut.services.api_client import VaultFormatRequiredError
from servonaut.services.vault.display import NAME_LENGTH, quoted_person, shown_text
from servonaut.services.vault.errors import refusal_code

logger = logging.getLogger(__name__)


def _format_refusal(exc: BaseException) -> Optional[VaultFormatRequiredError]:
    """The service's "newer format needed" behind *exc*, through intentional wrappers."""
    seen: set[int] = set()
    current: Optional[BaseException] = exc
    while current is not None and id(current) not in seen:
        if isinstance(current, VaultFormatRequiredError):
            return current
        seen.add(id(current))
        current = current.__cause__
    return None


def adding_refusal(exc: BaseException) -> Optional[str]:
    """The sentence for a refused adding of this computer; None for any other failure."""
    code = refusal_code(exc)
    if code in ("approval_not_offered", "approval_unavailable"):
        return tr("This computer can't be added from this version of Servonaut yet. Use your identity "
                  "recovery key instead.")
    format_refusal = _format_refusal(exc)
    if format_refusal is not None and format_refusal.missing_library:
        return None  # an update alone would not help: the service's own words say what would
    if code == "format1_approval" or (format_refusal is not None and format_refusal.reason == "approver_outdated"):
        return tr("The computer you approve on needs a newer Servonaut. Update it, then start again.")
    if format_refusal is not None:
        return tr("Update Servonaut on this computer first, then start again.")
    if code in ("approval_invalid", "approval_changed", "pins_invalid"):
        return tr("This computer was not added: what the approving computer sent was incomplete or changed. "
                  "Start again.")
    return None


class NewerDevicesPart:
    """Approves a computer and decides what was handed over to this one."""

    SHOWN: tuple[str, ...] = ()

    async def _decide_differences(self, conflicts: Sequence[Any]) -> Optional[list[Any]]:
        """Show every differing entry at once and give the ones to take over."""
        # Imported here: the screens of this part import the Vault screen's module.
        from servonaut.screens.vault_add_computer import VaultDifferencesScreen
        from servonaut.screens.vault_recovery_keys import answer_of

        vault_names, members = await self._names_for(conflicts)
        saved = getattr(self._service(), "computer_keys_saved", None)
        dialog = VaultDifferencesScreen(
            conflicts, added=saved != "owed", scrub=self.scrub_text, person=self._shown_person,
            vault_names=vault_names, members=members)
        return list(await answer_of(self.app, dialog) or [])

    async def _names_for(self, conflicts: Sequence[Any]) -> tuple[dict[str, str], dict[str, tuple[str, str]]]:
        """The vault names and the members' names and addresses, as far as they can be read in time.

        Plain reads of the lists only: nothing that checks, pins or notes anything
        while the person is still being asked what to trust.
        """
        vaults = {conflict.name for conflict in conflicts if conflict.kind == "vault"}
        users = {conflict.name for conflict in conflicts if conflict.kind in ("identity", "keys")}
        vault_names: dict[str, str] = {}
        members: dict[str, tuple[str, str]] = {}
        if not vaults and not users:
            return vault_names, members
        limit = self._service().name_lookup_seconds

        async def read() -> None:
            await asyncio.gather(
                self._read_vault_names(vaults, vault_names), self._read_members(users, members))

        try:
            async with self._busy(tr("Reading names…")):
                await asyncio.wait_for(read(), limit)
        except asyncio.TimeoutError:
            logger.debug("Reading names took too long; showing what arrived")
        return vault_names, members

    async def _read_vault_names(self, wanted: set[str], names: dict[str, str]) -> None:
        if not wanted:
            return
        try:
            rows = await self._service().list_vaults()
        except Exception as exc:  # a name is help, never a reason to lose the question
            logger.debug("Could not read the vault names: %s", type(exc).__name__)
            return
        for row in rows or []:
            if isinstance(row, Mapping) and row.get("vault_id") in wanted and row.get("name"):
                names[str(row["vault_id"])] = str(row["name"])

    async def _read_members(self, wanted: set[str], members: dict[str, tuple[str, str]]) -> None:
        """Look through the teams until every asked account has a name."""
        service = getattr(self.app, "team_service", None)
        if not wanted or service is None:
            return
        try:
            teams = await service.list_teams()
        except Exception as exc:
            logger.debug("Could not read the teams: %s", type(exc).__name__)
            return
        for team in teams or []:
            if wanted <= set(members):
                return
            slug = team.get("slug") if isinstance(team, Mapping) else None
            if not slug:
                continue
            try:
                detail = await service.get_team(str(slug))
                rows = list(detail.get("members") or [])
            except Exception as exc:  # the next team may still have them
                logger.debug("Could not read a team: %s", type(exc).__name__)
                continue
            for row in rows:
                user = row.get("user") if isinstance(row, Mapping) else None
                if not isinstance(user, Mapping) or str(user.get("id")) not in wanted:
                    continue
                name, email = str(user.get("name") or ""), str(user.get("email") or "")
                if name or email:
                    members[str(user["id"])] = (name, email)

    def _shown_person(self, name: str, email: str) -> str:
        """A member's name and address as they may be shown now."""
        redactor = getattr(self.app, "redaction_service", None)
        if getattr(self.app, "demo_mode", False) and redactor is not None:
            name, email = redactor.redact_name(name) if name else "", ""
        return quoted_person(name, email)

    def _shown_device_name(self, value: str) -> str:
        """A name somebody typed for a computer, inert, cut and hidden in demo mode."""
        redactor = getattr(self.app, "redaction_service", None)
        if getattr(self.app, "demo_mode", False) and redactor is not None:
            value = redactor.redact_name(value)
        return shown_text(value, "-", limit=NAME_LENGTH)

    def _approval_dialog(self, sas: str, device: Mapping[str, Any]) -> Optional[ModalScreen[bool]]:
        """The dialog that compares the safety number of a request that can be asked only once."""
        from servonaut.screens.vault_add_computer import VaultAddComputerConfirmModal

        return VaultAddComputerConfirmModal(
            sas, name=str(device.get("name") or "-"), platform=str(device.get("platform") or "-"),
            scrub=self._shown_device_name,
        )

    def _say_left_out(self, result: Any) -> bool:
        """Say in the status line what an approval did not hand over, where it stays."""
        left_out = result.get("pins_left_out") if isinstance(result, Mapping) else None
        if type(left_out) is not int or left_out <= 0:
            return False
        approved = tr("Device approved: it can open your vaults now.")
        missing = trn(
            "{count} earlier trusted identity did not fit and was not handed over. "
            "The new computer asks about it again.",
            "{count} earlier trusted identities did not fit and were not handed over. "
            "The new computer asks about them again.",
            count=left_out,
        )
        self._status(f"{approved} {missing}")
        return True

    def _adding_refused(self, exc: BaseException) -> bool:
        """Say why adding this computer was refused; False for any other failure."""
        sentence = adding_refusal(exc)
        if sentence is None:
            return False
        self._status(sentence)
        return True
