"""Batch native-vault grants for eligible Team Vault roster members."""
from __future__ import annotations

import base64
import logging
from collections.abc import Awaitable, Callable, Mapping
from typing import Any

from . import crypto
from . import key_holders, newer_grants
from .display import UNKNOWN_STATUS_REASON, UNLISTED_IDENTITY_REASON, roster_status
from .held_back import REPORTED, held_back
from .identity_approval import Shown, approval_body, approve_if_accepted, send_approval, shown_of
from .reported_holder import approval_stands
from .roster_pins import IdentityPinChangedError
from .safety_numbers import State, json_fields
from .chain import TrustedIdentity
from .team_vault_client import (
    VaultChangedMeanwhileError,
    TeamVaultClient,
    current_identity,
    identity_encryption_public,
    identity_signing_seed,
    is_personal_scope,
    require_current_grant,
)


Approval = Callable[[Mapping[str, Any], str, bool], bool | Awaitable[bool]]

# The member states that may lead to access, and those known to give none. A
# state in neither is new to this version: it gets nothing, and is reported.
ACCESS_STATUSES = frozenset({"granted", "awaiting_grant", "awaiting_approval", "identity_changed"})
NO_ACCESS_STATUSES = frozenset({"awaiting_identity", "not_eligible", "awaiting_confirmation", "identity_compromised"})

logger = logging.getLogger(__name__)


def describe_run(result: dict[str, Any], vault: Mapping[str, Any]) -> dict[str, Any]:
    """Add what people need to read a grant run: the vault, who got access, and where everyone stands.

    ``vault`` names the vault and its team; ``granted_members`` holds the
    roster entries of the members this run granted; ``access_counts`` counts
    the roster's statuses once this run's grants are applied.
    """
    accepted = {
        int(entry["recipient_user_id"]) for entry in result.get("accepted") or []
        if isinstance(entry, Mapping) and isinstance(entry.get("recipient_user_id"), int)
    }
    roster = [entry for entry in vault.get("roster") or [] if isinstance(entry, Mapping)]
    counts: dict[str, int] = {}
    for entry in roster:
        status = "granted" if entry.get("user_id") in accepted else roster_status(entry) or "unknown"
        counts[status] = counts.get(status, 0) + 1
    team = vault.get("team") if isinstance(vault.get("team"), Mapping) else {}
    result["vault"] = {
        "vault_id": vault.get("vault_id"), "kind": vault.get("kind"), "name": vault.get("name"),
        "team_name": team.get("name") or team.get("slug"),
    }
    result["granted_members"] = [
        {key: entry.get(key) for key in ("user_id", "display_name", "name", "email")}
        for entry in roster if entry.get("user_id") in accepted
    ]
    result["access_counts"] = counts
    return result


def _answered(answer: Any) -> dict[str, Any]:
    """What a grants answer says of each person, as far as this app can read it.

    Nothing else is taken over: what a run reports beside it are this app's own findings.
    """
    def rows(key: str) -> list[Mapping[str, Any]]:
        listed = answer.get(key) if isinstance(answer, Mapping) else None
        return [row for row in listed if isinstance(row, Mapping)] if isinstance(listed, list) else []

    accepted = [row for row in rows("accepted") if type(row.get("recipient_user_id")) is int]
    return {"accepted": accepted, "skipped": rows("skipped")}


class GrantProcessor:
    """Prepare grants without prompting or hiding any recipient decision.

    The optional ``approval`` callback is supplied by a CLI/TUI caller.  The
    service reports when it needs consent and never treats a web approval as a
    local safety-number check while strict verification is enabled.
    """

    @classmethod
    def prompts_for(cls, entry: Any) -> bool:
        """Whether the grant flow may ask about this roster entry's identity."""
        if not isinstance(entry, Mapping):
            return False
        recipient = entry.get("identity")
        return (
            isinstance(recipient, Mapping) and recipient.get("grantable") is True
            and str(entry.get("status", "")) in ACCESS_STATUSES
        )

    def __init__(self, vaults: TeamVaultClient, *, strict_verification: bool = False) -> None:
        self._vaults = vaults
        self._strict = strict_verification

    async def process_auto_grants(
        self,
        vault: Mapping[str, Any],
        *,
        approval: Approval | None = None,
    ) -> dict[str, Any]:
        """Grant whoever may get the key; *approval* asks a person where their yes is needed."""
        try:
            return await self._run(vault, approval=approval)
        except VaultChangedMeanwhileError:
            if approval is None or not self._vaults._switch.ready:
                raise
        # An approval was refused because keys changed under it: read again and ask anew, once.
        return await self._run(await self._vaults.get_vault(str(vault.get("vault_id"))), approval=approval)

    async def _run(self, vault: Mapping[str, Any], *, approval: Approval | None) -> dict[str, Any]:
        self._vaults.verify_vault(vault)
        newer_chain = getattr(self._vaults, "newer_chain", None)
        chain = None if newer_chain is None else newer_chain(str(vault.get("vault_id")))
        vault_key = (
            self._vaults.open_my_grant(vault) if chain is None
            else self._vaults.open_my_grant(vault, for_newer=True)
        )
        if is_personal_scope(vault):
            # A personal vault is only ever shared with its owner.
            return describe_run({"accepted": [], "skipped": [], "pending_confirmation": []}, vault)
        require_current_grant(vault)
        if self._vaults.key_change_due(str(vault["vault_id"])):
            # Nobody is given a key that was taken from a reported identity.
            return describe_run({"accepted": [], "skipped": [], "pending_confirmation": []}, vault)
        may_write = getattr(self._vaults, "require_may_write", None)
        if may_write is not None:
            may_write(vault)
        identity = current_identity(self._vaults._identity_store)
        version = int(vault["current_version"])
        version_key = b""
        if chain is None:
            version_record = next(item for item in vault["versions"] if int(item["version"]) == version)
            version_key = base64.b64decode(version_record["public_key"], validate=True)
        grants: list[dict[str, Any]] = []
        pending: list[dict[str, Any]] = []
        confirmed = self._vaults.confirmed_access(str(vault["vault_id"]))
        unsupported: list[dict[str, Any]] = []
        may = self._vaults.roster.gate(vault)
        for entry in vault.get("roster", []):
            if not isinstance(entry, Mapping):
                continue
            status = str(entry.get("status", ""))
            recipient = entry.get("identity")
            # Before anything is pinned or asked about them.
            own_id = str(getattr(identity, "identity_id", None))
            if (isinstance(recipient, Mapping) and str(recipient.get("identity_id")) != own_id
                    and (status == REPORTED or not may(recipient))):
                if status in ACCESS_STATUSES - {"granted"} or (chain is not None and status == "awaiting_update"):
                    unsupported.append(held_back(entry, REPORTED))
                continue
            if status == "granted":
                # Another client may already have granted a member's new identity;
                # this client's pin still names the former one until its safety
                # number is approved here.  Only the pin changes: no grant is sent.
                if (
                    isinstance(recipient, Mapping) and recipient.get("grantable") is True
                    and self._vaults._pins.differs_from_current(recipient)
                    and self._declares_entry_user(entry, recipient)
                ):
                    await self._confirm_changed_pin(vault, entry, recipient, approval, pending)
                continue
            if status not in ACCESS_STATUSES and not (chain is not None and status == "awaiting_update"):
                if status not in NO_ACCESS_STATUSES:
                    unsupported.append({"user_id": entry.get("user_id"), "reason": UNKNOWN_STATUS_REASON})
                continue
            if not isinstance(recipient, Mapping) or recipient.get("grantable") is not True:
                continue
            if self._vaults.roster.waits(recipient):
                continue
            if self._vaults.roster.unlisted(vault, recipient):
                unsupported.append({"user_id": entry.get("user_id"), "reason": UNLISTED_IDENTITY_REASON})
                continue
            if chain is not None and newer_grants.awaits_update(vault, entry):
                unsupported.append(newer_grants.left_out(entry))
                continue
            is_changed = status == "identity_changed"
            needs_approval = status in {"awaiting_approval", "identity_changed"}
            web_approval = isinstance(entry.get("approval"), Mapping) and entry["approval"].get("via") == "web"
            try:
                fingerprint = self._vaults._pins.observe(recipient, confirm_changed=False)
            except IdentityPinChangedError:
                is_changed = True
                needs_approval = True
                fingerprint = self._vaults._pins.verify_identity(recipient)
            if is_changed and not self._declares_entry_user(entry, recipient):
                continue
            # Not let in on the service's word alone: the recorded approval was made
            # with a reported identity, or this vault's key was taken back from one.
            doubtful = str(recipient.get("identity_id")) != str(identity.identity_id) and (
                not approval_stands(vault, entry.get("approval"))
                or (confirmed is not None and fingerprint.hex() not in confirmed
                    and not self._vaults.approved_by_me(str(vault["vault_id"]), entry, fingerprint, vault=vault))
            )
            needs_local_check = is_changed or doubtful or (needs_approval and (self._strict or not web_approval))
            approved = None

            async def send(shown: Shown) -> None:
                """The service's approval, where this person's yes has to be recorded there."""
                if not (needs_approval or doubtful):
                    return
                # A vault of the newer format takes an approval of published keys only.
                if chain is None or (shown.keys_fingerprint is not None
                                     and entry.get("role") in newer_grants.MEMBER_ROLES):
                    await self._approve(vault, entry, shown, identity)

            if needs_local_check:
                moved: list[bool] = []
                if approval is not None:
                    approved = await approve_if_accepted(
                        self._vaults, vault, recipient,
                        lambda number, changed: approval(entry, number, changed),
                        changed=is_changed, send=send, moved=lambda: moved.append(True),
                    )
                if approved is None:
                    row = self._pending(entry, shown_of(self._vaults, vault, recipient), is_changed, moved=bool(moved))
                    pending.append(row)
                    continue
                self._vaults.confirm_access(str(vault["vault_id"]), fingerprint)
            if chain is None:
                grants.append(
                    self._grant(vault, version, version_key, vault_key, recipient, fingerprint, identity)
                )
                continue
            keyed = self._sealed_to(vault, entry, approved)
            if keyed is None:
                unsupported.append({"user_id": entry.get("user_id"), "reason": "not_eligible"})
                continue
            grants.append(newer_grants.grant(self._vaults, chain, vault_key, keyed))
        if not grants:
            return describe_run({"accepted": [], "skipped": unsupported, "pending_confirmation": pending}, vault)
        body = {"version": version, "grants": grants}
        if chain is not None:
            body["format"] = chain.format
        result = _answered(await self._vaults._signed("POST", f"/api/v1/vaults/{vault['vault_id']}/grants", body))
        if chain is not None:
            entries = {row.get("user_id"): row for row in vault.get("roster", []) if isinstance(row, Mapping)}
            result["skipped"] = [
                newer_grants.left_out(entries.get(who, {"user_id": who}))
                if type(who := row.get("recipient_user_id")) is int and row.get("reason") == "identity_keys_missing"
                else row for row in result["skipped"]
            ]
        self._note_named(vault, result, grants, chain is not None)
        sent = {row["recipient_user_id"] for row in grants}
        key_holders.note_granted(self._vaults._state, vault, version, sent & {
            who for row in result["accepted"] if type(who := row.get("recipient_user_id")) is int})
        result["pending_confirmation"] = pending
        result["skipped"] = [*result["skipped"], *unsupported]
        return describe_run(result, vault)

    def _note_named(
        self, vault: Mapping[str, Any], result: Mapping[str, Any], grants: list[dict[str, Any]], newer: bool,
    ) -> None:
        """Note whom the service took a grant for; it took them, whatever happens to the note."""
        from . import first_recipients  # it reaches back into the grant flow

        if not first_recipients.switched_on(self._vaults):
            return
        taken = {row["recipient_user_id"] for row in result["accepted"]}
        try:
            ids = {str(row["recipient_identity_id"]) for row in grants if row["recipient_user_id"] in taken}
            met = first_recipients.judge(self._vaults, vault, ids, newer=newer)
            first_recipients.note(self._vaults, str(vault["vault_id"]), met.marks)
        except Exception as exc:  # noqa: BLE001 - they are then shown again at the next key change
            logger.warning("Could not note who got access (%s)", type(exc).__name__)

    @staticmethod
    def _declares_entry_user(entry: Mapping[str, Any], recipient: Mapping[str, Any]) -> bool:
        """Whether the identity declares the roster member it is shown under.

        Approval pins the user id the identity declares, so a roster entry
        carrying another user's identity must never be prompted for or pinned.
        """
        if recipient.get("user_id") == entry.get("user_id"):
            return True
        logger.debug("Skipping a roster entry whose identity declares a different user")
        return False

    def _sealed_to(
        self, vault: Mapping[str, Any], entry: Mapping[str, Any], approved: Shown | None,
    ) -> TrustedIdentity | None:
        """Whom a grant of the newer format is sealed to: the keys a yes was given to, where one was."""
        if approved is None:
            return newer_grants.recipient(self._vaults, vault, entry)
        to = approved.numbers.recipient
        return to if newer_grants.may_be_sealed_to(entry, to) else None

    async def _confirm_changed_pin(
        self, vault: Mapping[str, Any], entry: Mapping[str, Any], recipient: Mapping[str, Any],
        approval: Approval | None, pending: list[dict[str, Any]],
    ) -> bool:
        """Re-pin an already granted member after the approver compares the safety number."""
        self._vaults._pins.verify_identity(recipient)
        if approval is None or not await approve_if_accepted(
            self._vaults, vault, recipient,
            lambda number, changed: approval(entry, number, changed), changed=True,
        ):
            row = self._pending(entry, shown_of(self._vaults, vault, recipient), True)
            pending.append({**row, "already_granted": True})
            return False
        return True

    async def _approve(
        self, vault: Mapping[str, Any], entry: Mapping[str, Any], shown: Shown, identity: Any
    ) -> None:
        await send_approval(
            self._vaults, str(vault["vault_id"]), entry["user_id"],
            approval_body(shown, str(vault["vault_id"]), identity))

    def _pending(
        self, entry: Mapping[str, Any], shown: Shown, changed: bool, *, moved: bool = False,
    ) -> dict[str, Any]:
        row = {
            "user_id": int(entry["user_id"]),
            "identity_id": entry["identity"]["identity_id"],
            "safety_number": shown.numbers.number,
            "identity_changed": changed,
        }
        if self._vaults._switch.ready:
            row.update(json_fields(shown.numbers))
        if shown.numbers.state is State.WRONG:
            row["reason"] = shown.numbers.reason
        elif moved:
            row["reason"] = "keys_changed"
        return row

    @staticmethod
    def _grant(
        vault: Mapping[str, Any], version: int, version_key: bytes, vault_key: bytes,
        recipient: Mapping[str, Any], fingerprint: bytes, identity: Any,
    ) -> dict[str, Any]:
        recipient_key = base64.b64decode(recipient["enc_public_key"], validate=True)
        sealed = crypto.seal(vault_key, recipient_key)
        recipient_id = str(recipient["identity_id"])
        message = crypto.grant_message(
            str(vault["vault_id"]), str(vault["scope"]), version, version_key,
            int(recipient["user_id"]), recipient_id, fingerprint, sealed, str(identity.identity_id),
        )
        return {
            "recipient_user_id": int(recipient["user_id"]),
            "recipient_identity_id": recipient_id,
            "sealed_private_key": base64.b64encode(sealed).decode(),
            "signature": base64.b64encode(crypto.sign(identity_signing_seed(identity), message)).decode(),
        }
