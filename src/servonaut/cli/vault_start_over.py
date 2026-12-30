"""``servonaut vault start-over``: remove a personal vault nothing can open, and start empty.

The removal is for good, so it needs a person at a terminal who types the
vault's name; there is deliberately no ``--yes``. ``--dry-run`` only reads and
works without a terminal.

With ``--json`` every question and explanation goes to the error stream and
standard output carries exactly one object. Its shapes are public:

* ``--dry-run``: the review, ``{"vault_id", "vault_name", "confirm_word",
  "version", "record_hash", "give_up": [reasons, "recovery_key" and/or
  "recovered", empty when there is nothing to give up], "mfa_required",
  "would_remove": {"items", "credential_bindings", "open_exposures",
  "config_snapshots", "memory_key_retired"}, "items_by_type": {type: count},
  "ssh_key_fingerprints": [...], "servers": [names] or null when they could not
  be read, "servers_may_be_incomplete", "recovery_key_labels": [...],
  "can_create_new_vault", "earlier_request_unanswered": seconds since 1970 or
  null}``. When an earlier removal turns out to have happened, the removal
  object below instead.
* a removal: ``{"vault_id", "outcome": "removed" or "already_removed",
  "removed": counts as in "would_remove" or null when the answer was lost,
  "new_vault": "created", "not_asked", "not_in_plan", "failed" or "exists"
  (a personal vault was made elsewhere meanwhile), "new_vault_id",
  "new_vault_error", "new_vault_name", "new_vault_closed"}``.
* a refusal: ``{"outcome": "refused", "code", "message"}``.
* a question left unanswered: ``{"outcome": "stopped"}``.

Exit status: 0 done (or reviewed), 1 refused, 5 stopped by the person.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys
import time
from dataclasses import replace
from collections.abc import Callable, Mapping
from typing import Any, Optional

from servonaut.cli.prompting import StoppedAtQuestion, read_line
from servonaut.services.vault import onboarding
from servonaut.services.vault.display import terminal_safe, unquoted
from servonaut.services.vault.errors import (
    NO_LOCAL_IDENTITY,
    EarlierRemovalFinished,
    StartOverRefused,
    loggable_failure,
    vault_failure_reason,
)
from servonaut.services.vault.identity_store import IdentityStoreError
from servonaut.services.vault.removed_keys import short_id
from servonaut.services.vault.start_over import (
    CONFIRM_PHRASE,
    STILL_OPENABLE,
    RemovalCounts,
    StartOverConfirmation,
    StartOverResult,
    StartOverReview,
    held_ssh_keys,
)

logger = logging.getLogger(__name__)

_EXIT_OK, _EXIT_ERROR, _EXIT_STOPPED = 0, 1, 5
_LOST_WORD = "LOST"
_NEEDS_TERMINAL = (
    "Starting over removes a vault for good, so it needs a person at a terminal. Nothing was sent.\n"
    "Run `servonaut vault start-over --dry-run` to see what it would remove."
)
_OUTPUT_NOT_SHOWN = (
    "Starting over removes a vault for good, and what it would remove is printed to standard output, which "
    "does not go to your terminal. Nothing was sent.\n"
    "Run it again without redirecting the output, or add --dry-run."
)
_NO_PERSONAL_VAULT = "You have no personal vault. There is nothing to start over."
_NOTHING_TO_DO = "Your personal vault opens with your vault identity. There is nothing to start over."
_TEAM_VAULT = "Starting over is for your personal vault. A team vault cannot be removed this way."
_STOPPED = "Stopped. Nothing was removed."
_KEPT = "Nothing was removed. Keep the recovery key in a safe place."
_KEPT_RECOVERED = "Nothing was removed."
_STOPPED_OPEN = (
    "Stopped. Nothing new was sent, but an earlier request to remove the vault got no answer and may still "
    "be carried out: look again in a few minutes."
)
# What removing gives up, by the review's reason.
_GIVE_UP_TEXTS = {
    "recovery_key": (
        "This vault has its own recovery key. It starts with SVTR1- and was shown once, when it was set up. "
        "Servonaut cannot yet open a personal vault with it after an identity reset. Keep the vault if you want "
        "to wait until it can. Starting over makes that key worthless."
    ),
    "recovered": (
        "Your vault identity holds a key to this vault that was recovered with a recovery key. This version "
        "of Servonaut cannot open it yet. Keep the vault if you want to wait for one that can."
    ),
}
# Of a vault of the newer format, which an earlier identity signed.
_NEWER_KEY_TEXT = (
    "This vault has its own recovery key. It starts with SVTR2- and was shown once, when it was set up. "
    "Servonaut cannot open this vault with that recovery key after an identity reset yet. A later version may "
    "be able to. If you want to wait for it, keep the vault. Removing the vault ends that chance for good."
)
_OLDER_KEY_TEXT = "A printed key that starts with SVTR1- does not open this vault."
_RECOVERY_STARTED = "A recovery of this vault was started on this computer and its result is not known."
_STILL_THERE = (
    "Nothing was removed. Keep the printed key and the vault: Servonaut cannot open this vault with that "
    "recovery key after an identity reset yet. A later version may be able to."
)
_ANY_KEY = "Do you still have any other printed recovery key for this vault? It starts with SVTR2-."
_A_KEY = "Do you still have a printed recovery key for this vault? It starts with SVTR2-."
_BLOCKED_AFTERWARDS = {
    "identity_exposed": (
        "a new vault can't be made with this vault identity. To have one, stop now, run `servonaut vault "
        "reset-identity` first and then start over."
    ),
    "newer_unavailable": (
        "a new personal vault cannot be made just now. Stop and try again later, or remove this one and "
        "create the new one later."
    ),
}
_CREATE_COMMAND = "servonaut vault create --name Personal"
# Refusals of a review that the vault status explains in its own words.
_EXPLAINED = {
    "state_unknown": "vault_state_unknown",
    "capability_missing": "vault_cannot_be_removed",
    "reset_pending": "vault_reset_pending",
}
_TYPE_LABELS = (
    (("ssh_key",), "SSH keys"), (("secret",), "Secrets"),
    (("memory_key", "config_sync_key"), "Servonaut keys"), (("break_glass",), "Break-glass keys"),
)


class _Stopped(Exception):
    """A question was left unanswered; nothing was sent."""


class _Command:
    """One run of the command."""

    def __init__(self, args: argparse.Namespace, service: Any) -> None:
        self._args = args
        self._service = service
        self._json = bool(getattr(args, "json", False))
        # True from the moment a removal may have reached the service.
        self.removal_may_be_sent = False
        # Set when the review found an earlier request that got no answer.
        self.earlier_request_open = False
        # The removal that happened. Once set, nothing may say that it is unknown.
        self.result: Optional[StartOverResult] = None
        # Whether a new vault is to follow; it is owed from the moment of the removal.
        self.new_vault_owed = False
        self._emitted = False

    # -- output -------------------------------------------------------------

    def say(self, text: str = "") -> None:
        """A line for the person; never on standard output when that carries JSON."""
        if self._json:
            _tell(text)
        else:
            print(text, flush=True)

    def emit(self, payload: Mapping[str, Any]) -> None:
        if self._json and not self._emitted:
            self._emitted = True
            print(json.dumps(payload, sort_keys=True))

    def ask(self, prompt: str) -> str:
        """One typed line. Enter, the end of input and Ctrl+C stop the run."""
        sys.stdout.flush()
        try:
            line = read_line(prompt)
        except StoppedAtQuestion:
            line = ""
        answer = line.rstrip("\r\n")
        if not line.endswith("\n"):
            _tell("")
        if not answer:
            raise _Stopped()
        return answer

    # -- the run ------------------------------------------------------------

    async def run(self) -> int:
        if self._args.dry_run and await self._owes_finishing():
            self.say("An earlier removal of your personal vault has still to be finished on this computer: "
                     "run `servonaut vault start-over`.\nThis was a dry run. Nothing was changed.")
            self.emit({"outcome": "unfinished_removal"})
            return _EXIT_OK
        self._watch_memory_key()
        # A dry run only reaches this with nothing to finish.
        finished = None if self._args.dry_run else await self._service.finish_pending_start_over()
        if finished is not None:
            await self.finish(finished)
            return _EXIT_OK
        vault_id = await self._vault_id()
        review = await self._review(vault_id)
        if self._args.dry_run:
            return self._dry_run(review)
        return await self._remove(review)

    async def _owes_finishing(self) -> bool:
        ask = getattr(self._service, "start_over_owes_finishing", None)
        return ask is not None and await ask() is True

    def _watch_memory_key(self) -> None:
        """Let Memory Sync on this computer offer its set-up again after the removal."""
        custody = _memory_custody(self._service)
        self._service.add_vault_removed_listener(custody.vault_removed)

    async def finish(self, result: StartOverResult) -> None:
        """Report an earlier removal and offer the new vault it still lacks.

        An account has one personal vault, so whatever ``--vault`` names, that
        one is the removed one and there is nothing more to do.
        """
        self.result = result
        self.new_vault_owed = not (self._args.dry_run or self._args.no_create)
        self.say("Your old personal vault was already removed. Finishing on this computer.")
        # Said now or never: after this run nothing remembers the removal.
        self._report_sync_hints(result.removed)
        self.say("  Public keys of the old vault may still be on your servers: remove them from "
                 "authorized_keys.")
        await self._make_new_vault()

    async def _vault_id(self) -> str:
        reference = getattr(self._args, "vault", None)
        if reference:
            return await self._service.resolve_vault_id(reference)
        row = await self._service.personal_vault_row()
        if row is None:
            raise _NoPersonalVault()
        return str(row.get("vault_id"))

    async def _review(self, vault_id: str) -> StartOverReview:
        try:
            servers = _inventory()
        except Exception as exc:  # noqa: BLE001 - names are a courtesy; the ids still say which
            logger.info("Could not read the server list (%s)", loggable_failure(exc))
            servers = []
        review = await self._service.start_over_review(vault_id, servers=servers)
        self.earlier_request_open = review.earlier_request_unanswered is not None
        return review

    def _dry_run(self, review: StartOverReview) -> int:
        self._print_review(review)
        if _needs_second_factor(review):
            self.say("\nRemoving it needs a recent second factor: run `servonaut login --force` first.")
        self.say("\nThis was a dry run. Nothing was sent.")
        self.emit(review.to_dict())
        return _EXIT_OK

    async def _remove(self, review: StartOverReview) -> int:
        self._print_review(review)
        # Said before anything is typed: nothing the person types would help.
        if _needs_second_factor(review):
            raise StartOverRefused("mfa_required", earlier_request_unanswered=self.earlier_request_open)
        lost_keys = self._ask_about_keys(review)
        gives_up = self._ask_to_give_up(review) or bool(lost_keys)
        word = terminal_safe(review.confirm_word)
        what = word if review.confirm_word == CONFIRM_PHRASE else "the vault's name"
        typed = self.ask(f"\nType {what} to continue, or press Enter to stop: ")
        confirmation = StartOverConfirmation(
            vault_id=review.vault_id, version=review.version, record_hash=review.record_hash,
            would_remove=review.would_remove, items_by_type=review.items_by_type,
            ssh_key_fingerprints=review.ssh_key_fingerprints,
            give_up=review.give_up, recovery_key_labels=review.recovery_key_labels,
            typed_name=typed, gives_up=gives_up, lost_keys=lost_keys,
            # Made afterwards, once the removal has been reported.
            create_new_vault=False,
        )
        self.removal_may_be_sent = True
        self.result = await self._service.start_over(confirmation)
        self.new_vault_owed = not self._args.no_create
        self._report(review, self.result)
        await self._make_new_vault()
        return _EXIT_OK

    async def _make_new_vault(self) -> None:
        """The second part, after the removal is told; the one JSON object comes last."""
        if self.new_vault_owed:
            self.result = await self._service.create_vault_after_start_over(self.result)
        self._report_new_vault(self.result)
        self.emit(self.result.to_dict())

    def _ask_about_keys(self, review: StartOverReview) -> tuple[tuple[str, str, str], ...]:
        """Of a newer vault each printed key is asked about by itself; only "n" goes on."""
        if not review.newer:
            return ()
        for escrow_id, _public, label in review.recovery_keys:
            name = f'"{unquoted(label)}"' if label else f"with the ID {terminal_safe(short_id(escrow_id))}"
            self._require_no(f"Do you still have the printed key {name}?")
        self._require_no(_ANY_KEY if review.recovery_keys else _A_KEY)
        return review.recovery_keys

    def _require_no(self, question: str) -> None:
        stopped = _STOPPED_OPEN if self.earlier_request_open else _STILL_THERE
        try:
            answer = self.ask(f"\n{question} Type y or n: ")
        except _Stopped:
            raise _Stopped(stopped) from None
        if answer.strip().lower() not in ("n", "no"):
            raise _Stopped(stopped)

    def _ask_to_give_up(self, review: StartOverReview) -> bool:
        """One word for everything the review named; anything else keeps the vault."""
        # Of a newer vault the recovery keys were asked about one by one, and a held key is refused.
        give_up = () if review.newer else review.give_up
        if not give_up:
            return False
        if "recovery_key" not in give_up:
            kept, prompt = _KEPT_RECOVERED, f"Type {_LOST_WORD} to give that key up for good"
        elif len(give_up) == 1:
            kept, prompt = _KEPT, f"Type {_LOST_WORD} if you no longer have that key"
        else:
            kept, prompt = _KEPT, f"Type {_LOST_WORD} to give up both the recovery key and the recovered key"
        if self.earlier_request_open:
            kept = _STOPPED_OPEN
        try:
            answer = self.ask(f"\n{prompt}, or press Enter to keep the vault: ")
        except _Stopped:
            raise _Stopped(kept) from None
        if answer != _LOST_WORD:
            raise _Stopped(kept)
        return True

    # -- what the person reads -------------------------------------------------

    def _print_review(self, review: StartOverReview) -> None:
        email = getattr(self._service.auth, "account_email", "")
        if email:
            self.say(f"Signed in as {terminal_safe(email)}")
        name = terminal_safe(review.vault_name or "Unnamed vault")
        if review.newer:
            self.say("\nThis computer could not check the vault. What follows is as the Servonaut service "
                     "reports it.")
            why = "cannot be opened on this computer with your vault identity"
        elif "recovery_key" in review.give_up:
            why = "can only be opened with its own recovery key"
        elif review.give_up:
            why = "cannot be opened by this version of Servonaut"
        else:
            why = ("cannot be opened any more: as far as the Servonaut service knows, no device and no "
                   "recovery key holds its key")
        self.say(f'\nYour personal vault "{name}" {why}.\nStarting over removes it for good.')
        self._print_items(review)
        self._print_servers(review)
        counts = review.would_remove
        self.say(f"\nConfig snapshots made with this vault's key ({counts.config_snapshots}): removed")
        self.say(f"Open exposure warnings ({counts.open_exposures}): removed")
        if counts.memory_key_retired:
            self.say("Memory Sync: its key is retired. Memory already uploaded stays on the service, "
                     "but you can no longer open it.")
        self._print_outlook(review)
        self._print_give_up(review)
        self._print_open_request(review)

    def _print_give_up(self, review: StartOverReview) -> None:
        for reason in review.give_up:
            newer_key = review.newer and reason == "recovery_key"
            self.say(f"\n{_NEWER_KEY_TEXT if newer_key else _GIVE_UP_TEXTS[reason]}")
        if review.newer:
            self.say(f"\n{_OLDER_KEY_TEXT}")
        if review.recovery_started:
            self.say(_RECOVERY_STARTED)
        if review.recovery_key_labels:
            labels = ", ".join(terminal_safe(label) or "(no label)" for label in review.recovery_key_labels)
            self.say(f"Recovery keys of this vault: {labels}")

    def _print_open_request(self, review: StartOverReview) -> None:
        sent_at = review.earlier_request_unanswered
        if sent_at is None:
            return
        when = time.strftime("%Y-%m-%d %H:%M", time.localtime(sent_at))
        self.say(f"\nA request to remove this vault was sent on {when} and got no answer. Your vault is still "
                 "there right now, but that request may still be carried out.")

    def _print_items(self, review: StartOverReview) -> None:
        self.say(f"\nItems ({review.would_remove.items}): lost, nobody can read them")
        left = dict(review.items_by_type)
        for types, label in _TYPE_LABELS:
            count = sum(left.pop(item_type, 0) for item_type in types)
            if not count:
                continue
            prints = "  ".join(review.ssh_key_fingerprints) if types == ("ssh_key",) else ""
            self.say(f"  {label:<18}{count:<4}{prints}".rstrip())
        if sum(left.values()):
            self.say(f"  {'Other items':<18}{sum(left.values())}")
        if review.would_remove.items:
            self.say("  Names are encrypted, so only fingerprints can be shown.")

    def _print_servers(self, review: StartOverReview) -> None:
        count = review.would_remove.credential_bindings
        if review.servers is None:
            self.say(f"\nYour servers that use a key from this vault ({count}): their names could not be read.")
        else:
            self.say(f"\nYour servers that use a key from this vault ({count})")
            for server in review.servers:
                self.say(f"  {terminal_safe(server)}")
            if review.servers_may_be_incomplete:
                self.say(f"  This list may be incomplete: the service counts {count}, "
                         f"{len(review.servers)} are listed.")
        if count:
            self.say("  They lose their chosen vault key. The old public keys stay in authorized_keys on the "
                     "servers:\n  remove them there if a lost device could still hold the private keys.")

    def _print_outlook(self, review: StartOverReview) -> None:
        recovery = "one was set up" if "recovery_key" in review.give_up else "none was set up"
        here = "holds a recovered key this version cannot use" if "recovered" in review.give_up else "no"
        self.say("\nCan anything still open this vault?\n"
                 "  Your devices        no: they belong to your earlier vault identity\n"
                 f"  Vault recovery key  {recovery}\n"
                 f"  This computer       {here}")
        if self._args.no_create:
            after = "no new vault is created (--no-create)."
        elif review.new_vault_blocker:
            after = _BLOCKED_AFTERWARDS[review.new_vault_blocker]
        elif review.can_create_new_vault:
            after = "a new empty personal vault is created for you."
        else:
            after = ("your plan does not include a personal vault. You can remove the old one, but you cannot "
                     "create a new one afterwards.")
        what = f"type {CONFIRM_PHRASE}" if review.newer else "type the vault's name"
        self.say(f"\nAfterwards: {after}\nThis cannot be undone. Nothing is sent unless you {what}.")

    def _report(self, review: StartOverReview, result: StartOverResult) -> None:
        removed = result.removed
        if result.outcome == "already_removed":
            self.say("\nYour personal vault was already removed.")
        elif removed is None:
            self.say("\nYour personal vault was removed. The service's answer was lost, so how many things "
                     "went with it is unknown.")
        else:
            self.say(
                f"\nRemoved your personal vault: {removed.items} items, {removed.credential_bindings} server "
                f"key choices, {removed.config_snapshots} config snapshots, {removed.open_exposures} exposure "
                "warnings."
            )
        self._report_sync_hints(removed)
        self._report_old_keys(review)

    def _report_sync_hints(self, removed: Optional[RemovalCounts]) -> None:
        """What to do about the keys that were kept in the vault; unknown counts say both."""
        if removed is None or removed.memory_key_retired:
            self.say("  Memory Sync: open Memory Sync and choose Set up Memory Sync; this computer then "
                     "uploads its memory again.")
        if removed is None or removed.config_snapshots:
            self.say("  Config sync: your next upload makes a new key.")

    def _report_new_vault(self, result: StartOverResult) -> None:
        if result.new_vault == "created":
            vault_id = terminal_safe(result.new_vault_id or "")
            self.say(f'Created your new personal vault "Personal" (ID {vault_id}).\nNext:\n'
                     "  Import your SSH keys again: servonaut vault import ssh --vault Personal "
                     "--path ~/.ssh/<key>")
        elif result.new_vault == "exists":
            name = terminal_safe(result.new_vault_name or "")
            vault_id = terminal_safe(result.new_vault_id or "")
            self.say(f'You already have a new personal vault: "{name}".')
            if result.new_vault_closed:
                self.say("It can't be opened on this computer. Run `servonaut vault status` to see what it needs.")
            else:
                self.say(f"Next:\n  Import your SSH keys into it: servonaut vault import ssh --vault {vault_id} "
                         "--path ~/.ssh/<key>")
        elif result.new_vault == "failed":
            reason = terminal_safe(result.new_vault_error or "unknown")
            self.say(f"The old vault is removed, but the new one was not created yet ({reason}). Create it "
                     f"with: {_CREATE_COMMAND}")
        elif result.new_vault == "identity_reported":
            reason = terminal_safe(result.new_vault_error or "unknown")
            self.say(f"The old vault is removed, but the new one was not made: {reason}.")
        elif result.new_vault == "not_in_plan":
            self.say("The old vault is removed. Your plan does not include a personal vault, so no new one "
                     "was created.")
        elif self._service.can_create_personal_vault():
            self.say(f"No new vault was created. Create one with: {_CREATE_COMMAND}")

    def _report_old_keys(self, review: StartOverReview) -> None:
        if not held_ssh_keys(review.items_by_type):
            return
        names = ", ".join(terminal_safe(server) for server in review.servers or ())
        where = names or "your servers"
        self.say(f"  On {where}: remove the old public keys from authorized_keys.")

    # -- how it ends without a removal ------------------------------------------

    def refuse(self, code: str, message: str) -> int:
        _tell(message)
        self.emit({"outcome": "refused", "code": code, "message": message})
        return _EXIT_ERROR

    def removed_anyway(self, reason: str) -> int:
        """Something went wrong after the removal: say what is known, which is that it happened."""
        result = self.result
        if self.new_vault_owed and result.new_vault == "not_asked":
            result = replace(result, new_vault="failed", new_vault_error=reason)
        message = "Your vault was removed."
        if result.new_vault == "failed":
            why = terminal_safe(result.new_vault_error or "unknown")
            message = (f"Your vault was removed. The new one was not made yet: {why}. "
                       f"Create it with: {_CREATE_COMMAND}")
        _tell(message)
        self.emit(result.to_dict())
        return _EXIT_OK

    def stopped(self, message: str) -> int:
        if self.earlier_request_open:
            message = _STOPPED_OPEN
        _tell(message)
        self.emit({"outcome": "stopped"})
        return _EXIT_STOPPED


class _NoPersonalVault(Exception):
    """The account has no personal vault."""


def _needs_second_factor(review: StartOverReview) -> bool:
    return "recovery_key" in review.give_up and review.mfa_required


def _sentence(text: str) -> str:
    return f"{text[:1].upper()}{text[1:]}."


def _refusal_text(refused: StartOverRefused) -> str:
    # The shorter texts below would drop that an earlier request is still open.
    if refused.earlier_request_unanswered:
        return _sentence(str(refused))
    if refused.code == "not_personal":
        return _TEAM_VAULT
    if refused.code == STILL_OPENABLE and not refused.from_service and refused.opens_here:
        return _NOTHING_TO_DO
    step = _EXPLAINED.get(refused.code)
    if step is not None:
        return onboarding.problem_step(step, {}).message
    return _sentence(str(refused))


def _inventory() -> list[dict[str, Any]]:
    from servonaut.cli.vault import _auto_bind_servers

    return _auto_bind_servers()


def _memory_custody(vault: Any) -> Any:
    """The writable Memory Sync key custody of this process, as `servonaut memory` builds it."""
    from servonaut.config.manager import ConfigManager
    from servonaut.services.memory import key_custody
    from servonaut.services.memory.rate_limiter import RateLimiter

    config_manager = ConfigManager()
    config_manager.load()
    return key_custody.MemoryKeyCustody(
        vault.api, vault.auth, RateLimiter(),
        app_keys_provider=lambda: vault.app_keys if vault.is_unlocked else None,
        signer_provider=vault.device_signer,
        marker_path=key_custody.DEFAULT_MARKER_PATH,
        writable=True,
        remote_identity_provider=vault.has_remote_identity,
        memory_config_provider=lambda: config_manager.get().memory,
    )


def _is_terminal(stream: Any) -> bool:
    return stream is not None and stream.isatty()


def _at_terminal() -> bool:
    return _is_terminal(sys.stdin) and _is_terminal(sys.stderr)


def _output_is_shown(args: argparse.Namespace) -> bool:
    """With --json the review goes to the error stream; without it, to standard output."""
    return bool(getattr(args, "json", False)) or _is_terminal(sys.stdout)


def _tell(text: str, *, end: str = "\n") -> None:
    """To the error stream; with none there is nowhere to say it, and never standard output."""
    if sys.stderr is not None:
        print(text, end=end, file=sys.stderr, flush=True)


async def _close(service: Any) -> None:
    close = getattr(service, "close", None)
    if not callable(close):
        return
    try:
        result = close()
        if hasattr(result, "__await__"):
            await result
    except BaseException:  # noqa: BLE001 - not even an interrupt here replaces the command's answer
        logger.debug("Closing the vault service failed", exc_info=True)


def run_to_exit(args: argparse.Namespace, services: Callable[[], Any]) -> int:
    """Run the command on a loop of its own and return its exit status.

    Ctrl+C cancels the run. Python 3.10 then raises KeyboardInterrupt out of the
    loop as well, after the run has already said how it ended.
    """
    ended: list[int] = []

    async def main() -> None:
        ended.append(await run(args, services))

    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        if not ended:
            _tell(_STOPPED)
            return _EXIT_STOPPED
    return ended[0]


async def run(args: argparse.Namespace, services: Callable[[], Any]) -> int:
    """Run ``vault start-over`` and return its exit status."""
    early = _Command(args, None)
    if not args.dry_run:
        if not _at_terminal():
            return early.refuse("needs_terminal", _NEEDS_TERMINAL)
        if not _output_is_shown(args):
            return early.refuse("needs_terminal", _OUTPUT_NOT_SHOWN)
    service: Optional[Any] = None
    command = early
    try:
        service = services()
        command = _Command(args, service)
        try:
            return await command.run()
        except EarlierRemovalFinished as finished:
            await command.finish(finished.result)
            return _EXIT_OK
    except _Stopped as stop:
        return command.stopped(str(stop) or _STOPPED)
    except _NoPersonalVault:
        return command.refuse("no_personal_vault", _NO_PERSONAL_VAULT)
    except StartOverRefused as refused:
        return command.refuse(refused.code, _refusal_text(refused))
    except IdentityStoreError as exc:
        # The vault list cannot even be read without an identity on this computer.
        code = "no_local_identity" if str(exc) == NO_LOCAL_IDENTITY else "could_not_check"
        refused = StartOverRefused(code, vault_failure_reason(exc))
        return command.refuse(refused.code, _refusal_text(refused))
    except (asyncio.CancelledError, KeyboardInterrupt):
        if command.result is not None:
            return command.removed_anyway("interrupted")
        if not command.removal_may_be_sent:
            return command.stopped(_STOPPED)
        # Interrupted while the service was being asked: what happened is not known.
        refused = StartOverRefused("outcome_unknown")
        return command.refuse(refused.code, _refusal_text(refused))
    except Exception as exc:  # exception text of a server or library never reaches the output
        logger.warning("Starting over failed (%s)", loggable_failure(exc))
        if command.result is not None:
            return command.removed_anyway(vault_failure_reason(exc))
        # Once the request may be out, nothing here shows that the vault is still there.
        refused = (
            StartOverRefused("outcome_unknown") if command.removal_may_be_sent
            else StartOverRefused("could_not_check", vault_failure_reason(exc))
        )
        return command.refuse(refused.code, _refusal_text(refused))
    finally:
        if service is not None:
            await _close(service)
