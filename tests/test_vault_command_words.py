"""Service sentences as the Vault screen says them: the button instead of the command."""
from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

from servonaut.screens._vault_command_words import _buttons, app_words, names_of
from servonaut.services.vault.display import reported_recovery_keys_sentence
from servonaut.services.vault.removed_keys import _removed_refusal, _returned_refusal
from servonaut.services.vault.rotation import after_removal, _recovery_keys_left_out

ROOT = Path(__file__).parents[1] / "src" / "servonaut"
SERVICES = ROOT / "services" / "vault"
VAULT = "22222222-2222-4222-8222-222222222222"

# Every service sentence that changes, as it is and as the screen says it.  A new
# or reworded one fails here: read the new form aloud, then add it.
PAIRS = [
    ('If the vault key was not changed, run `servonaut vault rotate --vault {vault}`.',
     'If the vault key was not changed, choose Change vault key.'),
    ('`servonaut vault escrow list --vault {vault_word}`',
     'Recovery keys'),
    ('`servonaut vault rotate --vault {vault_word}`',
     'Change vault key'),
    ('; run `servonaut vault rotate --vault {vault_id}`',
     '; choose Change vault key'),
    ('credential binding signer identity is not approved on this computer; compare its safety number and approve it with Process grants on the Vault screen or `servonaut vault grants process`',
     'credential binding signer identity is not approved on this computer; compare its safety number and approve it with Process grants'),
    ('The key of "{name}" must be changed: run `servonaut vault rotate --vault {vault_id} --yes`.',
     'The key of "{name}" must be changed: choose Change vault key.'),
    ('this device has no vault identity yet; run `servonaut vault setup` on your first device, `servonaut vault devices add` on another one, or `servonaut vault recover`',
     'this device has no vault identity yet; choose Setup on your first device, Add device on another one, or Recover'),
    ('the vault key must be rotated before this SSH key can be replaced, usually because a member left, and only a team owner or admin can do that; ask one to run `servonaut vault rotate --vault {vault_id}` or use Rotate vault key, then try again; no server was changed',
     'the vault key must be rotated before this SSH key can be replaced, usually because a member left, and only a team owner or admin can do that; ask one to choose Change vault key, then try again; no server was changed'),
    ('nothing was saved: you have no access under the current vault key. Ask an owner or admin of this vault to run `servonaut vault grants process`',
     'nothing was saved: you have no access under the current vault key. Ask an owner or admin of this vault to choose Process grants'),
    ('the other device rejected this registration; run `servonaut vault devices add` to try again',
     'the other device rejected this registration; choose Add device to try again'),
    ('the approval window expired; run `servonaut vault devices add` to try again',
     'the approval window expired; choose Add device to try again'),
    ('then run `servonaut vault recover` again with the same recovery key',
     'then choose Recover again with the same recovery key'),
    ('your vault identity is not confirmed yet; open the confirmation e-mail, or sign in with MFA (`servonaut login --force`) and run `servonaut vault identity confirm`',
     'your vault identity is not confirmed yet; open the confirmation e-mail, or sign in with MFA (`servonaut login --force`) and choose Send a new link'),
    ('this device does not hold your current vault identity; add it from an active device (`servonaut vault devices add`) or recover it (`servonaut vault recover`)',
     'this device does not hold your current vault identity; add it from an active device (Add device) or recover it (Recover)'),
    ('the vault key must be rotated first, usually because a member left; a team owner or admin rotates it with Rotate vault key or `servonaut vault rotate --vault <vault>`, then try again',
     'the vault key must be rotated first, usually because a member left; a team owner or admin rotates it with Change vault key, then try again'),
    ("It isn't known whether the report arrived ({why}). Look at `servonaut vault devices list`, then run {again} again.",
     "It isn't known whether the report arrived ({why}). Look at Devices, then run {again} again."),
    ('this computer has no vault identity yet. If no other computer has it either and your recovery key is lost, run `servonaut vault reset-identity --reason lost_all_devices`; otherwise add this computer (`servonaut vault devices add`) or run `servonaut vault recover`',
     'this computer has no vault identity yet. If no other computer has it either and your recovery key is lost, choose I lost every device; otherwise add this computer (Add device) or choose Recover'),
    ('{_NOT_CHANGED}approve {self.person_name(user_id)} first, whose new vault identity is waiting, with `servonaut vault grants process`; then change the vault key again.',
     '{_NOT_CHANGED}approve {self.person_name(user_id)} first, whose new vault identity is waiting, with Process grants; then change the vault key again.'),
    ('{_NOT_CHANGED}somebody has to say whether to keep {named}. Run `servonaut vault rotate --vault {self.vault_id}` in a terminal.{_HELD}',
     '{_NOT_CHANGED}somebody has to say whether to keep {named}. Choose Change vault key.{_HELD}'),
    ('Process grants, or `servonaut vault grants process --vault {vault_id}`, asks about them.',
     'Process grants asks about them.'),
    ("change the vault key first with `servonaut vault rotate --vault {vault.get('vault_id')}`",
     'change the vault key first with Change vault key'),
    ("Unlock your system keyring (your desktop's password store), then try again. If it is unlocked already and this stays, run `servonaut vault devices add` or `servonaut vault recover`.",
     "Unlock your system keyring (your desktop's password store), then try again. If it is unlocked already and this stays, choose Add device or Recover."),
    ("A reset of your vault identity was requested from this computer on {when_label(reset.get('requested_at'))}. Confirm it with the link in the e-mail, then run `servonaut vault recover` and enter the recovery key shown for that request.",
     "A reset of your vault identity was requested from this computer on {when_label(reset.get('requested_at'))}. Confirm it with the link in the e-mail, then choose Recover and enter the recovery key shown for that request."),
    ("A reset of your vault identity was requested on {when_label(reset.get('requested_at'))}. Confirm it with the link in the e-mail, or cancel it there if you did not ask for it. Once it is finished, run `servonaut vault recover` and enter your new recovery key.",
     "A reset of your vault identity was requested on {when_label(reset.get('requested_at'))}. Confirm it with the link in the e-mail, or cancel it there if you did not ask for it. Once it is finished, choose Recover and enter your new recovery key."),
    ("It is not known whether the reset request arrived. Keep the recovery key shown just now: if a reset e-mail comes and you confirm it, run `servonaut vault recover` and enter that key.",
     "It is not known whether the reset request arrived. Keep the recovery key shown just now: if a reset e-mail comes and you confirm it, choose Recover and enter that key."),
    ('You cannot open the team vault "{name}" with your new vault identity. {opening}, but the vault identity was reported as compromised. Nobody there may reset it yet: {way}, then change the vault key right away (`servonaut vault rotate --vault {vault_id}`). That needs a device of theirs that still works, or their own recovery key. Nothing is lost so far.',
     'You cannot open the team vault "{name}" with your new vault identity. {opening}, but the vault identity was reported as compromised. Nobody there may reset it yet: {way}, then change the vault key right away (Change vault key). That needs a device of theirs that still works, or their own recovery key. Nothing is lost so far.'),
    ('This vault has no vault recovery key with this id. Run `servonaut vault escrow list --vault {vault}`.',
     'This vault has no vault recovery key with this id. Choose Recovery keys.'),
    ('The vault was recovered. The change of its key was stopped and may not have gone through: run `servonaut vault rotate --vault {vault}`.',
     'The vault was recovered. The change of its key was stopped and may not have gone through: choose Change vault key.'),
    ('The service did not confirm the removal, so it is not known whether the key is removed. This computer {noted}, and the vault key is still the old one. Run `servonaut vault escrow list --vault {vault}`: if the key is still listed, repeat `servonaut vault escrow remove --vault {vault} --key {key}`; if not, run `servonaut vault rotate --vault {vault}`.',
     'The service did not confirm the removal, so it is not known whether the key is removed. This computer {noted}, and the vault key is still the old one. Choose Recovery keys: if the key is still listed, repeat Remove key under Recovery keys; if not, choose Change vault key.'),
    ('The recovery key was not removed: it still opens the vault. {reason}.{later} This computer keeps it marked to be removed: try again with `servonaut vault escrow remove --vault {vault} --key {key}`.',
     'The recovery key was not removed: it still opens the vault. {reason}.{later} This computer keeps it marked to be removed: try again with Remove key under Recovery keys.'),
    ('removal was refused on {refused[escrow_id]}; try again with `servonaut vault escrow remove --vault {vault_id} --key {command_key(escrow_id)}`',
     'removal was refused on {refused[escrow_id]}; try again with Remove key under Recovery keys'),
    ('No recovery key that this computer can check opens {vault}. Make one with `servonaut vault escrow setup --vault {id} --label "Recovery key"`, or keep the vault without one with `servonaut vault escrow setup --vault {id} --not-wanted`.',
     'No recovery key that this computer can check opens {vault}. Make one with New recovery key under Recovery keys, or keep the vault without one with `servonaut vault escrow setup --vault {id} --not-wanted`.'),
    ('The key of {vault} was not changed yet after its recovery. Change it with `servonaut vault rotate --vault {id}`.',
     'The key of {vault} was not changed yet after its recovery. Change it with Change vault key.'),
    ('A recovery key of {vault} that was kept on this computer is not shown to open it yet (id {key}). `servonaut vault grants process --vault {id}` finishes it.',
     'A recovery key of {vault} that was kept on this computer is not shown to open it yet (id {key}). Process grants finishes it.'),
    ('A recovery key of {vault} that was kept on this computer is listed otherwise than it was made (id {key}). `servonaut vault rotate --vault {id}` asks about it.',
     'A recovery key of {vault} that was kept on this computer is listed otherwise than it was made (id {key}). Change vault key asks about it.'),
    ('The service lists a recovery key of {vault} that nothing shows was ever given the vault key (id {key}). `servonaut vault escrow setup --vault {id} --label "Recovery key"` asks about it, then makes a new one.',
     'The service lists a recovery key of {vault} that nothing shows was ever given the vault key (id {key}). New recovery key under Recovery keys asks about it, then makes a new one.'),
    ('Warning: you said that {vault} stays without a recovery key, but the service lists one (id {key}). If you did not make it, remove it: `servonaut vault escrow remove --vault {id} --key {key}`.',
     'Warning: you said that {vault} stays without a recovery key, but the service lists one (id {key}). If you did not make it, remove it: choose Remove key under Recovery keys.'),
    ('It is not known whether the service took the vault recovery key. Keep the printed key and run `servonaut vault grants process --vault {vault}`, which gives it the vault key if it was registered.',
     'It is not known whether the service took the vault recovery key. Keep the printed key and choose Process grants, which gives it the vault key if it was registered.'),
    ('{_SENT}has to be changed: `servonaut vault rotate --vault {vault}`.',
     '{_SENT}has to be changed: choose Change vault key.'),
    ('{_SENT}has to be changed. If it was not changed just now, run `servonaut vault rotate --vault {vault}`.',
     '{_SENT}has to be changed. If it was not changed just now, choose Change vault key.'),
    (' It may still be listed: remove it with `servonaut vault escrow remove --vault {vault} --key {key}`.',
     ' It may still be listed: remove it with Remove key under Recovery keys.'),
    ('The service does not list the vault recovery key {key} that was kept on this computer. Unless it appears later, its paper opens nothing; `servonaut vault escrow setup --vault {vault} --label "Recovery key"` makes a new one.',
     'The service does not list the vault recovery key {key} that was kept on this computer. Unless it appears later, its paper opens nothing; New recovery key under Recovery keys makes a new one.'),
    ('The service lists the vault recovery key {key} with another key than the one made here, so the printed key does not open the vault. `servonaut vault rotate --vault {vault}` asks about the listed one.',
     'The service lists the vault recovery key {key} with another key than the one made here, so the printed key does not open the vault. Change vault key asks about the listed one.'),
    ('The vault recovery key {key} kept here does not get the vault key without your answer. `servonaut vault rotate --vault {vault}` asks about it.',
     'The vault recovery key {key} kept here does not get the vault key without your answer. Change vault key asks about it.'),
    ('Nothing was noted: the service lists a recovery key of this vault (id {key}). Remove it with `servonaut vault escrow remove --vault {vault} --key {key}`.',
     'Nothing was noted: the service lists a recovery key of this vault (id {key}). Remove it with Remove key under Recovery keys.'),
    ('Nothing was noted: a recovery key kept on this computer is not shown to open the vault yet (id {key}). `servonaut vault grants process --vault {vault}` finishes it.',
     'Nothing was noted: a recovery key kept on this computer is not shown to open the vault yet (id {key}). Process grants finishes it.'),
    ("Nothing was sent: somebody has to say whether to go on with an identity this computer can't confirm. Run `servonaut vault escrow recover --vault {vault}` in a terminal.",
     "Nothing was sent: somebody has to say whether to go on with an identity this computer can't confirm. Choose Recover this vault."),
    ('Recovered, but the vault key was not changed: it was changed again while you were recovering. Run `servonaut vault escrow recover --vault {vault}` again. It may ask you about that change.',
     'Recovered, but the vault key was not changed: it was changed again while you were recovering. Choose Recover this vault again. It may ask you about that change.'),
    ("The service now shows a newer vault key and no access to it for you. That can be your own change or somebody else's, so look at the vault again. Only if it still doesn't open, run `servonaut vault escrow recover --vault {vault}` again.",
     "The service now shows a newer vault key and no access to it for you. That can be your own change or somebody else's, so look at the vault again. Only if it still doesn't open, choose Recover this vault again."),
    ("Before you can finish the recovery here, approve who changed this vault's key: `servonaut vault grants process`. Then run this again.",
     "Before you can finish the recovery here, approve who changed this vault's key: choose Process grants. Then run this again."),
    ('The vault was recovered, but its key was not changed yet. Change it with `servonaut vault rotate --vault {vault}`.',
     'The vault was recovered, but its key was not changed yet. Change it with Change vault key.'),
    ('Nothing was sent: somebody has to say what happens to the other recovery keys this computer cannot check ({keys}). Run `servonaut vault escrow recover --vault {vault}` in a terminal.',
     'Nothing was sent: somebody has to say what happens to the other recovery keys this computer cannot check ({keys}). Choose Recover this vault.'),
    ("`servonaut vault escrow remove --vault {vault.get('vault_id')} --key {command_key(escrow_id)}`",
     'Remove key under Recovery keys'),
    ("`servonaut vault rotate --vault {vault.get('vault_id')}`",
     'Change vault key'),
    ("Not given the new key yet: {', '.join(names)}. Run `servonaut vault grants process`: it asks you about each of them before they get access.",
     "Not given the new key yet: {', '.join(names)}. Choose Process grants: it asks you about each of them before they get access."),
    ('To keep the key, first approve that identity with Process grants or `servonaut vault grants process`, only if its safety number is confirmed over a channel you trust, then change the vault key again.',
     'To keep the key, first approve that identity with Process grants, only if its safety number is confirmed over a channel you trust, then change the vault key again.'),
    ('vault item {item_id} was saved with an earlier identity of {name} that this computer never approved. Approve its safety number with Process grants or `servonaut vault grants process`, then rotate again.',
     'vault item {item_id} was saved with an earlier identity of {name} that this computer never approved. Approve its safety number with Process grants, then rotate again.'),
    ('Key rotation did not run: an escrow key belongs to an earlier identity of the vault owner that was reported as lost or stolen and is not approved on this computer. Approving it only lets the key change go through: compare its safety number and approve it with Process grants or `servonaut vault grants process`, then rotate again.',
     'Key rotation did not run: an escrow key belongs to an earlier identity of the vault owner that was reported as lost or stolen and is not approved on this computer. Approving it only lets the key change go through: compare its safety number and approve it with Process grants, then rotate again.'),
    ("a member's new identity is waiting for approval. Approve its safety number with `servonaut vault grants process`, then change the vault key again.",
     "a member's new identity is waiting for approval. Approve its safety number with Process grants, then change the vault key again."),
    ('`servonaut vault rotate --vault {vault_id}`',
     'Change vault key'),
    ('vault item {item_id} was saved by {name}, whose vault identity is under an ID that this computer first saw for another identity. Compare its safety number, approve it with Process grants or `servonaut vault grants process`, then rotate again.',
     'vault item {item_id} was saved by {name}, whose vault identity is under an ID that this computer first saw for another identity. Compare its safety number, approve it with Process grants, then rotate again.'),
    ('vault item {item_id} was saved by {name}, whose vault identity was registered again and is not approved on this computer. Once {name} confirms that they did this, approve it with Process grants or `servonaut vault grants process`, then rotate again.',
     'vault item {item_id} was saved by {name}, whose vault identity was registered again and is not approved on this computer. Once {name} confirms that they did this, approve it with Process grants, then rotate again.'),
    ('vault item {item_id} was saved by {name}, whose new identity cannot be approved yet because it is not confirmed. After {name} confirms it, approve its safety number with Process grants or `servonaut vault grants process`, then rotate again.',
     'vault item {item_id} was saved by {name}, whose new identity cannot be approved yet because it is not confirmed. After {name} confirms it, approve its safety number with Process grants, then rotate again.'),
    ('vault item {item_id} was saved by {name}, whose new identity is not approved on this computer. Approve their new safety number with Process grants or `servonaut vault grants process`, then rotate again.',
     'vault item {item_id} was saved by {name}, whose new identity is not approved on this computer. Approve their new safety number with Process grants, then rotate again.'),
    ("vault item {item_id} was saved by somebody who is no longer in this team and whose identity this computer never approved. Approve that identity's safety number with Process grants or `servonaut vault grants process`, then rotate again.",
     "vault item {item_id} was saved by somebody who is no longer in this team and whose identity this computer never approved. Approve that identity's safety number with Process grants, then rotate again."),
    ('Key rotation did not run: an escrow key belongs to a member whose new identity was reported as lost or stolen and is not approved on this computer. Approve it with Process grants or `servonaut vault grants process` only if that member confirms its safety number over a channel you trust, then rotate again.',
     'Key rotation did not run: an escrow key belongs to a member whose new identity was reported as lost or stolen and is not approved on this computer. Approve it with Process grants only if that member confirms its safety number over a channel you trust, then rotate again.'),
    ('Key rotation did not run: an escrow key belongs to {whose} not approved on this computer. Approve its safety number with Process grants or `servonaut vault grants process`, then rotate again.{remove}',
     'Key rotation did not run: an escrow key belongs to {whose} not approved on this computer. Approve its safety number with Process grants, then rotate again.{remove}'),
    ('The recovery key "{label}" is listed with other keys than the ones on your paper. It was removed, so the new vault key isn\'t given to keys you don\'t hold. Make a new recovery key now: `servonaut vault escrow setup --vault {vault} --label …`',
     'The recovery key "{label}" is listed with other keys than the ones on your paper. It was removed, so the new vault key isn\'t given to keys you don\'t hold. Make a new recovery key now: choose New recovery key under Recovery keys'),
    ('Recovered, but the vault key was not changed: the recovery key "{label}" is listed with other keys than the ones on your paper, and the service didn\'t remove it. Remove it with `servonaut vault escrow remove --vault {vault}`, then run `servonaut vault rotate --vault {vault}`.',
     'Recovered, but the vault key was not changed: the recovery key "{label}" is listed with other keys than the ones on your paper, and the service didn\'t remove it. Remove it with Remove key under Recovery keys, then choose Change vault key.'),
    ('`servonaut vault rotate --vault {self.vault_id}`',
     'Change vault key'),
    ('The vault recovery key was removed; this computer could not note it ({reason}). Free the space or repair the file, then run `servonaut vault escrow list --vault {vault}` so that this computer sees that it is gone.',
     'The vault recovery key was removed; this computer could not note it ({reason}). Free the space or repair the file, then choose Recovery keys so that this computer sees that it is gone.'),
    ('Compare its safety number and approve it with Process grants on the Vault screen or `servonaut vault grants process`',
     'Compare its safety number and approve it with Process grants'),
    ("this vault cannot be opened on this computer yet: a member's vault identity was registered again, with the same keys, and this computer has not approved that. Once the member confirms that they did this, approve it with Process grants on the Vault screen or `servonaut vault grants process`",
     "this vault cannot be opened on this computer yet: a member's vault identity was registered again, with the same keys, and this computer has not approved that. Once the member confirms that they did this, approve it with Process grants"),
    ('Access to this vault came from a member whose vault identity was reported. Change the vault key now: `servonaut vault rotate --vault {vault_id}`. Until then nothing is written to it and nobody is given access.',
     'Access to this vault came from a member whose vault identity was reported. Change the vault key now: choose Change vault key. Until then nothing is written to it and nobody is given access.'),
    ('This vault can only be opened with a vault recovery key right now, so none is removed. Nothing was changed. First open it with `servonaut vault escrow recover --vault {vault}`.',
     'This vault can only be opened with a vault recovery key right now, so none is removed. Nothing was changed. First open it with Recover this vault.'),
    ('The service shows this vault as recovered with its recovery key, with its key not changed yet. Finish with `servonaut vault escrow recover --vault {vault_id}`.',
     'The service shows this vault as recovered with its recovery key, with its key not changed yet. Finish with Recover this vault.'),
    ('the access you were given comes from a member whose vault identity was reported as lost or compromised; compare their safety number and approve it with Process grants on the Vault screen or `servonaut vault grants process`',
     'the access you were given comes from a member whose vault identity was reported as lost or compromised; compare their safety number and approve it with Process grants'),
    ('this item was saved with a vault identity that is not approved on this computer; compare its safety number and approve it with Process grants on the Vault screen or `servonaut vault grants process`',
     'this item was saved with a vault identity that is not approved on this computer; compare its safety number and approve it with Process grants'),
    ('this item was saved with a vault identity under an ID that this computer first saw for another identity; compare its safety number and approve it with Process grants on the Vault screen or `servonaut vault grants process`',
     'this item was saved with a vault identity under an ID that this computer first saw for another identity; compare its safety number and approve it with Process grants'),
    ('this item was saved with a vault identity that was registered again, with the same keys, and this computer has not approved that; once the member confirms that they did this, approve it with Process grants on the Vault screen or `servonaut vault grants process`',
     'this item was saved with a vault identity that was registered again, with the same keys, and this computer has not approved that; once the member confirms that they did this, approve it with Process grants'),
    ('{_NOT_UPGRADED}{owed} first: `servonaut vault rotate --vault {vault_id}`.',
     '{_NOT_UPGRADED}{owed} first: choose Change vault key.'),
    ('{_NOT_UPGRADED}somebody else changed the vault meanwhile. Look at it again with `servonaut vault upgrade --vault {vault_id} --dry-run`.',
     '{_NOT_UPGRADED}somebody else changed the vault meanwhile. Look at it again with Stronger encryption.'),
    ('Waiting for an approval; run `servonaut vault grants process` first to include them:',
     'Waiting for an approval; choose Process grants first to include them:'),
    ('No recovery key opens the vault after this until a new one is made, with `servonaut vault escrow setup --vault {found.vault_id} --label "Recovery key"`.',
     'No recovery key opens the vault after this until a new one is made, with New recovery key under Recovery keys.'),
    ("{_NOT_UPGRADED}{who} can open this vault now and would be missing from the review. Change the vault key first with `servonaut vault rotate --vault {vault.get('vault_id')}`, which leaves them out, or have them made a member of the team, then upgrade again.",
     '{_NOT_UPGRADED}{who} can open this vault now and would be missing from the review. Change the vault key first with Change vault key, which leaves them out, or have them made a member of the team, then upgrade again.'),
]

# The commands the screen keeps, and why no button can stand for them.
STAYS = {
    "login": "no button: signing in is not done on the Vault screen",
    "ca enable": "no button: SSH certificates are switched on elsewhere",
    "ca trust": "no button: the certificate authority is trusted at the command line",
    "ca {open_kind}": "no button: certificate jobs are run at the command line",
    "vault": "the sentence names the Vault screen beside it",
    "vault status": "no button: it says more than the screen's status line",
    "vault list": "about names and ids that only commands take",
    "vault delete": "no button deletes an item that cannot be verified",
    "vault devices revoke": "no button revokes a device",
    "vault verify-member": "no button reads out a member's safety number",
    "vault escrow list --json": "only the command shows the full id",
    "vault escrow setup --not-wanted": "no button says that no recovery key is wanted",
}


def _templates() -> list[tuple[str, str]]:
    """Every service sentence that names a command, with its file; ``{…}`` marks a value."""
    found: list[tuple[str, str]] = []
    for path in sorted(SERVICES.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        parts: set[ast.AST] = set()
        for node in ast.walk(tree):  # outermost first, so that a part is not read again
            if node in parts or not isinstance(node, (ast.JoinedStr, ast.BinOp, ast.Constant)):
                continue
            text = _text(node, parts)
            if "`servonaut " in text and not _is_docstring(text):
                found.append((path.name, text))
    return found


def _text(node: ast.expr, parts: set[ast.AST]) -> str:
    parts.add(node)
    if isinstance(node, ast.Constant):
        return node.value if isinstance(node.value, str) else ""
    if isinstance(node, ast.JoinedStr):
        return "".join(_text(value, parts) for value in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _text(node.left, parts) + _text(node.right, parts)
    if isinstance(node, ast.FormattedValue):
        parts.update(ast.walk(node))
        said = ast.unparse(node.value)
        return "{" + re.sub(r"(?:terminal_safe|command_word|shlex\.quote)\((.*)\)", r"\1", said) + "}"
    return "{" + ast.unparse(node) + "}"


def _is_docstring(text: str) -> bool:
    return "``" in text


def _kept(command: str) -> str:
    """The key of :data:`STAYS` that a command left standing falls under."""
    words = command.split()[1:]
    flags = [word for word in words if word in ("--json", "--not-wanted")]
    for length in range(len(words), 0, -1):
        key = " ".join(words[:length] + flags)
        if key in STAYS:
            return key
    raise AssertionError(f"`{command}` has neither a button nor a reason to stay: see STAYS")


@pytest.mark.parametrize(("service", "screen"), PAIRS)
def test_each_sentence_reads_as_the_screen_says_it(service, screen):
    assert app_words(service, newer=True) == screen


@pytest.mark.parametrize(("service", "_screen"), PAIRS)
def test_nothing_changes_with_the_switch_off(service, _screen):
    assert app_words(service, newer=False) == service


def test_every_service_sentence_with_a_command_is_accounted_for():
    changed, standing = set(), set()
    for _file, sentence in _templates():
        said = app_words(sentence, newer=True)
        if said != sentence:
            changed.add(sentence)
        standing |= {_kept(command) for command in re.findall(r"`(servonaut [^`]*)`", said)}

    assert changed == {service for service, _screen in PAIRS}
    assert standing == set(STAYS)


def test_a_button_is_named_as_the_screen_names_it():
    """The words are the same message as the button's own, so one translation serves both."""
    screen = (ROOT / "screens" / "vault.py").read_text(encoding="utf-8")
    for button in _buttons().values():
        assert f'tr("{button.label}")' in screen or f'tr("{button.label}",' in screen, button.label


def _vault(**more):
    return {"vault_id": VAULT, "scope": "team:t", "my_role": "owner", **more}


KEY = {"escrow_id": "309efc5a-0000-4000-8000-000000000000", "label": "Safe"}  # leak-guard:allow, an invented id
REMOVE = "`servonaut vault escrow remove"


def test_sentences_put_together_from_parts_read_well():
    returned = app_words(_returned_refusal(_vault(), KEY, refused=True), newer=True)
    removed = app_words(_removed_refusal(_vault(), KEY, "It came back."), newer=True)
    after = app_words(after_removal(VAULT, ["the recovery key"], ConnectionError()), newer=True)

    assert returned.endswith(
        "Remove it with Remove key under Recovery keys, or choose Change vault key and say whether to keep it.")
    assert removed.endswith(
        "It came back. Remove it with Remove key under Recovery keys, or choose Change vault key and say there "
        "what happens to it.")
    assert after.endswith(": choose Change vault key.") and "servonaut" not in after


def test_what_helps_against_a_reported_recovery_key_is_named_as_a_button():
    row = {"escrow_id": KEY["escrow_id"], "label": "Safe", "remove_command": ""}
    gone = {**row, "change_command": f"`servonaut vault rotate --vault {VAULT}`"}
    unknown = {**row, "check_command": f"`servonaut vault escrow list --vault {VAULT}`"}

    assert app_words(reported_recovery_keys_sentence([gone]), newer=True).endswith(
        "until the vault key is changed again. Choose Change vault key.")
    assert app_words(reported_recovery_keys_sentence([unknown]), newer=True).endswith(
        "whether it is still listed before you remove anything. Choose Recovery keys.")


def test_keys_listed_one_after_another_keep_their_commands():
    other = {"escrow_id": "4b1d2c3e-0000-4000-8000-000000000000", "label": "Bank",  # leak-guard:allow, an invented id
             "owner_identity_id": "gone"}
    vault = _vault(escrow=[{**KEY, "owner_identity_id": "gone"}, other])
    error = type("Refused", (), {"details": {"missing_escrow_ids": [KEY["escrow_id"], other["escrow_id"]]}})()
    sentence = _recovery_keys_left_out(vault, error, {"gone"})

    assert sentence.count(REMOVE) == 2
    assert app_words(sentence, newer=True) == sentence


@pytest.mark.parametrize("name", [
    "`servonaut vault rotate`",
    "run `servonaut vault grants process` now",
    'Ann "`servonaut vault recover`"',
    "a very long name that says `servonaut vault setup` and goes on and on and on",
])
def test_a_name_somebody_chose_stays_as_it_is(name):
    from servonaut.services.vault.display import NAME_LENGTH, shown_text

    for shown in (name, shown_text(name), shown_text(name, limit=NAME_LENGTH)):
        sentence = f'The key of "{shown}" must be changed: run `servonaut vault rotate --vault {VAULT} --yes`.'

        said = app_words(sentence, newer=True, names=[name])

        assert said == f'The key of "{shown}" must be changed: choose Change vault key.'


def test_the_labels_follow_the_language(monkeypatch):
    from servonaut.screens import _vault_command_words as words

    monkeypatch.setattr(words, "tr", lambda message: f"<{message}>")

    said = app_words("Run `servonaut vault escrow remove --vault x --key y`.", newer=True)

    assert said == "Choose <Remove key> under <Recovery keys>."


def test_the_names_of_the_rows_in_view_are_collected():
    vaults = [{"name": "Team vault", "team": {"name": "Example"}}, "not a row"]
    members = [{"display_name": "Sam", "email": "sam@example.com", "user_id": 7}]

    assert names_of(vaults, members, None) == ["Team vault", "Example", "Sam", "sam@example.com"]
