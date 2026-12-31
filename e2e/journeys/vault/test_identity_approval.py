"""Journeys: a vault identity this computer never approved is offered for approval, on any computer.

Real CLI child processes, one home per person (and one per identity a person
leaves behind), against the hermetic FakeCloud:

* a member's vault is closed because an admin who reset their Vault identity
  rotated the vault key; ``vault grants process`` offers that identity with its
  safety number, which is the number the admin's own computer reports, and only
  an answer of ``y`` opens the vault;
* an earlier identity of an admin, never seen on the member's computer, stays
  untrusted: what it wrote cannot be read until the identity is approved, and
  approving it does not become the admin's current identity;
* with ``vault.auto_grant`` off an owner still gets the offer, and the
  rotation that waited for it runs.

``--yes`` and a run without a terminal approve nothing.
"""

from __future__ import annotations

import json
import os
import re
import signal
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

from e2e.harness import fleet
from e2e.harness.bootstrap import Sandbox
from e2e.harness.fake_cloud.routes_vault import TEAM_ID, TEAM_SLUG
from e2e.harness.processes import require_armed
from e2e.harness.seed import HomeSeeder
from e2e.harness.session_seed import seed_relay_config, seed_session
from e2e.harness.terminal import _PlainText, _read_until, _start_on_pty
from e2e.journeys.vault.test_cli_vault import (
    _assert_only_getpass_tty_access,
    _configure_test_custody,
    _setup_with_recovery_confirmation,
)
from e2e.journeys.vault.test_team_member_onboarding import _teams_as
from servonaut.config.schema import VaultConfig
from servonaut.services.vault import crypto

pytestmark = [pytest.mark.e2e_pr]

OWNER_ID = 4242
ADMIN_ID = 4243
MEMBER_ID = 4244
SECOND_ADMIN_ID = 4245

WAIT_SECONDS = 120.0
PROMPT = "[y/N] "
QUESTION = "Approve this identity? [y/N]"
NOTHING_APPROVED = "Nothing was approved. Run `servonaut vault grants process` in a terminal to compare safety numbers."
CLOSED_TEXT = "this vault cannot be opened on this computer yet"
SIGNER_TEXT = "this item was saved with a vault identity that is not approved on this computer"
_SAFETY_NUMBER = re.compile(r"Safety number: ((?:\d{5} ){11}\d{5})")


def _json(result: Any) -> Any:
    assert result.returncode == 0, result.describe()
    return json.loads(result.stdout)


@dataclass
class Prompted:
    """A command run on a terminal: what it printed and what each prompt was answered."""

    returncode: int
    text: str
    # (what was printed since the previous prompt, the answer typed) per prompt
    prompts: list[tuple[str, str]] = field(default_factory=list)

    def safety_numbers(self) -> list[str]:
        return _SAFETY_NUMBER.findall(self.text)


def on_terminal(
    journey: Any, home: Sandbox, servonaut_cmd: list[str], *args: str,
    answer: Callable[[str], str] = lambda _block: "y", markers: tuple[str, ...] = (PROMPT,),
) -> Prompted:
    """Run a command on a real pty, answering each prompt with ``answer(what_was_shown)``.

    A prompt is one that ends in one of *markers*.
    """
    process, master = _start_on_pty(
        [*servonaut_cmd, *args], env=journey.child_env(home), cwd=home.base, size=(160, 50),
    )
    screen = _PlainText()
    prompts: list[tuple[str, str]] = []
    shown_until = 0
    try:
        while _read_until(
            master, screen, lambda text: sum(text.count(marker) for marker in markers) > len(prompts),
            time.monotonic() + WAIT_SECONDS, "a [y/N] prompt",
        ):
            block = screen.text[shown_until:]
            typed = answer(block)
            os.write(master, (typed + "\n").encode("ascii"))
            prompts.append((block, typed))
            shown_until = len(screen.text)
        returncode = process.wait(timeout=60)
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=10)
        os.close(master)
    require_armed(journey.armed_log, pid=process.pid)
    journey.children.append(f"$ {' '.join(process.args)}\n[exit {returncode}]\n--- pty ---\n{screen.text}")
    return Prompted(returncode, screen.text, prompts)


@dataclass
class Cast:
    """The people of one journey and how to run their computers."""

    journey: Any
    fake_cloud: Any
    cli: Callable[..., Any]
    servonaut_cmd: list[str]
    owner: Sandbox
    vault_id: str = ""
    item_ids: list[str] = field(default_factory=list)

    @property
    def cloud(self) -> Any:
        return self.fake_cloud.vault

    def home(self, prefix: str, *, vault: VaultConfig | None = None, signed_in: bool = False) -> Sandbox:
        """A child home close to the test root (a short path keeps the private agent socket short)."""
        sandbox = Sandbox(self.journey.ctx.root / f"{prefix}{self.journey.directory.name[:4]}").create()
        self.journey.homes.append(sandbox.home)
        seeder = HomeSeeder(sandbox.home, api_url=self.fake_cloud.url)
        seed_relay_config(seeder, **({"vault": vault} if vault else {}))
        seeder.cache(fleet.cache_rows(), fresh=True)
        if signed_in:
            seed_session(sandbox.home, self.fake_cloud)
        return sandbox

    def sign_in(self, prefix: str, user_id: int, *, vault: VaultConfig | None = None) -> Sandbox:
        home = self.home(prefix, vault=vault)
        self.fake_cloud.sign_in_next_as(user_id)
        login = self.cli(home, "login", "--no-browser")
        assert login.returncode == 0, login.describe()
        return home

    def setup(self, home: Sandbox) -> None:
        setup, _ = _setup_with_recovery_confirmation(self.journey, home, self.servonaut_cmd)
        assert setup.returncode == 0, setup.text
        _assert_only_getpass_tty_access(self.journey)

    def join(self, prefix: str, user_id: int, *, vault: VaultConfig | None = None) -> Sandbox:
        """Sign in as an invited, accepted team member and set their Vault identity up."""
        home = self.sign_in(prefix, user_id, vault=vault)
        self.setup(home)
        return home

    def reset(self, prefix: str, user_id: int, *, vault: VaultConfig | None = None) -> Sandbox:
        """The user resets their Vault identity: a new computer with a replacement identity."""
        self.cloud.retire_identity(user_id)
        return self.join(prefix, user_id, vault=vault)

    def import_item(self, home: Sandbox, name: str) -> str:
        path = home.home / f"{name}.pem"
        path.write_bytes(Ed25519PrivateKey.generate().private_bytes(Encoding.PEM, PrivateFormat.OpenSSH, NoEncryption()))
        path.chmod(0o600)
        imported = _json(self.cli(home, "vault", "import", "ssh", "--vault", self.vault_id, "--path", str(path), "--json"))
        self.item_ids.append(imported["item_id"])
        return imported["item_id"]

    def grant_as(self, home: Sandbox, *, expect_changed: bool = True) -> Prompted:
        """``grants process`` on a terminal: a member whose identity changed is approved and granted."""
        ran = on_terminal(self.journey, home, self.servonaut_cmd, "vault", "grants", "process", "--vault", self.vault_id)
        assert ran.returncode == 0, ran.text
        if expect_changed:
            assert ran.prompts and "identity changed since this computer last saw it" in ran.prompts[0][0], ran.text
        return ran

    def identity_of(self, user_id: int) -> dict[str, Any]:
        return self.cloud._identities[user_id]

    def own_safety_number(self, home: Sandbox) -> str:
        """The number the person's own computer reports for its Vault identity."""
        status = _json(self.cli(home, "vault", "status", "--json"))
        return crypto.safety_number(bytes.fromhex(status["fingerprint"]))

    def pins(self, home: Sandbox) -> dict[str, str]:
        state = json.loads((Path(home.home) / ".servonaut" / "vault" / "state.json").read_text("utf-8"))
        return state["identity_pins"]

    def reveal(self, home: Sandbox, item_id: str) -> Any:
        """Open one item's content (verifies the vault and the item's signers; --json never prints it)."""
        return self.cli(home, "vault", "show", item_id, "--vault", self.vault_id, "--reveal", "--yes", "--json")

    def names(self, home: Sandbox) -> Any:
        """``vault items --names``: reads the vault key, so a closed vault fails."""
        return self.cli(home, "vault", "items", "--vault", self.vault_id, "--names", "--json")

    def version(self) -> int:
        return int(self.cloud._vaults[self.vault_id]["current_version"])


def switch_automatic_grants_off(home: Sandbox) -> None:
    """``vault.auto_grant`` off in the person's saved configuration (the Settings page's switch)."""
    path = Path(home.home) / ".servonaut" / "config.json"
    config = json.loads(path.read_text("utf-8"))
    config["vault"]["auto_grant"] = False
    path.write_text(json.dumps(config), encoding="utf-8")


async def start_team(
    journey: Any, fake_cloud: Any, cli: Callable[..., Any], servonaut_cmd: list[str], *,
    owner_vault: VaultConfig | None = None, invited: dict[int, tuple[str, str]],
) -> Cast:
    """A team whose owner has a Vault identity, a team vault and one item; *invited* people accepted."""
    fake_cloud.configure(plan="teams", mcp_connections=0)
    fake_cloud.account.configure(teams=[])
    fake_cloud.account.create_team(name="Example team", slug=TEAM_SLUG, team_id=TEAM_ID, owner_user_id=OWNER_ID)
    _configure_test_custody(journey)
    cast = Cast(journey, fake_cloud, cli, servonaut_cmd, owner=None)  # type: ignore[arg-type]
    cast.owner = cast.home("o", vault=owner_vault, signed_in=True)
    cast.setup(cast.owner)
    cast.vault_id = _json(cli(cast.owner, "vault", "create", "--team", TEAM_SLUG, "--name", "Team vault", "--json"))["vault_id"]
    cast.import_item(cast.owner, "owner-key")
    owner_teams = _teams_as(fake_cloud.tokens()[0])
    for user_id, (email, role) in invited.items():
        fake_cloud.add_user(user_id, email=email, name=email.split("@")[0].title())
        accepted = await owner_teams.invite_member(TEAM_SLUG, email, role)
        assert accepted["accept_url"]
        assert fake_cloud.accept_invitation(email)["user"]["id"] == user_id
    return cast


@pytest.mark.asyncio
@pytest.mark.timeout(300)  # dozens of commands, each with its own limit
async def test_a_member_approves_an_admin_who_reset_and_rotated(journey, fake_cloud, cli, servonaut_cmd):
    cast = await start_team(
        journey, fake_cloud, cli, servonaut_cmd,
        invited={ADMIN_ID: ("admin@example.com", "admin"), MEMBER_ID: ("member@example.com", "member")},
    )
    vault_id, owner_item = cast.vault_id, cast.item_ids[0]
    first_admin = cast.join("a", ADMIN_ID)
    member = cast.join("m", MEMBER_ID)
    first_fingerprint = cast.identity_of(ADMIN_ID)["fingerprint"]
    granted = _json(cli(cast.owner, "vault", "grants", "process", "--yes", "--json"))
    assert sorted(g["recipient_user_id"] for run in granted for g in run["accepted"]) == [ADMIN_ID, MEMBER_ID]

    # The member reads the vault once: that pins the admin's first identity on their computer.
    assert _json(cast.names(member))["data"][0]["item_id"] == owner_item
    assert cast.pins(member)[str(ADMIN_ID)] == first_fingerprint

    # The admin resets their identity, is approved and granted by the owner, and rotates the vault key.
    new_admin = cast.reset("b", ADMIN_ID)
    new_fingerprint = cast.identity_of(ADMIN_ID)["fingerprint"]
    assert new_fingerprint != first_fingerprint
    cast.grant_as(cast.owner)
    cast.cloud.require_rotation(vault_id)
    rotated = _json(cli(new_admin, "vault", "grants", "process", "--yes", "--json"))
    assert cast.version() == 2, rotated

    # Closed on the member's computer, with words that name the way out; nothing else is affected.
    closed = cast.names(member)
    assert closed.returncode == 1, closed.describe()
    assert CLOSED_TEXT in closed.stderr and "servonaut vault grants process" in closed.stderr, closed.describe()
    listed = _json(cli(member, "vault", "list", "--json"))
    assert [row["vault_id"] for row in listed] == [vault_id]

    # --yes and a run without a terminal approve nothing, say so, and are not failures.
    declined = cli(member, "vault", "grants", "process", "--yes", "--json")
    assert declined.returncode == 0, declined.describe()
    [run] = json.loads(declined.stdout)
    assert run["vault_blocked"] is True
    assert run["identity_approvals"]["approved"] == [] and len(run["identity_approvals"]["pending"]) == 1
    assert NOTHING_APPROVED in declined.stderr
    piped = cli(member, "vault", "grants", "process", stdin="y\n")
    assert piped.returncode == 0 and NOTHING_APPROVED in piped.stderr, piped.describe()
    assert cast.pins(member)[str(ADMIN_ID)] == first_fingerprint

    # On a terminal the identity is offered with the number the admin's own computer reports; n keeps it closed.
    admin_number = cast.own_safety_number(new_admin)
    refused = on_terminal(journey, member, servonaut_cmd, "vault", "grants", "process", answer=lambda _block: "n")
    assert refused.returncode == 0, refused.text
    assert [prompt[1] for prompt in refused.prompts] == ["n"], refused.text
    assert refused.prompts[0][0].count(QUESTION) == 1 and refused.safety_numbers() == [admin_number], refused.text
    assert "this vault cannot be opened on this computer" in refused.text
    assert cast.names(member).returncode == 1
    assert cast.pins(member)[str(ADMIN_ID)] == first_fingerprint

    approved = on_terminal(journey, member, servonaut_cmd, "vault", "grants", "process")
    assert approved.returncode == 0, approved.text
    assert [prompt[1] for prompt in approved.prompts] == ["y"] and approved.safety_numbers() == [admin_number]
    assert "Approved 1 vault identity." in approved.text, approved.text
    assert [row["item_id"] for row in _json(cast.names(member))["data"]] == [owner_item]
    assert cast.reveal(member, owner_item).returncode == 0
    # A changed current identity replaces the pin; the earlier one stays trusted as history.
    assert cast.pins(member)[str(ADMIN_ID)] == new_fingerprint
    assert cast.pins(member)[f"{ADMIN_ID}:{first_fingerprint}"] == first_fingerprint
    # Nothing is left to approve.
    again = on_terminal(journey, member, servonaut_cmd, "vault", "grants", "process")
    assert again.returncode == 0 and again.prompts == [], again.text


@pytest.mark.asyncio
@pytest.mark.timeout(300)  # dozens of commands, each with its own limit
async def test_an_in_between_identity_stays_untrusted_until_approved(journey, fake_cloud, cli, servonaut_cmd):
    cast = await start_team(
        journey, fake_cloud, cli, servonaut_cmd,
        invited={ADMIN_ID: ("admin@example.com", "admin"), MEMBER_ID: ("member@example.com", "member")},
    )
    vault_id, owner_item = cast.vault_id, cast.item_ids[0]
    cast.join("a", ADMIN_ID)
    cast.grant_as(cast.owner, expect_changed=False)

    # The admin resets twice; the identity in between saved an item.
    in_between = cast.reset("b", ADMIN_ID)
    in_between_fingerprint = cast.identity_of(ADMIN_ID)["fingerprint"]
    cast.grant_as(cast.owner)
    between_item = cast.import_item(in_between, "between-key")
    cast_current_home = cast.reset("c", ADMIN_ID)
    current_fingerprint = cast.identity_of(ADMIN_ID)["fingerprint"]
    cast.grant_as(cast.owner)

    # A member who joins now sees only the admin's latest identity: it is pinned on first use.
    member = cast.join("m", MEMBER_ID)
    granted = _json(cli(cast.owner, "vault", "grants", "process", "--yes", "--json"))
    assert [g["recipient_user_id"] for run in granted for g in run["accepted"]] == [MEMBER_ID]
    items = _json(cli(member, "vault", "items", "--vault", vault_id, "--json"))
    assert sorted(row["item_id"] for row in items["data"]) == sorted([owner_item, between_item])
    assert cast.reveal(member, owner_item).returncode == 0
    assert cast.pins(member)[str(ADMIN_ID)] == current_fingerprint
    untrusted = cast.reveal(member, between_item)
    assert untrusted.returncode == 1 and SIGNER_TEXT in untrusted.stderr, untrusted.describe()
    assert "servonaut vault grants process" in untrusted.stderr

    # A computer that does not trust the earlier identity cannot confirm its number; the owner's does
    # (it pinned the identity when it was the admin's current one) and reads it out.
    in_between_number = cast.own_safety_number(in_between)
    unconfirmed = _json(cli(member, "vault", "verify-member", str(ADMIN_ID), "--json"))
    assert unconfirmed["safety_number"] == cast.own_safety_number(cast_current_home)
    [identity] = unconfirmed["earlier_identities"]
    assert (identity["safety_number"], identity["approved_here"]) == (None, False)
    owner_read = _json(cli(cast.owner, "vault", "verify-member", str(ADMIN_ID), "--json"))
    [identity] = owner_read["earlier_identities"]
    assert (identity["safety_number"], identity["approved_here"]) == (in_between_number, True)

    # --yes approves nothing; on a terminal the earlier identity is offered and approving it opens its item.
    declined = cli(member, "vault", "grants", "process", "--yes", "--json")
    assert declined.returncode == 0 and NOTHING_APPROVED in declined.stderr, declined.describe()
    assert cast.reveal(member, between_item).returncode == 1
    approved = on_terminal(journey, member, servonaut_cmd, "vault", "grants", "process")
    assert approved.returncode == 0, approved.text
    assert [prompt[1] for prompt in approved.prompts] == ["y"], approved.text
    assert "earlier vault identity" in approved.prompts[0][0] and approved.safety_numbers() == [in_between_number]
    assert cast.reveal(member, between_item).returncode == 0
    # The earlier identity is trusted for what it signed; it did not become the admin's current identity.
    pins = cast.pins(member)
    assert pins[str(ADMIN_ID)] == current_fingerprint
    assert pins[f"{ADMIN_ID}:{in_between_fingerprint}"] == in_between_fingerprint
    after = _json(cli(member, "vault", "verify-member", str(ADMIN_ID), "--json"))
    [identity] = after["earlier_identities"]
    assert (identity["safety_number"], identity["approved_here"]) == (in_between_number, True)


@pytest.mark.asyncio
@pytest.mark.timeout(300)  # dozens of commands, each with its own limit
async def test_approval_is_offered_with_automatic_grants_off(journey, fake_cloud, cli, servonaut_cmd):
    cast = await start_team(
        journey, fake_cloud, cli, servonaut_cmd,
        invited={ADMIN_ID: ("admin@example.com", "admin"), SECOND_ADMIN_ID: ("second@example.com", "admin")},
    )
    vault_id = cast.vault_id
    cast.join("a", ADMIN_ID)
    second = cast.join("d", SECOND_ADMIN_ID)
    granted = _json(cli(cast.owner, "vault", "grants", "process", "--yes", "--json"))
    assert sorted(g["recipient_user_id"] for run in granted for g in run["accepted"]) == [ADMIN_ID, SECOND_ADMIN_ID]
    # The second admin's computer pins the first admin's identity while it processes the (empty) queue.
    assert _json(cli(second, "vault", "grants", "process", "--yes", "--json"))[0]["accepted"] == []
    switch_automatic_grants_off(cast.owner)

    # The admin resets, the second admin approves and grants the new identity, which then saves an item.
    reset_admin = cast.reset("b", ADMIN_ID)
    cast.grant_as(second)
    cast.import_item(reset_admin, "reset-admin-key")
    cast.cloud.require_rotation(vault_id)
    assert cast.version() == 1

    # Without an approval the owner's rotation is refused: the item was written by an identity they never approved.
    before = len(fake_cloud.requests(f"/api/v1/vaults/{vault_id}/rotate"))
    declined = cli(cast.owner, "vault", "grants", "process", "--yes", "--json")
    assert declined.returncode == 0, declined.describe()
    [run] = json.loads(declined.stdout)
    assert run["rotation_blocked"].startswith("Key rotation did not run"), run
    assert run["identity_approvals"]["approved"] == [] and cast.version() == 1
    assert len(fake_cloud.requests(f"/api/v1/vaults/{vault_id}/rotate")) == before

    # On a terminal the identity is offered, y approves it and the rotation runs; nobody is granted by the run.
    grants_before = len(fake_cloud.requests(f"/api/v1/vaults/{vault_id}/grants", method="POST"))
    ran = on_terminal(journey, cast.owner, servonaut_cmd, "vault", "grants", "process", "--vault", vault_id)
    assert ran.returncode == 0, ran.text
    assert [prompt[1] for prompt in ran.prompts] == ["y"], ran.text
    assert QUESTION in ran.text and ran.safety_numbers() == [cast.own_safety_number(reset_admin)], ran.text
    assert cast.version() == 2
    assert len(fake_cloud.requests(f"/api/v1/vaults/{vault_id}/grants", method="POST")) == grants_before
    assert len(fake_cloud.requests(f"/api/v1/vaults/{vault_id}/rotate", method="POST")) == 1
    assert "rotation_blocked" not in ran.text
    assert cast.pins(cast.owner)[str(ADMIN_ID)] == cast.identity_of(ADMIN_ID)["fingerprint"]
