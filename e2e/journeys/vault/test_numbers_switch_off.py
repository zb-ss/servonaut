"""With the newer vault format off, the commands that show a safety number say and send what they did before.

The test service lists published keys for every member.  What each command
prints and sends is compared with a recording of the app as released; values
that differ from run to run (ids, keys, signatures, days) are named or masked,
so any other safety number shows up as a difference.
Added to it since: the note in the local state who has a vault's key (``key_holders``).
"""

from __future__ import annotations

import base64
import json
import re
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from e2e.harness.session_seed import seed_session
from e2e.journeys.vault.test_fake_vault_first_recipients import THIRD, join
from e2e.journeys.vault.test_fake_vault_format2 import MEMBER, OWNER, World
from e2e.journeys.vault.test_vault_key_names import _vault_config
from servonaut.cli import vault as cli_vault
from servonaut.services.api_client import APIClient
from servonaut.services.auth_service import AuthService
from servonaut.services.vault import crypto
from servonaut.services.vault.command_service import VaultCommandService
from servonaut.services.vault.identity_store import IdentityStore, LocalDevice, LocalIdentity
from tests.format2_position import only_off

pytestmark = [pytest.mark.e2e_pr, only_off("the released behaviour")]

RECORDING = Path(__file__).with_name("numbers_switch_off.json")

_MASKS = (
    (re.compile(r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d(:\d\d(\.\d+)?)?(Z|[+-]\d\d:?\d\d)?( UTC)?"), "<moment>"),
    (re.compile(r"\d{4}-\d\d-\d\d"), "<day>"),
    (re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"), "<id>"),
    (re.compile(r"\b[0-9a-f]{64}\b"), "<fingerprint>"),
    (re.compile(r"\buser-(\d+)@example\.test\b"), r"<address of \1>"),
    (re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{40,}={0,2}"), "<bytes>"),
)


def _service(fake_cloud: Any, home: Path, monkeypatch: pytest.MonkeyPatch, world: World) -> VaultCommandService:
    import servonaut.services.auth_service as auth_module

    seed_session(home, fake_cloud)
    monkeypatch.setattr(auth_module, "AUTH_FILE", home / ".servonaut" / "auth.json")
    auth = AuthService()
    persona = world.owner
    store = IdentityStore(home / ".servonaut" / "vault" / "identity.json")
    store.adopt(LocalIdentity(
        persona["identity"]["identity_id"], OWNER,
        base64.b64decode(persona["identity_signing_key"]),
        base64.b64decode(persona["identity_encryption_key"]),
        LocalDevice(
            persona["device"]["device_id"], base64.b64decode(persona["device_signing_key"]),
            base64.b64decode(persona["device_encryption_key"])),
    ))
    return VaultCommandService(APIClient(auth), auth, _vault_config(), store=store)


def _in_a_fixed_order(out: str) -> str:
    """A raw vault lists identities by their random ids: order them by person instead."""
    if '"identities"' not in out:
        return out
    answer = json.loads(out)
    identities = answer["vault"]["identities"]
    answer["vault"]["identities"] = sorted(identities.values(), key=lambda identity: identity["user_id"])
    return json.dumps(answer, indent=2)


class _Recorder:
    def __init__(self, fake_cloud: Any, world: World, capsys: Any) -> None:
        self.fake, self.world, self.capsys = fake_cloud, world, capsys
        self.names: dict[str, str] = {}
        self.runs: dict[str, Any] = {}

    def know(self, user_id: int, name: str) -> None:
        number = crypto.safety_number(bytes.fromhex(self.world.identity(user_id)["fingerprint"]))
        self.names[number] = f"<number of {name}>"

    def masked(self, text: str) -> str:
        for value, name in self.names.items():
            text = text.replace(value, name)
        for pattern, mask in _MASKS:
            text = pattern.sub(mask, text)
        return text

    def run(self, label: str, *command: str) -> None:
        seen = len(self.fake.requests())
        parser = __import__("argparse").ArgumentParser()
        cli_vault.add_vault_parser(parser.add_subparsers(dest="command"))
        self.capsys.readouterr()
        code = cli_vault.handle_vault_command(parser.parse_args(["vault", *command]))
        out, err = self.capsys.readouterr()
        sent = [
            f"{entry['method']} {entry['path']} {json.dumps(entry.get('body'), sort_keys=True)}"
            f" {','.join(entry.get('servonaut_headers') or ())}"
            for entry in self.fake.requests()[seen:]
        ]
        self.runs[label] = {
            "code": code, "out": self.masked(_in_a_fixed_order(out)).splitlines(), "err": self.masked(err).splitlines(),
            "sent": [self.masked(line) for line in sent],
        }


def _files(home: Path, recorder: _Recorder) -> dict[str, list[str]]:
    """What the commands wrote below the settings folder; the sign-in and the keys are not theirs."""
    root = home / ".servonaut"
    written = {}
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.suffix != ".json" or path.name in {"auth.json", "identity.json"}:
            continue
        data = json.loads(path.read_text("utf-8"))
        text = json.dumps(data, indent=1, sort_keys=True)
        written[str(path.relative_to(root))] = [recorder.masked(line) for line in text.splitlines()]
    return written


def test_the_commands_say_and_send_what_they_did(fake_cloud, monkeypatch, capsys):
    world = World(fake_cloud)
    for user_id in (OWNER, MEMBER):
        world.publish(user_id)
    vault_id = world.team()
    join(world, vault_id, status="awaiting_approval")
    world.publish(THIRD)
    home = Path.home()
    # A command locks its service when it ends, so each one gets its own.
    cli_vault.set_vault_service_factory(lambda: _service(fake_cloud, home, monkeypatch, world))
    recorder = _Recorder(fake_cloud, world, capsys)
    for user_id, name in ((OWNER, "owner"), (MEMBER, "member"), (THIRD, "third")):
        recorder.know(user_id, name)
    try:
        for label, extra in (("text", ()), ("json", ("--json",))):
            recorder.run(f"status {label}", "status", *extra)
            recorder.run(f"verify-member {label}", "verify-member", str(THIRD), *extra)
            recorder.run(f"grants unattended {label}", "grants", "process", "--vault", vault_id, *extra)
        monkeypatch.setattr(sys, "stdin", SimpleNamespace(isatty=lambda: True, fileno=lambda: 0))
        monkeypatch.setattr(cli_vault, "read_line", lambda _prompt: "y")
        recorder.run("grants answered", "grants", "process", "--vault", vault_id)
        for label, extra in (("text", ()), ("json", ("--json",))):
            recorder.run(f"rotate {label}", "rotate", "--vault", vault_id, "--yes", *extra)
        # The member sets their identity up anew: a changed identity to compare.
        world.cloud._identities.pop(MEMBER)
        world.cloud.seed_identity(MEMBER)
        world.publish(MEMBER)
        recorder.know(MEMBER, "new member")
        new = world.identity(MEMBER)
        for entry in world.cloud._vaults[vault_id]["roster"]:
            if entry["user_id"] == MEMBER:
                entry.update(identity_id=new["identity_id"], fingerprint=new["fingerprint"],
                             identity=world.cloud._public_identity(new), status="identity_changed",
                             grant_status="identity_changed")
        world.cloud._vaults[vault_id]["grants"].pop(MEMBER, None)
        recorder.run("grants changed answered", "grants", "process", "--vault", vault_id, "--json")
        recorder.run("grants settled", "grants", "process", "--vault", vault_id, "--json")
        recorder.run("verify-member after", "verify-member", str(MEMBER), "--json")
        recorder.run("verify-member after text", "verify-member", str(MEMBER))
    finally:
        cli_vault.set_vault_service_factory(None)
    recorder.runs["files"] = _files(home, recorder)

    assert recorder.runs == json.loads(RECORDING.read_text("utf-8"))
