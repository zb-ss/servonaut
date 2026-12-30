"""Journeys: every ``servonaut vault`` command, in its normal output and with ``--json``.

Real CLI child processes against the hermetic FakeCloud. The normal output is
checked to hold no encoded data and no field names. What each command
printed is collected in :class:`Words` and printed (``pytest -s`` shows it).
"""

from __future__ import annotations

import os
import re
import signal
import time
from typing import Any, Callable

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

from e2e.harness import fleet
from e2e.harness.bitwarden import FakeBitwarden
from e2e.harness.bootstrap import Sandbox
from e2e.harness.ca_sshd import LOGIN
from e2e.harness.fake_cloud.routes_vault import SERVER_ID, TEAM_ID, TEAM_SLUG
from e2e.harness.processes import require_armed
from e2e.harness.interactive import InteractiveCli
from e2e.harness.terminal import _PlainText, _read_until, _start_on_pty
from e2e.journeys.vault.test_identity_approval import MEMBER_ID, OWNER_ID, _json, start_team
from e2e.journeys.vault.test_ssh_key_rotation import _bound_shared_key, server_1
from tests.format2_position import SWITCHED_ON

pytestmark = [pytest.mark.e2e_pr]

_KEY = re.compile(r"SV(?:RK|TR)\d-(?:[A-Z0-9]+-)+[A-Z0-9]+")
_GROUP = re.compile(r"Re-enter recovery group (\d+): ")
_PROMPTS = re.compile(r"\[y/N\] |Re-enter recovery group \d+: |recovery key \(starts with [A-Z0-9-]+\): ")


# A key fingerprint is meant to be read; anything else this long is encoded data.
_FINGERPRINT = re.compile(r"SHA256:[A-Za-z0-9+/]+=*")
_ENCODED = re.compile(r"[A-Za-z0-9+/]{41,}={0,2}")
_FIELD = re.compile(r"(?<![@\w./-])[a-z_]+(?:\.[a-z0-9_]+)+:(?= |$)|^[a-z]+(?:_[a-z0-9]+)+: ", re.MULTILINE)
# What these print is the secret that was asked for.
_SHOWS_SECRET = "--reveal"


class Words:
    """Runs vault commands and keeps what they printed."""

    def __init__(self, journey: Any, cli: Callable[..., Any], servonaut_cmd: list[str]) -> None:
        self.journey, self.cli, self.servonaut_cmd = journey, cli, servonaut_cmd
        self.records: list[str] = []

    def keep(self, label: str, args: tuple[str, ...], code: int, out: str, err: str = "") -> None:
        if "--json" not in args and _SHOWS_SECRET not in args:
            said = _FINGERPRINT.sub("", f"{out}\n{err}")
            found = [match.group(0) for pattern in (_ENCODED, _FIELD) for match in pattern.finditer(said)]
            if found:
                self.records.append(f"{label}: {found[:3]}")
        print(f"\n=== {label} | servonaut {' '.join(args)} | exit {code}")
        print(out.rstrip())
        if err.strip():
            print("--- stderr")
            print(err.rstrip())

    def run(self, label: str, home: Sandbox, *args: str, stdin: str | None = None) -> Any:
        result = self.cli(home, *args, stdin=stdin)
        self.keep(label, args, result.returncode, result.stdout, result.stderr)
        return result

    def tty(
        self, label: str, home: Sandbox, *args: str, recovery_key: str = "",
        meanwhile: tuple[str, Callable[[], Any]] | None = None,
    ) -> str:
        """Run on a terminal: yes to every question, recovery groups and keys typed as asked."""
        process, master = _start_on_pty(
            [*self.servonaut_cmd, *args], env=self.journey.child_env(home), cwd=home.base, size=(160, 50),
        )
        screen = _PlainText()
        answered = 0
        try:
            while True:
                waiting = meanwhile is not None

                def due(text: str) -> bool:
                    return len(_PROMPTS.findall(text)) > answered or (waiting and meanwhile[0] in text)

                if not _read_until(master, screen, due, time.monotonic() + 60, label):
                    break
                if waiting and meanwhile[0] in screen.text:
                    meanwhile[1]()
                    meanwhile = None
                    continue
                prompt = _PROMPTS.findall(screen.text)[answered]
                group = _GROUP.match(prompt)
                if group:
                    reply = _KEY.findall(screen.text)[-1].split("-")[int(group[1]) - 1]
                else:
                    reply = "y" if prompt == "[y/N] " else recovery_key
                os.write(master, (reply + "\n").encode("ascii"))
                answered += 1
            code = process.wait(timeout=60)
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=10)
            os.close(master)
        require_armed(self.journey.armed_log, pid=process.pid)
        for escape in self.journey.take_escapes():
            assert escape.get("target") == "open /dev/tty", escape
        self.keep(label, args, code, screen.text)
        return screen.text

    def both(self, label: str, home: Sandbox, *args: str) -> None:
        """A command that changes nothing, in both forms."""
        self.run(label, home, *args)
        self.run(f"{label} (json)", home, *args, "--json")


def _key_file(home: Sandbox, name: str) -> str:
    path = home.home / f"{name}.pem"
    path.write_bytes(Ed25519PrivateKey.generate().private_bytes(Encoding.PEM, PrivateFormat.OpenSSH, NoEncryption()))
    path.chmod(0o600)
    return str(path)


def _public_line() -> str:
    public = Ed25519PrivateKey.generate().public_key()
    return public.public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH).decode("ascii")


@pytest.mark.timeout(600)
@pytest.mark.asyncio
async def test_vault_words_of_one_owner(journey, fake_cloud, cli, servonaut_cmd):
    words = Words(journey, cli, servonaut_cmd)
    if SWITCHED_ON:
        fake_cloud.vault.set_format2()
    cast = await start_team(
        journey, fake_cloud, cli, servonaut_cmd, invited={MEMBER_ID: ("member@example.com", "member")},
    )
    owner, team_vault, team_item = cast.owner, cast.vault_id, cast.item_ids[0]
    words.both("status ready", owner, "vault", "status")
    words.both("devices list", owner, "vault", "devices", "list")
    words.both("identity confirm", owner, "vault", "identity", "confirm")

    fresh = cast.home("f", signed_in=True)
    words.both("list", owner, "vault", "list")
    words.run("create personal", owner, "vault", "create", "--name", "Personal")
    personal = next(row["vault_id"] for row in _json(cli(owner, "vault", "list", "--json"))
                    if row["kind"] == "personal")
    words.both("items empty", owner, "vault", "items", "--vault", personal)
    words.run("import ssh", owner, "vault", "import", "ssh", "--vault", personal, "--path", _key_file(owner, "web-1"))
    words.run("import ssh (json)", owner, "vault", "import", "ssh", "--vault", personal,
              "--path", _key_file(owner, "web-2"), "--json")
    items = _json(cli(owner, "vault", "items", "--vault", personal, "--json"))["data"]
    first, second = items[0]["item_id"], items[1]["item_id"]
    words.both("items", owner, "vault", "items", "--vault", personal)
    words.both("items names", owner, "vault", "items", "--vault", personal, "--names")
    words.both("show", owner, "vault", "show", first, "--vault", personal)
    words.both("show reveal", owner, "vault", "show", first, "--vault", personal, "--reveal", "--yes")
    words.run("rename", owner, "vault", "rename", first, "--vault", personal, "--name", "Deploy key")
    words.run("rename (json)", owner, "vault", "rename", second, "--vault", personal, "--name", "Spare key", "--json")

    bitwarden = FakeBitwarden(journey.shims, tools=("bw",))
    journey.env_overrides["BW_SESSION"] = bitwarden.session
    for label, extra in (("import bitwarden", ()), ("import bitwarden (json)", ("--json",))):
        key = Ed25519PrivateKey.generate()
        entry = bitwarden.add_ssh_key_item(
            f"bw-{len(extra)}", key.private_bytes(Encoding.PEM, PrivateFormat.OpenSSH, NoEncryption()).decode("ascii"),
            key.public_key().public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH).decode("ascii"))
        words.run(label, owner, "vault", "import", "bitwarden", "--vault", personal, "--item", entry, *extra)

    words.both("auto-bind dry run", owner, "vault", "auto-bind", "--dry-run")
    for label, item, port, extra in (("bind-personal", first, "22", ()), ("bind-personal (json)", second, "23", ("--json",))):
        server = fleet.EDGE_1
        words.run(label, owner, "vault", "bind-personal", "--vault", personal, "--item", item, "--provider", "aws",
                  "--instance-id", server.instance_id, "--hostname", server.public_ip, "--port", port,
                  "--login", "deploy", "--host-key", _public_line(), "--yes", *extra)
    words.run("auto-bind", owner, "vault", "auto-bind", "--yes")

    words.run("delete bound key", owner, "vault", "delete", first, "--vault", personal, "--yes")
    spares = [_json(cli(owner, "vault", "import", "ssh", "--vault", personal, "--path", _key_file(owner, name),
                        "--json"))["item_id"] for name in ("old-1", "old-2", "bad-1", "bad-2")]
    words.run("delete", owner, "vault", "delete", spares[0], "--vault", personal, "--yes")
    words.run("delete (json)", owner, "vault", "delete", spares[1], "--vault", personal, "--yes", "--json")
    fake_cloud.vault.break_item_signature(personal, spares[2])
    fake_cloud.vault.break_item_signature(personal, spares[3])
    words.run("delete unverified", owner, "vault", "delete", spares[2], "--vault", personal, "--unverified", "--yes")
    words.run("delete unverified (json)", owner, "vault", "delete", spares[3], "--vault", personal,
              "--unverified", "--yes", "--json")

    for label, extra in (("devices add", ()), ("devices add (json)", ("--json",))):
        device_home = cast.home("s" if not extra else "t", signed_in=True)
        _add_device(words, label, owner, device_home, extra)
    devices = [row["device_id"] for row in _device_rows(_json(cli(owner, "vault", "devices", "list", "--json")))
               if not row.get("is_current") and row.get("name") == "second-device"]
    words.run("devices revoke", owner, "vault", "devices", "revoke", devices[0], "--reason", "retired", "--yes")
    words.run("devices revoke (json)", owner, "vault", "devices", "revoke", devices[1], "--reason", "retired",
              "--yes", "--json")

    member = cast.sign_in("m", MEMBER_ID)
    words.both("status no identity", member, "vault", "status")
    words.tty("setup", member, "vault", "setup", "--device-name", "laptop", "--platform", "linux")
    words.both("status waiting", member, "vault", "status")
    words.both("list waiting", member, "vault", "list")
    words.tty("grants process", owner, "vault", "grants", "process")
    words.run("grants process (json)", owner, "vault", "grants", "process", "--yes", "--json")
    words.both("verify-member", owner, "vault", "verify-member", "member@example.com")

    exposures = [fake_cloud.vault.open_exposure(team_vault, team_item, public_fingerprint="SHA256:example")
                 for _ in range(2)]
    words.both("exposures", owner, "vault", "exposures", "--vault", team_vault)
    words.run("exposures resolve", owner, "vault", "exposures", "--vault", team_vault, "--resolve", exposures[0],
              "--resolution", "accepted_risk")
    words.run("exposures resolve (json)", owner, "vault", "exposures", "--vault", team_vault, "--resolve",
              exposures[1], "--resolution", "not_deployed", "--json")
    words.run("rotate", owner, "vault", "rotate", "--vault", team_vault, "--yes")
    words.run("rotate (json)", owner, "vault", "rotate", "--vault", team_vault, "--yes", "--json")

    words.tty("recovery-key rotate", owner, "vault", "recovery-key", "rotate")
    shown = words.tty("recovery-key rotate (json)", owner, "vault", "recovery-key", "rotate", "--json")
    recovery_key = _KEY.findall(shown)[-1]
    words.tty("recover", fresh, "vault", "recover", "--device-name", "new-laptop", "--platform", "linux",
              recovery_key=recovery_key)
    words.tty("recover (json)", cast.home("g", signed_in=True), "vault", "recover", "--device-name", "other",
              "--platform", "linux", "--json", recovery_key=recovery_key)

    escrow = words.tty("escrow setup", owner, "vault", "escrow", "setup", "--vault", team_vault, "--label", "Safe")
    escrow_key = _KEY.findall(escrow)[-1]
    words.tty("escrow setup (json)", owner, "vault", "escrow", "setup", "--vault", personal, "--label", "Drawer",
              "--json")
    words.both("start-over dry run", owner, "vault", "start-over", "--dry-run")

    for label, extra in (("reset-identity", ()), ("reset-identity (json)", ("--json",))):
        words.tty(label, owner, "vault", "reset-identity", "--reason", "rotate", "--yes", *extra,
                  meanwhile=("Leave this command running", lambda: fake_cloud.vault.confirm_reset(OWNER_ID)))
        words.both(f"status after {label}", owner, "vault", "status")
    words.both("list after reset", owner, "vault", "list")
    words.tty("grants process after reset", owner, "vault", "grants", "process")
    words.tty("escrow recover", owner, "vault", "escrow", "recover", "--vault", team_vault, "--yes",
              recovery_key=escrow_key)
    assert not words.records, "output holds records: " + "; ".join(words.records)


@pytest.mark.needs_sshd
def test_vault_words_of_a_bound_server(journey, fake_cloud, cli, servonaut_cmd, server_1):
    words = Words(journey, cli, servonaut_cmd)
    world = _bound_shared_key(journey, fake_cloud, cli, servonaut_cmd, server_1)
    owner, vault_id, item_id = world["owner"], world["vault_id"], world["item_id"]
    host_key = " ".join(server_1.host_key.export_public_key("openssh").decode("ascii").split()[:2])
    bind = ("vault", "bind", SERVER_ID, item_id, "--vault", vault_id, "--team", TEAM_SLUG,
            "--login", LOGIN, "--host-key", host_key, "--yes")
    words.both("bind", owner, *bind)
    words.both("show bound", owner, "vault", "show", item_id, "--vault", vault_id)
    rotate = ("vault", "exposures", "--vault", vault_id, "--rotate-ssh", item_id, "--team", TEAM_SLUG,
              "--server", SERVER_ID, "--yes")
    words.run("exposures rotate-ssh", owner, *rotate)
    fake_cloud.vault.open_exposure(vault_id, item_id, public_fingerprint=world["old_fingerprint"])
    words.run("exposures rotate-ssh (json)", owner, *rotate, "--json")
    assert not words.records, "output holds records: " + "; ".join(words.records)


@pytest.mark.asyncio
async def test_vault_words_of_a_lost_device(journey, fake_cloud, cli, servonaut_cmd):
    """Apart from the rest: a lost device marks its identity as compromised, which stops much else."""
    if SWITCHED_ON:
        fake_cloud.vault.set_format2()
    cast = await start_team(journey, fake_cloud, cli, servonaut_cmd, invited={})
    words = Words(journey, cli, servonaut_cmd)
    _add_device(words, "devices add", cast.owner, cast.home("s", signed_in=True), ())
    (lost,) = [row["device_id"] for row in _device_rows(_json(cli(cast.owner, "vault", "devices", "list", "--json")))
               if not row.get("is_current") and row.get("name") == "second-device"]
    words.run("devices revoke lost", cast.owner, "vault", "devices", "revoke", lost, "--reason", "lost", "--yes")
    assert not words.records, "output holds records: " + "; ".join(words.records)


def _device_rows(listed: Any) -> list[dict[str, Any]]:
    return listed["data"] if isinstance(listed, dict) else listed


def _add_device(words: Words, label: str, approver: Sandbox, home: Sandbox, extra: tuple[str, ...]) -> None:
    """``devices add`` on *home*, approved on *approver* while it waits."""
    journey = words.journey
    env = journey.child_env(home)
    env["PYTHONUNBUFFERED"] = "1"
    args = ("vault", "devices", "add", "--device-name", "second-device", "--platform", "linux", *extra)
    with InteractiveCli.start(
        words.servonaut_cmd, *args, env=env, cwd=home.base, armed_log=journey.armed_log, log=journey.children,
    ) as added:
        # With --json the waiting computer says nothing until the end: ask the other one.
        deadline = time.monotonic() + 30
        while True:
            listed = _device_rows(_json(words.cli(approver, "vault", "devices", "list", "--json")))
            waiting = [row["device_id"] for row in listed if row.get("status") == "pending"]
            if waiting:
                break
            assert time.monotonic() < deadline, "the new computer never asked to be approved"
        pending = waiting[0]
        words.tty(f"{label}: approve", approver, "vault", "devices", "approve", pending, *extra)
    words.keep(label, args, added.result.returncode, added.result.stdout, added.result.stderr)


@pytest.mark.asyncio
async def test_a_name_where_an_item_id_belongs_says_how_to_find_the_id(journey, fake_cloud, cli, servonaut_cmd):
    cast = await start_team(journey, fake_cloud, cli, servonaut_cmd, invited={})
    words = Words(journey, cli, servonaut_cmd)
    vault = cast.vault_id
    said = (f'"web1_deploy" is not an item ID. List the item IDs with '
            f"`servonaut vault items --vault {vault} --names`.")

    for args in (
        ("show", "web1_deploy"), ("show", "web1_deploy", "--reveal", "--yes"),
        ("rename", "web1_deploy", "--name", "new"), ("delete", "web1_deploy", "--yes"),
        ("delete", "web1_deploy", "--unverified", "--yes"),
        ("bind", "web-1", "web1_deploy", "--team", TEAM_SLUG, "--yes"),
        ("bind-personal", "--item", "web1_deploy", "--provider", "custom", "--instance-id", "web-1",
         "--hostname", "web-1.example.com", "--login", "deploy", "--host-key", _public_line(), "--yes"),
        ("exposures", "--rotate-ssh", "web1_deploy", "--team", TEAM_SLUG, "--server", SERVER_ID, "--yes"),
    ):
        result = words.run(" ".join(args[:2]), cast.owner, "vault", *args, "--vault", vault)
        assert result.returncode == 1 and said in result.stderr, result.describe()
