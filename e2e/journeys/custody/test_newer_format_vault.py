"""A vault in the newer format, met by this app: it says "update Servonaut".

The vaults are made and filled by the app itself; then the fake service turns
them into upgraded ones (``set_newer_format``). This computer keeps the records
it had before, as one that took no part.
"""
from __future__ import annotations

import json
import re
import shutil
from pathlib import Path
from typing import Any, Callable

import pytest

from e2e.harness import keygen_lookup_shim
from e2e.harness.memory_seed import seed_posix_os
from e2e.harness.sshd import LOOPBACK
from e2e.harness.vault_custody import setup_vault
from e2e.journeys.custody.wi12b_support import set_up_in_vault
from e2e.journeys.vault.test_cli_key_names import TEAM_ROW
from tests.format2_position import only_off

pytestmark = [
    pytest.mark.e2e_pr, pytest.mark.asyncio, pytest.mark.needs_sshd,
    pytest.mark.xdist_group("custody-upgraded-vault"),
    only_off("these are the answers to an app that does not read the newer format"),
]

LOGIN = "deploy"
SERVER = "jump-1"
# What the headline, the facts and the commands say of each vault.
PERSONAL = "Your personal vault uses the new vault format. Update Servonaut on this computer to open it."
TEAM = 'The team vault "Platform" uses the new vault format. Update Servonaut on this computer to open it.'
# What a connection says, in the relay's words.
CONNECTION = "this vault uses the new vault format, which this version of Servonaut cannot open; update Servonaut"
MEMORY = "Your personal vault uses the new vault format, so Memory Sync cannot read its key on this computer"
# Words that belong to a question of roles or of trust, not to an update.
NOT_SAID = ("Only an owner or admin", "could not be verified", "Ask ")


class Scene:
    def __init__(self, box: Any, personal: str, team: str) -> None:
        self.box, self.personal, self.team = box, personal, team


def _json(result: Any) -> Any:
    assert result.returncode == 0, result.describe()
    return json.loads(result.stdout)


@pytest.fixture
def upgraded(
    tui: Any, fake_cloud: Any, sshd: Any, journey: Any, servonaut_cmd: list[str],
    custody_device: None, signed_in_home: Callable[..., Any], cli: Any,
) -> Callable[[], Any]:
    """A personal vault holding a server's key and the memory key, and a team vault; then both upgraded."""

    async def build(upgrade: str = "both") -> Scene:
        from servonaut.config.schema import CustomServer

        keygen = shutil.which("ssh-keygen", path="/usr/bin:/bin:/usr/local/bin")
        keygen_lookup_shim.install(str(journey.shims.directory), keygen, str(journey.ctx.root))
        fake_cloud.account.configure(teams=[dict(TEAM_ROW)])
        fake_cloud.configure(plan="teams", mcp_connections=1)
        signed_in_home(custom_servers=[
            CustomServer(name=SERVER, host=LOOPBACK, username=LOGIN, port=sshd.bastion.port)
        ])
        box = journey.ctx.sandbox
        seed_posix_os(box.home, f"custom-{SERVER}", "custom")
        short = journey.ctx.root / "t"
        short.mkdir(mode=0o700, exist_ok=True)
        journey.env_overrides["TMPDIR"] = str(short)
        setup_vault(journey, box, servonaut_cmd)
        personal = _json(cli(box, "vault", "create", "--name", "Personal", "--json"))["vault_id"]
        team = _json(cli(box, "vault", "create", "--team", "example-team", "--name", "Platform", "--json"))["vault_id"]
        _bind_server_key(cli, box, sshd, personal)
        async with tui() as t:
            await set_up_in_vault(t)
        before = cli(box, "ssh", SERVER, "--", "hostname")
        assert before.returncode == 0, before.describe()
        upgraded_vaults = (personal, team) if upgrade == "both" else (team,)
        for vault_id in upgraded_vaults:
            fake_cloud.vault.set_newer_format(vault_id)
        return Scene(box, personal, team)

    return build


def _bind_server_key(cli: Any, box: Any, sshd: Any, vault: str) -> None:
    key = Path(box.home) / "jump-1.pem"
    key.write_bytes(sshd.bastion_key_path.read_bytes())
    key.chmod(0o600)
    item = _json(cli(box, "vault", "import", "ssh", "--vault", vault, "--path", str(key), "--json"))["item_id"]
    key.unlink()
    host_key = " ".join(sshd.bastion.host_key.export_public_key("openssh").decode("ascii").split()[:2])
    _json(cli(
        box, "vault", "bind-personal", "--vault", vault, "--item", item, "--provider", "custom",
        "--instance-id", SERVER, "--hostname", LOOPBACK, "--port", str(sshd.bastion.port), "--login", LOGIN,
        "--host-key", host_key, "--yes", "--json",
    ))


def _said(result: Any) -> str:
    return " ".join((result.stdout + result.stderr).split())


def _nothing_but_the_update(text: str) -> None:
    for words in NOT_SAID:
        assert words not in text, text


async def test_the_commands_say_to_update(upgraded: Callable[[], Any], cli: Any) -> None:
    scene = await upgraded()
    box = scene.box

    listed = cli(box, "vault", "list")
    assert listed.returncode == 0, listed.describe()
    assert PERSONAL in listed.stdout and TEAM in listed.stdout, listed.describe()
    rows = _json(cli(box, "vault", "list", "--json"))
    assert [row["needs_app_update"] for row in rows] == [True, True]

    for vault, sentence in ((scene.personal, PERSONAL), (scene.team, TEAM)):
        refused = cli(box, "vault", "grants", "process", "--vault", vault, "--yes")
        assert refused.returncode == 1, refused.describe()
        assert sentence in _said(refused), refused.describe()
        _nothing_but_the_update(_said(refused))
    everywhere = cli(box, "vault", "grants", "process", "--yes")
    assert everywhere.returncode == 0, everywhere.describe()
    assert "Left out, because they use the new vault format" in _said(everywhere), everywhere.describe()
    assert "No one is waiting" not in _said(everywhere), everywhere.describe()

    for args, sentence in (
        (("auto-bind", "--dry-run"), PERSONAL),
        (("auto-bind", "--team", "example-team", "--dry-run"), TEAM),
        (("escrow", "setup", "--vault", scene.personal, "--label", "Office"), CONNECTION),
    ):
        refused = cli(box, "vault", *args)
        assert refused.returncode != 0, refused.describe()
        assert sentence in _said(refused), refused.describe()
        assert ".)." not in _said(refused) and "identity reset" not in _said(refused), refused.describe()
        _nothing_but_the_update(_said(refused))
    connected = cli(box, "ssh", SERVER, "--", "hostname")
    assert connected.returncode != 0, connected.describe()
    assert CONNECTION in _said(connected), connected.describe()


async def test_agent_tools_give_the_reason(upgraded: Callable[[], Any], mcp: Any) -> None:
    scene = await upgraded()

    async with mcp(scene.box) as session:
        for tool, arguments in (
            ("run_command", {"instance_id": SERVER, "command": "hostname"}),
            ("get_logs", {"instance_id": SERVER}),
            ("get_server_info", {"instance_id": SERVER}),
        ):
            answer = str(await session.call(tool, arguments))
            assert CONNECTION in answer, f"{tool}: {answer}"
            assert "could not be verified" not in answer, f"{tool}: {answer}"
        saved = str(await session.call(
            "remember_server_finding", {"instance_id": SERVER, "title": "Disk", "body": "/var is at 91%."}
        ))
        assert MEMORY in saved, saved


def _flat(screen: Any) -> str:
    """The headline as one line: it wraps where the sentence is long."""
    return " ".join(str(screen.query_one("#vault_status").render()).split())


def _facts(screen: Any) -> str:
    """The selected vault's facts, wherever the narrow layout puts them."""
    return " ".join(screen._inspector_facts()[1].plain.split())


async def _select(t: Any, screen: Any, name: str) -> None:
    from textual.widgets import DataTable

    table = screen.query_one("#vault_table", DataTable)
    row = next(index for index, vault in enumerate(screen._vaults) if vault.get("name") == name)
    table.focus()
    table.move_cursor(row=row)
    await t.settle()


async def test_the_screens_say_to_update(upgraded: Callable[[], Any], tui: Any) -> None:
    from textual.widgets import Button

    await upgraded()

    async with tui() as t:
        await t.nav("nav_vault")
        screen = await t.wait_for_screen("VaultScreen")
        await t.wait_until(
            lambda: screen._identity_state == "ready" and not screen._busy_work, desc="vault ready", timeout=60,
        )
        await t.wait_until(lambda: "uses the new vault format" in _flat(screen), desc="the headline says it")
        for name, sentence in (("Personal", PERSONAL), ("Platform", TEAM)):
            await _select(t, screen, name)
            facts = _facts(screen)
            assert sentence in facts, facts
            assert facts.count("uses the new vault format") == 1, facts
            _nothing_but_the_update(facts)
        await _select(t, screen, "Personal")
        _nothing_but_the_update(" ".join(t.rendered_text().split()))
        for button in ("#vault_grants", "#vault_rotate", "#vault_import", "#vault_bind_key", "#vault_rename_key"):
            assert screen.query_one(button, Button).disabled, button
        for key in ("i", "m", "e"):
            await t.press(key)
            await t.settle()
            assert screen._table_mode == "vaults", key
            assert any(PERSONAL in toast for toast in t.toasts()), (key, t.toasts())
        await t.press("u")
        await t.wait_for_screen("VaultAutoBindScreen")
        offered = "its vault uses the new vault format; update Servonaut on this computer to open it"
        await t.wait_until(lambda: offered in " ".join(t.rendered_text().split()), desc="why no team vault")
        assert PERSONAL in " ".join(t.rendered_text().split())
        await t.press("escape")
        await t.wait_for_screen("VaultScreen")
        await t.nav("nav_memory_sync")
        memory = await t.wait_for_screen("MemorySyncSetupScreen")
        await t.wait_until(
            lambda: "so Memory Sync cannot read its key" in " ".join(
                str(widget.render()) for widget in memory.query("#msync_body Static")).replace("\n", " "),
            desc="the card says why",
        )
        assert not memory.query("#msync_btn_unlock_vault")
        assert "Try again" not in " ".join(t.rendered_text().split())


async def test_only_the_team_vault_upgraded(upgraded: Callable[[], Any], tui: Any, cli: Any) -> None:
    from textual.widgets import Button

    scene = await upgraded("team")
    refused = cli(scene.box, "vault", "auto-bind", "--team", "example-team", "--dry-run")
    assert refused.returncode != 0 and TEAM in _said(refused), refused.describe()

    async with tui() as t:
        await t.nav("nav_vault")
        screen = await t.wait_for_screen("VaultScreen")
        await t.wait_until(
            lambda: screen._identity_state == "ready" and not screen._busy_work, desc="vault ready", timeout=60,
        )
        await t.wait_until(lambda: "uses the new vault format" in _flat(screen), desc="the headline says it")
        await _select(t, screen, "Platform")
        facts = _facts(screen)
        assert TEAM in facts and "Your personal vault" not in facts, facts
        await _select(t, screen, "Personal")
        facts = _facts(screen)
        assert "uses the new vault format" not in facts, facts
        assert not screen.query_one("#vault_import", Button).disabled
