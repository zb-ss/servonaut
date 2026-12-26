"""Which providers and server ids references, bindings and memory take."""

from __future__ import annotations

import sys
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from textual.app import App
from textual.widgets import Button

from servonaut.screens.ssh_ref_editor import _UNSUPPORTED_SERVER, SshRefEditorModal
from servonaut.services.memory.interfaces import ReservedInstanceIdError
from servonaut.services.memory.retrieval_service import _validate_instance_id
from servonaut.services.memory.store import MemoryStore
from servonaut.services.memory.sync_service import _sent_provider, _validate_reserved
from servonaut.services.ssh_ref_keying import RefKey, RefTarget, ref_target
from servonaut.services.vault.personal_targets import instance_target, personal_target
from servonaut.utils.validation import ValidationError

from .contract_fakes import FAMILY, registered_fake  # noqa: F401

_DOTTED = f"{FAMILY}-web.example-1"
_LONGEST = "a" * 128


def _row(server_id: str = _DOTTED, **fields) -> dict:
    return {"id": server_id, "name": "web-1", "provider": FAMILY, **fields}


@pytest.mark.parametrize("server_id", [_DOTTED, _LONGEST])
def test_a_registered_providers_server_holds_a_reference_and_a_binding(
    server_id, registered_fake,  # noqa: F811
) -> None:
    assert ref_target(_row(server_id)) == RefTarget(RefKey(FAMILY, server_id))
    assert instance_target(_row(server_id)) == (FAMILY, server_id)
    assert personal_target(FAMILY.upper(), server_id) == (FAMILY, server_id)


def test_a_provider_that_is_not_installed_holds_neither() -> None:
    assert ref_target(_row()) is None
    with pytest.raises(ValidationError, match="Unknown provider"):
        instance_target(_row())


@pytest.mark.parametrize("server_id", ["..", "a/../b", "a..b", ".hidden", "a" * 129, "a/b"])
def test_an_id_outside_the_rule_holds_neither(server_id, registered_fake) -> None:  # noqa: F811
    assert ref_target(_row(server_id)) is None
    with pytest.raises(ValidationError):
        personal_target(FAMILY, server_id)


def test_a_dotted_hand_added_name_gains_no_legacy_key() -> None:
    row = {"id": "custom-web.example", "name": "web.example", "is_custom": True}

    assert ref_target(row).legacy is None
    assert ref_target({**row, "id": "custom-web"}).legacy == RefKey("custom", "custom-web")


@pytest.mark.parametrize("check", [_validate_reserved, _validate_instance_id])
class TestMemoryServerIds:
    @pytest.mark.parametrize("server_id", [
        _DOTTED, _LONGEST, "custom-web.example",
        # The service takes these; see the folder test below.
        "web.", "CON", "nul.txt",
    ])
    def test_taken(self, check, server_id) -> None:
        check(server_id)

    @pytest.mark.parametrize("server_id", [
        "", "..", ".hidden", "a..b", "a/../b", "a\\b", "a" * 129, "-a", "_a", "a b",
        "web-1\n", "sync", "Keys", "export-signing-key",
    ])
    def test_refused(self, check, server_id) -> None:
        with pytest.raises(ReservedInstanceIdError):
            check(server_id)


@pytest.mark.skipif(sys.platform == "win32", reason="Windows drops a final dot")
def test_every_id_is_its_own_folder_name_outside_windows(tmp_path) -> None:
    store = MemoryStore(tmp_path)

    for server_id in ("web", "web.", "CON", "nul.txt"):
        assert store._instance_dir(server_id, FAMILY).name == server_id


@pytest.fixture
def on_windows(monkeypatch) -> None:
    monkeypatch.setattr("servonaut.services.memory.store._ON_WINDOWS", True)


@pytest.mark.parametrize("server_id, folder", [
    ("web", "web"), (_DOTTED, _DOTTED), ("console", "console"), ("com10", "com10"),
    ("web.", "%web.%"), ("custom-web ", "%custom-web %"),
    ("CON", "%CON%"), ("nul.txt", "%nul.txt%"), ("lpt1", "%lpt1%"),
])
def test_the_folder_name_on_windows(server_id, folder, on_windows, tmp_path) -> None:
    assert MemoryStore(tmp_path)._instance_dir(server_id, FAMILY).name == folder


def _save(store: MemoryStore, server_id: str, distro: str) -> None:
    store.save_module(server_id, "os", {"module": "os", "data": {"distro": distro}}, "custom")
    store.update_index(server_id, server_id, "custom", ["os"])


def _distro(store: MemoryStore, server_id: str, provider: str) -> str:
    return store.get_all_modules(server_id, provider)["os"]["data"]["distro"]


def test_ids_that_differ_in_a_final_dot_keep_their_memory_apart_on_windows(on_windows, tmp_path) -> None:
    store = MemoryStore(tmp_path)
    _save(store, "custom-web", "debian")
    _save(store, "custom-web.", "fedora")

    for provider in ("custom", ""):
        assert _distro(store, "custom-web", provider) == "debian"
        assert _distro(store, "custom-web.", provider) == "fedora"
    assert store.find_instance_dirs("custom-web.") == ["custom"]


def test_a_folder_an_earlier_release_made_on_windows_stays_in_use(on_windows, tmp_path) -> None:
    store = MemoryStore(tmp_path)
    _save(store, "custom-web.", "fedora")
    (tmp_path / "custom" / "%custom-web.%").rename(tmp_path / "custom" / "custom-web")

    assert _distro(store, "custom-web.", "custom") == "fedora"
    assert store.find_instance_dirs("custom-web.") == ["custom"]

    # Once the id without the dot has memory too, the folder is that server's.
    _save(store, "custom-web", "debian")
    assert store.get_all_modules("custom-web.", "custom") == {}


@pytest.mark.parametrize("row, server_id, sent", [
    (_row(), _DOTTED, FAMILY),
    # What the local index gives: a label and an id.
    ({"provider": FAMILY}, _DOTTED, FAMILY),
    ({"provider": FAMILY, "is_custom": True}, "custom-web-1", "custom"),
    ({"provider": "Example Hosting", "is_custom": True}, "custom-web-1", "custom"),
    ({"provider": "Hetzner", "is_custom": True}, "custom-web-1", "hetzner"),
    ({"provider": "OVH"}, "srv-1", "ovh"),
    ({}, "i-0abc12345678def90", "aws"),
])
def test_the_provider_memory_sends(row, server_id, sent, registered_fake) -> None:  # noqa: F811
    assert _sent_provider(row, server_id) == sent


def test_a_family_that_is_not_installed_is_not_sent() -> None:
    assert _sent_provider(_row(), _DOTTED) == "custom"


class _Host(App):
    def __init__(self, row: dict) -> None:
        super().__init__()
        self.row = row
        self.bw_ssh_config_service = None

    def on_mount(self) -> None:
        self.push_screen(SshRefEditorModal(self.row))


@pytest.mark.asyncio
@pytest.mark.parametrize("installed", [True, False])
async def test_the_editor_offers_save_only_where_it_is_taken(installed, request) -> None:
    if installed:
        request.getfixturevalue("registered_fake")
    app = _Host(_row())
    async with app.run_test(size=(100, 40)) as pilot:
        await pilot.pause()
        offered = {button.id for button in app.screen.query(Button)}
        said = str(app.screen.query_one("#ssh_ref_selected").render())
        await pilot.press("ctrl+s")

        assert ("save_btn" in offered) is installed
        assert ("pick_btn" in offered) is installed
        assert (str(_UNSUPPORTED_SERVER) in said) is not installed


def test_binding_by_hand_knows_the_installed_connectors(monkeypatch) -> None:
    from servonaut.cli import vault
    from servonaut.connectors import registration

    sync = MagicMock(return_value=[])
    monkeypatch.setattr(registration, "sync", sync)

    vault._register_connectors()

    assert sync.call_count == 1
