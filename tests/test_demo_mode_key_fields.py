"""Demo mode shows stand-ins for key fingerprints and providers' key ids."""
from __future__ import annotations

import contextlib
from unittest.mock import AsyncMock, MagicMock, PropertyMock, patch

import pytest
from textual.widgets import DataTable, Select, Static

from servonaut.services.redaction_service import RedactionService
from servonaut.utils.demo_display import display_fingerprint, display_key_id
from tests._async_bounds import wait_until
from tests.test_workflow_navigation_bridges import _make_cloud_host

# Made-up values; the shapes are what the test is about.
_MD5 = ":".join(f"{n:02x}" for n in range(16, 32))
_OTHER_MD5 = ":".join(f"{n:02x}" for n in range(48, 64))
_SHA1 = ":".join(f"{n:02x}" for n in range(20))
_SHA256 = "SHA256:" + "AbCdEfGhIj" * 4 + "xyz"
_BARE = "QwErTyUiOp" * 4 + "abc="
_MAC = "aa:bb:cc:dd:ee:ff"


def _pairs(value: str) -> list[int]:
    return [len(part) for part in value.split(":")]


class TestMD5InText:
    @pytest.mark.parametrize("prefix", ["", "MD5:"])
    def test_a_fingerprint_gets_a_stand_in_of_the_same_shape(self, prefix: str) -> None:
        redaction = RedactionService()
        shown = redaction.scrub_stream(f"key {prefix}{_MD5} loaded")
        assert _MD5 not in shown
        fake = shown[len(f"key {prefix}"):-len(" loaded")]
        assert shown.startswith(f"key {prefix}")
        assert _pairs(fake) == [2] * 16
        assert redaction.scrub_stream(shown) == shown

    def test_each_key_keeps_its_own_stand_in(self) -> None:
        redaction = RedactionService()
        first = redaction.redact_md5(_MD5)
        assert redaction.redact_md5(_MD5.upper()) == first
        assert redaction.redact_md5(_OTHER_MD5) != first

    @pytest.mark.parametrize("value", [_MAC, _SHA1, f"{_MD5}:aa"])
    def test_other_colon_forms_are_not_md5(self, value: str) -> None:
        assert RedactionService().redact_md5(value) == value

    def test_addresses_are_still_redacted_beside_a_fingerprint(self) -> None:
        address = "fd00:1:2:3:4:5:6:7"
        shown = RedactionService().scrub_stream(f"{address} offered {_MD5} to {address}")
        assert address not in shown
        assert shown.count("2001:db8::1") == 2


class TestFieldStandIns:
    @pytest.mark.parametrize("value", [_MD5, _SHA1, _SHA256, _BARE, "0123456789abcdef" * 4])
    def test_every_fingerprint_form_is_replaced_with_its_shape_kept(self, value: str) -> None:
        redaction = RedactionService()
        shown = redaction.redact_key_fingerprint(value)
        assert shown != value
        assert len(shown) == len(value)
        assert [c for c in shown if not c.isalnum()] == [c for c in value if not c.isalnum()]
        assert redaction.redact_key_fingerprint(value) == shown

    @pytest.mark.parametrize("key_id", ["4815162", "key-0123456789abcdef0"])
    def test_key_ids_are_replaced(self, key_id: str) -> None:
        redaction = RedactionService()
        shown = redaction.redact_key_id(key_id)
        assert shown != key_id
        assert redaction.redact_key_id(key_id) == shown
        assert shown.startswith("key-") == key_id.startswith("key-")

    def test_nothing_changes_outside_demo_mode(self) -> None:
        app = MagicMock(demo_mode=False)
        assert display_fingerprint(app, _MD5) == _MD5
        assert display_key_id(app, "4815162") == "4815162"

    def test_without_a_redactor_nothing_is_shown(self) -> None:
        app = MagicMock(demo_mode=True, redaction_service=None)
        assert display_fingerprint(app, _MD5) == "Hidden"


_KEYS = [
    {"id": 4815162, "name": "alpha-laptop", "fingerprint": _MD5},
    {"id": 2342108, "name": "beta-laptop", "fingerprint": _OTHER_MD5},
]


def _rows(table: DataTable) -> list[list[str]]:
    return [[str(cell) for cell in table.get_row_at(row)] for row in range(table.row_count)]


@pytest.mark.asyncio
async def test_hetzner_ssh_keys_page_shows_stand_ins_and_acts_on_the_real_key() -> None:
    from servonaut.screens.hetzner_ssh_keys import HetznerSSHKeysScreen

    app = _make_cloud_host(HetznerSSHKeysScreen, demo=True)
    app.hetzner_service.list_ssh_keys = AsyncMock(return_value=[dict(key) for key in _KEYS])
    async with app.run_test(size=(160, 50)) as pilot:
        screen = app.screen
        table = screen.query_one("#hetzner_ssh_keys_table", DataTable)
        await wait_until(lambda: table.row_count == 2)
        first, second = _rows(table)
        context = str(screen.query_one("#provider_key_selection", Static).render())
        shown = " ".join(first + second) + context
        for key in _KEYS:
            assert str(key["id"]) not in shown
            assert key["name"] not in shown
            assert key["fingerprint"][:11] not in shown
        assert first[1] != second[1] and first[2] != second[2]
        assert first[1] in context
        # Actions still name the real key.
        assert [row.key.value for row in table.ordered_rows] == ["4815162", "2342108"]

        table.move_cursor(row=1)
        screen.refresh_after_demo_toggle()
        assert _rows(table) == [first, second]
        assert table.cursor_row == 1

        app.demo_mode = False
        screen.refresh_after_demo_toggle()
        await pilot.pause()
        assert _rows(table)[1] == ["beta-laptop", "2342108", _OTHER_MD5[:32]]


@pytest.mark.asyncio
async def test_aws_create_key_pairs_show_stand_ins() -> None:
    from servonaut.screens.aws_create import AWSCreateScreen

    pair = {"key_name": "alpha-laptop", "key_pair_id": "key-0123456789abcdef0", "fingerprint": _SHA1}
    app = _make_cloud_host(AWSCreateScreen, demo=True)
    other = {**pair, "key_name": "beta-laptop", "key_pair_id": "key-fedcba9876543210f"}
    app.aws_service.list_key_pairs = AsyncMock(return_value=[pair, other])
    async with app.run_test(size=(160, 50)) as pilot:
        screen = app.screen
        table = screen.query_one("#aws_keys_table", DataTable)
        await wait_until(lambda: table.row_count == 2)
        row = _rows(table)[0]
        assert row[1].startswith("key-") and row[1] != pair["key_pair_id"]
        assert row[2] != _SHA1[:32] and _pairs(row[2]) == _pairs(_SHA1[:32])

        table.move_cursor(row=1)
        app.demo_mode = False
        screen.refresh_after_demo_toggle()
        await pilot.pause()
        assert _rows(table)[0] == ["alpha-laptop", pair["key_pair_id"], _SHA1[:32]]
        assert table.cursor_row == 1  # the chosen key stays chosen


@pytest.mark.asyncio
async def test_hetzner_create_shows_the_same_stand_ins_as_the_key_page() -> None:
    from servonaut.screens.hetzner_create import HetznerCreateScreen

    app = _make_cloud_host(HetznerCreateScreen, demo=True)
    app.hetzner_service.list_ssh_keys = AsyncMock(return_value=[dict(_KEYS[0])])
    async with app.run_test(size=(160, 50)):
        screen = app.screen
        table = screen.query_one("#hetzner_keys_table", DataTable)
        await wait_until(lambda: table.row_count == 1)
        (row,) = _rows(table)
        assert row[1] == app.redaction_service.redact_key_id("4815162")
        assert row[2] == app.redaction_service.redact_key_fingerprint(_MD5)[:32]


def test_public_key_pickers_show_stand_in_fingerprints() -> None:
    from servonaut.screens._ssh_key_sources import (
        VaultPublicKeyPickerModal, format_local_public_key_options,
    )

    app = MagicMock(demo_mode=True, redaction_service=RedactionService())
    ((label, _path),) = format_local_public_key_options(
        app, [{"path": "/tmp/a.pub", "name": "a", "fingerprint": _SHA256}],
    )
    assert _SHA256[:19] not in label and "SHA256:" in label

    modal = VaultPublicKeyPickerModal()
    modal._keys = [{"item_id": "item-1", "name": "alpha-laptop", "fingerprint": _SHA256}]
    with patch.object(type(modal), "app", new_callable=PropertyMock, return_value=app):
        ((label, _item),) = modal._key_options()
    assert _SHA256[:19] not in label and "SHA256:" in label


@contextlib.asynccontextmanager
async def _hetzner_setup(saved: str = ""):
    """The setup page in demo mode with *saved* as the stored key, and its key dropdown."""
    from servonaut.screens.hetzner_setup import HetznerSetupScreen

    app = _make_cloud_host(HetznerSetupScreen, demo=True)
    app.config_manager.get.return_value.hetzner.default_hetzner_ssh_key = saved
    async with app.run_test(size=(160, 50)):
        screen = app.screen
        # The image is filled in after the key, so the form has been loaded.
        await wait_until(lambda: isinstance(screen, HetznerSetupScreen)
                         and screen._select_value("#hetzner_select_image"))
        yield app, screen, screen.query_one("#hetzner_select_remote_ssh_key", Select)


def _choices(select: Select) -> dict[str, str]:
    return {value: str(label) for label, value in select._options if value is not Select.NULL}


def _toggle_demo(app, screen) -> None:
    app.demo_mode = not app.demo_mode
    screen.refresh_after_demo_toggle()


@pytest.mark.asyncio
async def test_hetzner_setup_key_choices_show_stand_ins() -> None:
    async with _hetzner_setup("alpha-laptop") as (app, screen, select):
        # Before the list is loaded only the saved key is offered.
        stand_in = app.redaction_service.redact_key_name("alpha-laptop")
        assert _choices(select) == {"alpha-laptop": stand_in} and stand_in != "alpha-laptop"

        screen._offer_listed_keys([dict(key) for key in _KEYS])
        shown = _choices(select)
        assert list(shown) == ["alpha-laptop", "beta-laptop"]
        assert shown["alpha-laptop"].startswith(f"{stand_in} — ")
        for key in _KEYS:
            assert key["name"] not in str(list(shown.values()))
            assert key["fingerprint"][:11] not in str(list(shown.values()))
        assert select.value == "alpha-laptop"  # what is saved stays real

        _toggle_demo(app, screen)
        assert _choices(select) == {
            key["name"]: f"{key['name']} — {key['fingerprint'][:23]}" for key in _KEYS
        }


@pytest.mark.asyncio
@pytest.mark.parametrize(("listed", "chosen"), [
    (False, ""), (False, "gone-laptop"),  # only the saved key is offered yet
    (True, ""), (True, "gone-laptop"), (True, "alpha-laptop"),
])
async def test_switching_demo_mode_never_changes_the_chosen_hetzner_key(listed: bool, chosen: str) -> None:
    async with _hetzner_setup("gone-laptop") as (app, screen, select):
        if listed:
            screen._offer_listed_keys([dict(key) for key in _KEYS])
        select.value = chosen or Select.NULL
        offered = list(_choices(select))
        assert "gone-laptop" in offered

        for _ in range(2):
            _toggle_demo(app, screen)
            assert screen._collect_form_values()["default_hetzner_ssh_key"] == chosen
            assert list(_choices(select)) == offered


def test_memory_key_change_shows_stand_in_fingerprints() -> None:
    from servonaut.screens.memory_key_change import MemberKeyChangeScreen

    real = "0123456789abcdef" * 4
    change = MagicMock(fingerprint=real, previous_fingerprint=real[::-1], rotated_at=None)
    change.name = "Sam"
    screen = MemberKeyChangeScreen([])
    app = MagicMock(demo_mode=True, redaction_service=RedactionService())
    with patch.object(type(screen), "app", new_callable=PropertyMock, return_value=app), \
            patch.object(screen, "_shown_name", return_value="web-1"):
        shown = screen._describe(change).plain
    assert real[:24] not in shown and real[::-1][:24] not in shown


def test_memory_sync_card_shows_a_stand_in_fingerprint() -> None:
    from servonaut.screens.memory_sync_setup import MemorySyncSetupScreen
    from servonaut.services.memory.crypto import fingerprint, short_fingerprint

    public_key = bytes(range(32))
    sync = MagicMock()
    sync.get_key_material.return_value.public_key = public_key
    sync.status = None
    screen = MemorySyncSetupScreen()
    app = MagicMock(demo_mode=True, redaction_service=RedactionService())
    values: list[str] = []
    with patch.object(type(screen), "app", new_callable=PropertyMock, return_value=app), \
            patch.object(screen, "_kv_row", side_effect=lambda _l, v, **_k: values.append(v) or Static()):
        screen._build_status_card(MagicMock(), sync)
    real = fingerprint(public_key)
    assert short_fingerprint(real) not in values
    assert short_fingerprint(app.redaction_service.redact_key_fingerprint(real)) in values
