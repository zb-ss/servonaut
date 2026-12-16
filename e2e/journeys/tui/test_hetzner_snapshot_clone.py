"""Journey: launch a new server from a snapshot in its own project."""

from __future__ import annotations

import pytest

from e2e.harness.controls import choose, option_labels, table_text
from e2e.harness.hetzner_images import SECOND_SNAPSHOT_ID
from e2e.journeys.hetzner_images import IMAGES_BUTTON, PROJECT_SELECT, STAGING, image_ids, seed_projects
from e2e.journeys.tui.ovh_ui import confirm_typed, select_row
from e2e.journeys.tui.test_hetzner_create_and_keys import DEPLOY_KEY

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio]

CLONE_NAME = "snapshot-clone"
TYPE_TABLE = "#hetzner_types_table"
LOCATION_TABLE = "#hetzner_locations_table"
KEY_TABLE = "#hetzner_keys_table"
SUBMIT = "#btn_hetzner_create_submit"


@pytest.mark.parametrize("lose_response", [False, True], ids=["acknowledged", "lost-reply"])
async def test_clone_keeps_the_snapshot_project_and_uses_compatible_type(
    tui, seed, providers, lose_response: bool,
) -> None:
    seed_projects(seed, providers)
    project = providers.hetzner_projects.get(STAGING)
    key = project.seed_ssh_key(*DEPLOY_KEY)

    async with tui() as t:
        await t.nav("nav_hetzner_manage")
        await t.wait_for_screen("HetznerManagerScreen")
        await t.click(IMAGES_BUTTON)
        await t.wait_for_screen("HetznerImagesScreen")
        await choose(t, PROJECT_SELECT, STAGING)
        await t.wait_until(lambda: image_ids(t) == {SECOND_SNAPSHOT_ID}, desc="staging snapshot")
        await t.click("#btn_hetzner_images_manage")
        await t.click("#btn_hetzner_images_launch")
        await t.wait_for_screen("HetznerCreateScreen")
        await t.wait_until(
            lambda: table_text(t, TYPE_TABLE)
            and table_text(t, LOCATION_TABLE)
            and table_text(t, KEY_TABLE)
            and table_text(t, "#hetzner_images_table"),
            desc="compatible types, selected image, locations and staging SSH key",
        )
        picker = t.on_screen("#hetzner_create_account_select")
        assert picker.value == STAGING
        assert option_labels(picker) == [STAGING]
        assert picker.disabled
        assert [row[0] for row in table_text(t, TYPE_TABLE)] == ["cax11"]
        assert [row[0] for row in table_text(t, KEY_TABLE)] == [DEPLOY_KEY[0]]
        await select_row(t, TYPE_TABLE, 0, "cax11")
        await select_row(t, LOCATION_TABLE, 0, "fsn1")
        await select_row(t, KEY_TABLE, 0, DEPLOY_KEY[0])
        await t.fill("#hetzner_input_name", CLONE_NAME)

        await t.click(SUBMIT)
        await t.wait_for_screen("ConfirmActionScreen")
        await t.wait_for_text(
            "Launch from snapshot", STAGING, str(SECOND_SNAPSHOT_ID), CLONE_NAME, "cax11",
            screen_only=True,
        )
        await t.click("#btn_cancel")
        await t.wait_for_screen("HetznerCreateScreen")
        assert providers.mutations("hetzner") == []
        await t.wait_until(lambda: not t.on_screen(SUBMIT).disabled, desc="launch review ready again")

        project.lose_next_server_create_response = lose_response
        await t.click(SUBMIT)
        await confirm_typed(t, "launch", wrong="create")
        if lose_response:
            await t.wait_for_toast(r"^Outcome unknown\.")
            await t.wait_for_screen("HetznerCreateScreen")
            await t.wait_until(
                lambda: "Check status" in str(t.on_screen(SUBMIT).label)
                and not t.on_screen(SUBMIT).disabled,
                desc="read-only clone status button",
            )
            candidate = project.server_named(CLONE_NAME)["id"]
            lookups = len(providers.requests("hetzner", method="GET", path="/servers", account=STAGING))
            await t.click(SUBMIT)
            await t.wait_until(
                lambda: len(providers.requests("hetzner", method="GET", path="/servers", account=STAGING)) > lookups,
                desc="clone status request reached the selected project",
            )

            def observed_text() -> str:
                return t.on_screen("#hetzner_clone_status").render().plain

            await t.wait_until(
                lambda: f"Observed server ID: {candidate}" in observed_text()
                and not t.on_screen(SUBMIT).disabled,
                desc="clone candidate after the read-only check",
            )
            assert "Outcome unknown." in observed_text()
            assert f"Server: {candidate}" not in observed_text()
            assert "Check status" in str(t.on_screen(SUBMIT).label)
        else:
            await t.wait_for_toast(r"^Operation completed\.")
            await t.wait_for_screen("HetznerImagesScreen")

    (request,) = providers.mutations("hetzner")
    assert (request["account"], request["method"], request["api_path"]) == (
        STAGING, "POST", "/servers",
    )
    body = request["body"]
    assert (body["name"], body["image"], body["server_type"], body["location"], body["ssh_keys"]) == (
        CLONE_NAME, SECOND_SNAPSHOT_ID, "cax11", "fsn1", [key["id"]],
    )
    assert project.server_named(CLONE_NAME) is not None
    assert providers.hetzner.server_named(CLONE_NAME) is None
