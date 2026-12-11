"""Seed the same project boundaries on each image inventory surface."""

from e2e.harness import fleet, hetzner_images
from e2e.harness.controls import table_text
from e2e.harness.fake_providers import FakeProviders
from e2e.harness.fake_providers.hetzner import PRIMARY_LABEL, token_for
from e2e.harness.pilot import TuiDriver
from e2e.harness.seed import HomeSeeder
from servonaut.config.schema import MCPConfig

STAGING = fleet.HETZNER_SECOND_ACCOUNT
IMAGES_BUTTON = "#btn_hetzner_mgr_images"
IMAGES_TABLE = "#hetzner_images_table"
PROJECT_SELECT = "#hetzner_images_project_select"
INSPECT_BUTTON = "#btn_hetzner_images_inspect"


def seed_projects(
    seed: HomeSeeder, providers: FakeProviders, *, guard_level: str = "readonly",
    primary_label: str = PRIMARY_LABEL, staging_label: str = STAGING,
) -> None:
    fleet.seed_provider_fleet(providers, ovh=False)
    fleet.seed_second_accounts(providers, ovh=False)
    hetzner_images.seed_images(providers)
    seed.config(
        hetzner=seed.hetzner_config(
            label=primary_label,
            accounts=[
                seed.hetzner_account(staging_label, api_token=token_for(STAGING)),
                *(seed.hetzner_account(label) for label in hetzner_images.EXTRA_PROJECTS),
            ],
        ),
        mcp=MCPConfig(guard_level=guard_level),
    )
    seed.cache(fleet.cache_rows(fleet.APP_1), fresh=True)


def image_ids(t: TuiDriver) -> set[int]:
    """IDs shown in the inventory."""
    return {int(row[0]) for row in table_text(t, IMAGES_TABLE)}


REBUILD_SERVER_ID = fleet.HZ_SECOND_WEB_1.server_id
REBUILD_VOLUME_ID = 4400006
REBUILD_IMAGE_ID = hetzner_images.SECOND_SNAPSHOT_ID
REBUILD_SERVER_SELECT = "#hetzner_rebuild_server_select"


def seed_rebuild_target(seed: HomeSeeder, providers: FakeProviders, *, guard_level: str = "readonly") -> None:
    """Provide a staging target compatible with its ARM snapshot and carrying a volume."""
    from dataclasses import replace

    seed_projects(seed, providers, guard_level=guard_level)
    providers.hetzner_projects.get(STAGING).seed_servers((
        replace(fleet.HZ_SECOND_WEB_1, server_type="cax11", volume_ids=(REBUILD_VOLUME_ID,)),
    ))
