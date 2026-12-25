"""The fleet's provider filter with a registered provider."""

from __future__ import annotations

from servonaut.providers.descriptors import (
    ProviderAccount,
    ProviderDescriptor,
    register_provider,
    unregister_provider,
)
from servonaut.providers.rows import record_to_row
from servonaut.screens._fleet_filter import (
    ALL,
    PROVIDERS,
    FleetFilter,
    facets,
    next_choice,
    provider_choices,
    provider_label,
    summary,
)
from servonaut.screens._fleet_load import FleetLoad, render_load

from .contract_fakes import FAMILY, TITLE, record, registered_fake  # noqa: F401

ROW = record_to_row(FAMILY, record("101", "web-1"))


def test_nothing_registered_offers_the_built_in_choices_only() -> None:
    # The app's own contract provider is all that follows them.
    assert provider_choices() == (*PROVIDERS, "gcp", "azure")
    assert FleetFilter().with_provider(FAMILY).provider == ALL
    assert set(facets([], FleetFilter()).providers) == {*PROVIDERS, "gcp", "azure"}


def test_a_registered_provider_follows_the_built_in_choices(
    registered_fake,  # noqa: F811
) -> None:
    assert provider_choices() == (*PROVIDERS, "gcp", "azure", FAMILY)
    assert provider_choices(lambda family: family == FAMILY) == (*PROVIDERS, FAMILY)


def test_a_provider_without_accounts_is_not_offered(registered_fake) -> None:  # noqa: F811
    assert provider_choices(lambda _family: False) == PROVIDERS


def test_the_filter_counts_and_names_a_registered_provider(
    registered_fake,  # noqa: F811
) -> None:
    active = FleetFilter().with_provider(FAMILY)
    assert active.provider == FAMILY
    assert active.matches(ROW)
    assert not active.matches({"id": "i-1", "name": "app-1"})
    assert facets([ROW], FleetFilter()).providers[FAMILY] == 1
    # Counted even while no server of it matches the search.
    assert facets([], FleetFilter()).providers[FAMILY] == 0
    assert f"filters: {TITLE}" in summary(1, 2, active)
    assert provider_label(ROW) == TITLE
    assert next_choice(ALL, provider_choices(), {FAMILY}.__contains__) == FAMILY


def test_the_loading_line_uses_the_providers_title() -> None:
    register_provider(
        ProviderDescriptor(FAMILY, "[b]Example[/] Cloud", frozenset(("list",))),
        accounts=lambda _config: [ProviderAccount("prod", lambda: None)],
    )
    try:
        tracker = FleetLoad()
        tracker.start(FAMILY, has_rows=False)
        # The title is shown as written, never read as markup.
        assert "[b]Example[/] Cloud" in render_load(tracker).plain
    finally:
        unregister_provider(FAMILY)
