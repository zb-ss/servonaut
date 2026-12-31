"""Which providers may be registered, and how their rows are then recognised."""

from __future__ import annotations

import pytest

from servonaut.providers.builtin import GCP_DESCRIPTOR
from servonaut.providers.descriptors import (
    BUILTIN_ONLY,
    NEVER_REGISTERED,
    ProviderDescriptor,
    accounts_source,
    descriptor_for,
    families,
    is_legacy_row,
    register_provider,
    registered,
    row_family,
    title_for,
    unregister_provider,
)

from .contract_fakes import registered_fake, without_builtin  # noqa: F401


def _descriptor(family: str, **fields) -> ProviderDescriptor:
    fields.setdefault("capabilities", frozenset(("list",)))
    return ProviderDescriptor(family, family.title(), **fields)


def _no_accounts(_config):
    return ()


def _refused(descriptor: ProviderDescriptor, *, builtin: bool = False) -> None:
    before = registered()
    with pytest.raises(ValueError):
        register_provider(descriptor, accounts=_no_accounts, builtin=builtin)
    assert registered() == before


@pytest.mark.parametrize("family", sorted(NEVER_REGISTERED))
@pytest.mark.parametrize("builtin", [False, True])
def test_a_reserved_name_is_refused(family: str, builtin: bool) -> None:
    _refused(_descriptor(family), builtin=builtin)


@pytest.mark.parametrize("family", [
    "ExampleCloud", "a" * 33, "-a", "a--b", "a_b", "a\n", "",
    "custom-x", "hetzner-x", "gcp-x", "i-cloud", "all-clouds",
])
def test_an_unacceptable_name_is_refused(family: str) -> None:
    _refused(_descriptor(family))


def test_a_row_flag_or_missing_list_is_refused() -> None:
    _refused(_descriptor("othercloud", row_flag="is_othercloud"))
    _refused(_descriptor("othercloud", capabilities=frozenset(("state",))))


@pytest.mark.parametrize("family", sorted(BUILTIN_ONLY))
def test_a_built_in_name_needs_builtin(family: str) -> None:
    with without_builtin(family):
        _refused(_descriptor(family))
        register_provider(_descriptor(family), accounts=_no_accounts, builtin=True)
        try:
            assert row_family({"id": f"{family}-1", "provider": family}) == family
        finally:
            unregister_provider(family)


def test_duplicates_and_prefixes_of_a_registered_family_are_refused(
    registered_fake,  # noqa: F811
) -> None:
    _refused(_descriptor("examplecloud"))
    _refused(_descriptor("examplecloud-eu"))


def test_the_prefix_rule_works_both_ways() -> None:
    register_provider(_descriptor("example-eu"), accounts=_no_accounts)
    try:
        _refused(_descriptor("example"))
    finally:
        unregister_provider("example-eu")


def test_a_registered_family_is_recognised_until_unregistered(
    registered_fake,  # noqa: F811
) -> None:
    row = {"id": "examplecloud-101", "provider": " ExampleCloud "}
    assert row_family(row) == "examplecloud"
    assert not is_legacy_row(row)
    assert descriptor_for(row) is registered_fake.descriptor
    assert descriptor_for("examplecloud") is registered_fake.descriptor
    assert title_for(row) == title_for("examplecloud") == "ExampleCloud"
    assert families()[-1] == "examplecloud"
    assert registered() == (GCP_DESCRIPTOR, registered_fake.descriptor)
    assert [a.label for a in accounts_source("examplecloud")(None)] == ["prod", "lab"]
    # A flag or a team share still wins over the label.
    assert row_family({**row, "is_custom": True}) == "custom"
    assert row_family({**row, "is_shared": True}) == "shared"

    unregister_provider("examplecloud")
    assert row_family(row) == "unknown"
    assert "examplecloud" not in families()


@pytest.mark.parametrize("fields", [
    {"legacy": True},
    {"aliases": ("aws",)},
    {"capabilities": frozenset(("list", "reboot"))},
])
def test_what_only_a_built_in_family_may_say_is_refused(fields) -> None:
    _refused(_descriptor("othercloud", **fields))


@pytest.mark.parametrize("title", ["", "   ", "\u3164", "\ufe0f", "t" * 65, "Other\x1b[31m", "Other\nCloud", None])
def test_an_unprintable_or_oversized_title_is_refused(title) -> None:
    _refused(ProviderDescriptor("othercloud", title, frozenset(("list",))))


def test_every_declarable_capability_is_accepted() -> None:
    capabilities = frozenset((
        "list", "state", "power.start", "power.stop", "power.reboot", "tools",
    ))
    register_provider(
        ProviderDescriptor("othercloud", "t" * 64, capabilities), accounts=_no_accounts,
    )
    unregister_provider("othercloud")


def test_the_family_of_ovh_vps_ids_is_reserved() -> None:
    _refused(_descriptor("vps"), builtin=True)
    _refused(_descriptor("vps-x"), builtin=True)


@pytest.mark.parametrize("title", [
    "AWS", " aws ", "EC2", "Amazon", "OVHcloud", "Hetzner  Robot", "hetzner-robot",
    "Team", "Shared", "Custom", "Unknown", "\uff21\uff37\uff33", "A\u3164WS",
    "AWS\ufe0f", "A\u034fWS", "A\u180bWS", "EC2\U000e0100", "AWS\u2800", "Google\u2800Cloud",
    "GoogleCloud", "ExampleCloud\ufe00", "examplecloud", "ExampleCloud", "Google Cloud", "GCP", "microsoft azure", "Azure",
])
def test_a_title_that_imitates_another_provider_is_refused(
    title, registered_fake,  # noqa: F811
) -> None:
    _refused(ProviderDescriptor("othercloud", title, frozenset(("list",))))


@pytest.mark.parametrize("family,title", [("gcp", "Google Cloud"), ("azure", "Microsoft Azure")])
def test_the_app_may_take_the_names_it_reserves(family: str, title: str) -> None:
    with without_builtin(family):
        register_provider(
            ProviderDescriptor(family, title, frozenset(("list",))),
            accounts=_no_accounts, builtin=True,
        )
        unregister_provider(family)


# Blank though Python calls it printable, and spacing that would be trimmed.
@pytest.mark.parametrize("title", [
    "Other\u2800Cloud", "Other\u3164Cloud", "Other\u00a0Cloud", "Other\nCloud",
    " Other Cloud", "Other Cloud ", "Other  Cloud", "\u0600", "x" * 65,
])
def test_a_title_outside_the_fixed_rule_is_refused(title: str) -> None:
    _refused(ProviderDescriptor("othercloud", title, frozenset(("list",))))


def test_a_title_does_not_depend_on_the_unicode_of_this_python() -> None:
    # Unassigned today, so ``str.isprintable()`` says no; the fixed list allows it.
    register_provider(
        ProviderDescriptor("othercloud", "Other \u0378", frozenset(("list",))),
        accounts=_no_accounts,
    )
    unregister_provider("othercloud")


def test_a_title_in_any_script_is_allowed() -> None:
    register_provider(
        ProviderDescriptor("othercloud", "\u4e91\u670d\u52a1", frozenset(("list",))),
        accounts=_no_accounts,
    )
    unregister_provider("othercloud")
