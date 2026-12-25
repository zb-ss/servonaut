"""Install and update plans, their refusals and what changes between versions."""

from __future__ import annotations

from dataclasses import replace

import pytest

from servonaut.connectors.manifest import ToolDecl, parse_manifest
from servonaut.connectors.market import plan as plan_module
from servonaut.connectors.market.model import Block, IndexSetting, IndexView, Stored
from servonaut.connectors.market.plan import (
    Computer,
    Difference,
    Installed,
    PlanRefused,
    difference,
    installed_permissions,
    make_plan,
    offered_permissions,
)
from servonaut.connectors.market.reader import read_index

from .samples import CONNECTOR, MANIFEST, RELEASE, version
from .test_reader import _VECTORS, _bytes, _settings_of, _state_of, _when

_ID = CONNECTOR.id
_HERE = Computer("2.39.0", True, 10**9, 10**8)


def _view(*versions, blocked=(), connectors=None, **changes) -> IndexView:
    offered = versions or (version(),)
    made = replace(CONNECTOR, versions=tuple(offered))
    return IndexView(
        1, "2027-01-20T09:00:00Z", "2027-02-19T09:00:00Z", "0" * 16,
        tuple(connectors) if connectors is not None else (made,),
        tuple(blocked), (), frozenset(), **changes,
    )


def _block(*versions, action="disable", connector_id=_ID) -> Block:
    return Block(connector_id, "madecloud", "Made Cloud", versions, action,
                 f"Made-up reason ({action}).", "2027-01-20T09:00:00Z")


def _installed(number="1.0.0", connector_id=_ID, origin="index") -> Installed:
    return Installed(connector_id, number, origin, "a" * 64, "b" * 64)


def _plan(view=None, wanted=_ID, computer=_HERE, installed=None, **options):
    return make_plan(Stored(view or _view()), wanted, computer, installed, **options)


def _code(*args, **kwargs) -> str:
    with pytest.raises(PlanRefused) as caught:
        _plan(*args, **kwargs)
    return caught.value.code


def test_the_highest_version_that_is_allowed():
    offered = [version("1.0.0"), version("1.10.0"), version("1.9.0"),
               version("2.0.0", contract=2), version("1.11.0", min_app_version="2.40.0"),
               version("1.12.0")]
    view = _view(*offered, blocked=[_block("1.12.0")])

    assert _plan(view).version.version == "1.10.0"
    assert _plan(view, "madecloud").connector.id == _ID


def test_a_release_candidate_of_the_app_counts_as_the_release():
    view = _view(version(min_app_version="2.39.0"))
    _plan(view, computer=replace(_HERE, app_version="2.39.0rc2"))
    assert _code(view, computer=replace(_HERE, app_version="2.38.9")) == "needs_newer_app"


@pytest.mark.parametrize("stored, error", [
    (Stored(None, "expired"), "expired"),
    (Stored(None, "no_key_list"), "no_key_list"),
    (Stored(_view(out_of_date=True)), "expired"),
])
def test_only_a_usable_list_is_planned_from(stored, error):
    with pytest.raises(PlanRefused) as caught:
        make_plan(stored, _ID, _HERE)
    assert (caught.value.code, caught.value.detail) == ("list_unusable", error)


def test_who_is_meant():
    other = replace(CONNECTOR, id="other/madecloud")
    view = _view(connectors=[CONNECTOR, other])

    assert _code(view, "nothing") == "not_found"
    assert _code(view, "other/nothing") == "not_found"
    with pytest.raises(PlanRefused) as caught:
        _plan(view, "madecloud")
    assert caught.value.detail == "community/madecloud, other/madecloud"
    assert _plan(view, "other/madecloud").connector is other


def test_every_reason_against_a_version():
    short = replace(version(), release=None)
    assert _code(_view(short)) == "no_installable_version"
    assert _code(_view(version(contract=2))) == "needs_newer_app"
    assert _code(_view(blocked=[_block("*")])) == "blocked"
    # The reason given is the one of the highest version.
    both = _view(version("1.0.0"), version("2.0.0", min_app_version="3.0.0"),
                 blocked=[_block("1.0.0")])
    with pytest.raises(PlanRefused) as caught:
        _plan(both)
    assert (caught.value.code, caught.value.detail, caught.value.version) == (
        "needs_newer_app", "3.0.0", "2.0.0",
    )


def test_reasons_of_this_computer_and_their_order():
    built_in = replace(CONNECTOR, family="aws", id="community/aws")
    assert _code(_view(connectors=[built_in]), "community/aws") == "family_built_in"
    assert _code(computer=replace(_HERE, system_supported=False)) == "system_unsupported"
    assert _code(computer=replace(_HERE, free_bytes=10**8 - 1)) == "disk_space"
    _plan(computer=replace(_HERE, free_bytes=10**8))
    nothing = replace(_HERE, system_supported=False, free_bytes=0)
    assert _code(computer=nothing) == "system_unsupported"
    assert _code(_view(blocked=[_block("*")]), computer=nothing) == "blocked"


def test_a_warning_does_not_stop():
    plan = _plan(_view(blocked=[_block("1.0.0", action="warn")]))
    assert plan.warning == "Made-up reason (warn)."
    assert not _plan().warning


@pytest.mark.parametrize("installed, question", [
    (None, ""),
    (_installed("0.9.0"), ""),
    (_installed("9.0.0", origin="folder"), "developer_copy_installed"),
    (_installed("9.0.0", "other/madecloud"), "other_publisher_installed"),
])
def test_what_is_asked_about_an_installed_one(installed, question):
    plan = _plan(installed=installed)
    assert (plan.question, plan.lower, plan.version.version) == (question, False, "1.0.0")


@pytest.mark.parametrize("number", ["1.0.0", "1.1.0"])
def test_never_the_same_or_an_older_version_again(number):
    assert _code(installed=_installed(number)) == "no_newer_version"


def test_a_lower_version_only_when_the_installed_one_is_blocked():
    offered = (version("1.0.0"), version("2.0.0"))
    blocked = _view(*offered, blocked=[_block("2.0.0")])

    plan = _plan(blocked, installed=_installed("2.0.0"))

    assert (plan.version.version, plan.lower) == ("1.0.0", True)
    warned = _view(*offered, blocked=[_block("2.0.0", action="warn")])
    assert _code(warned, installed=_installed("2.0.0")) == "no_newer_version"


def test_a_blocked_one_goes_forward_when_it_can():
    offered = (version("1.0.0"), version("2.0.0"), version("3.0.0"))
    view = _view(*offered, blocked=[_block("2.0.0")])
    assert _plan(view, installed=_installed("2.0.0")).version.version == "3.0.0"

    view = _view(*offered, blocked=[_block("2.0.0", "3.0.0")])
    assert _plan(view, installed=_installed("2.0.0")).lower


def test_the_installed_version_again():
    view = _view(version("1.0.0"), version("2.0.0"))

    plan = _plan(view, installed=_installed("1.0.0"), reinstall=True)

    assert (plan.version.version, plan.lower, plan.question) == ("1.0.0", False, "")
    assert _plan(view, reinstall=True).version.version == "2.0.0"


@pytest.mark.parametrize("view, code", [
    (_view(version("2.0.0")), "no_installable_version"),
    (_view(replace(version("1.0.0"), release=None), version("2.0.0")), "no_installable_version"),
    (_view(blocked=[_block("1.0.0")]), "blocked"),
    (_view(version(contract=2)), "needs_newer_app"),
    (_view(version(min_app_version="3.0.0")), "needs_newer_app"),
])
def test_the_installed_version_is_checked_like_any_other(view, code):
    assert _code(view, installed=_installed("1.0.0"), reinstall=True) == code


def test_a_connector_with_an_older_contract(monkeypatch):
    monkeypatch.setattr(plan_module, "CONTRACT_VERSION", 2)

    with pytest.raises(PlanRefused) as caught:
        _plan(_view(version(contract=1)))

    assert (caught.value.code, caught.value.detail) == ("contract_too_old", "1")
    mixed = _view(version("1.0.0", contract=2), version("2.0.0", contract=1))
    assert _plan(mixed).version.version == "1.0.0"


def test_a_newer_version_that_needs_more_is_named():
    view = _view(version("1.0.0"), version("2.0.0", min_app_version="3.0.0"))
    assert _code(view, installed=_installed("1.0.0")) == "needs_newer_app"


# -- what changes -----------------------------------------------------------------


def test_every_kind_of_change():
    new = replace(
        RELEASE,
        hosts=("new.example.test", "{panel}"),
        capabilities=frozenset(("list", "power")),
        tools=(ToolDecl("look", "write"), ToolDecl("wipe", "write")),
        settings=(IndexSetting("panel", "Panel", "text", False),
                  IndexSetting("key", "Spaces key", "secret", True)),
    )
    old = installed_permissions(parse_manifest(MANIFEST.encode()), "reviewed")

    assert difference(old, offered_permissions(new, "verified")) == Difference(
        hosts_added=("new.example.test",), hosts_gone=("api.example.test",),
        capabilities_added=("power",), capabilities_gone=("tools",),
        tools_added=(("wipe", "write"),), tools_changed=(("look", "read", "write"),),
        settings_added=(("key", "Spaces key", "secret", True),),
        settings_gone=(("token", "Token"),),
        settings_changed=(("panel", "Panel", "url", "text", True, False),),
        label=("reviewed", "verified"),
    )
    assert difference(offered_permissions(new, ""), old).tools_gone == ("wipe",)


def test_the_installed_manifest_and_its_entry_are_the_same():
    old = installed_permissions(parse_manifest(MANIFEST.encode()))
    assert difference(old, offered_permissions(RELEASE, "reviewed")).is_empty


def test_no_version_of_the_shared_file_differs_from_itself():
    checked = 0
    for case in _VECTORS["cases"]:
        if case["op"] != "index" or case["expect"]["result"] != "accepted":
            continue
        _, view = read_index(
            _bytes(case["input"]["index_json"]), _when(case["now"]),
            _state_of(case["state"]), _settings_of(case),
        )
        for connector in view.connectors:
            for offered in (v for v in connector.versions if v.release):
                permissions = offered_permissions(offered.release, connector.label)
                assert difference(permissions, permissions).is_empty
                checked += 1
    assert checked > 50


def test_an_installed_record_that_does_not_read():
    assert _code(installed=_installed("1.0")) == "record_unreadable"
