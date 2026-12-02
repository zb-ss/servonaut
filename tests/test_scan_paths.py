"""get_scan_paths_for_instance: defaults, matching rules, trailing slashes, de-duplication."""
from __future__ import annotations

from types import SimpleNamespace

from servonaut.utils.scan_paths import get_scan_paths_for_instance


def _config(defaults, rules=()):
    return SimpleNamespace(default_scan_paths=list(defaults), scan_rules=list(rules))


def _rule(paths, **conditions):
    return SimpleNamespace(scan_paths=paths, match_conditions=conditions)


def test_defaults_get_a_trailing_slash_and_duplicates_are_dropped():
    config = _config(["/var/log", "/var/log/", "/srv/"])
    assert get_scan_paths_for_instance(config, {"name": "web-1"}) == ["/var/log/", "/srv/"]


def test_only_matching_rules_add_paths():
    config = _config(["/var/log"], [
        _rule(["/srv/app"], name_contains="web"),
        _rule(["/srv/db"], name_contains="db"),
    ])
    assert get_scan_paths_for_instance(config, {"name": "web-1"}) == ["/var/log/", "/srv/app/"]


def test_nothing_configured_falls_back_to_home():
    assert get_scan_paths_for_instance(_config([]), {"name": "web-1"}) == ["~"]

