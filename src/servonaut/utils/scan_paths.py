"""Which folders a server's file views offer as starting points."""

from __future__ import annotations

from typing import List

from servonaut.utils.match_utils import matches_conditions


def get_scan_paths_for_instance(config, instance: dict) -> List[str]:
    """Resolve the scan paths to show for *instance*.

    Combines ``default_scan_paths`` with any matching ``scan_rules`` paths,
    de-duplicates, ensures trailing slashes, and defaults to ``['~']``.
    """
    paths = config.default_scan_paths.copy()
    for rule in config.scan_rules:
        if matches_conditions(instance, rule.match_conditions):
            paths.extend(rule.scan_paths)
    normalized = [p if p.endswith('/') else p + '/' for p in paths]
    return list(dict.fromkeys(normalized)) or ['~']
