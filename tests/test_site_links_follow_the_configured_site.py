"""Links to account, billing and pricing pages follow ``SERVONAUT_SITE_URL``.

A staging or self-hosted setup sets the site address once; a link written
out as the production address would send its users to the wrong site.
``services/plan_labels.py`` builds every such link from the configured site.
"""
from __future__ import annotations

import re
from pathlib import Path

import servonaut

SOURCE = Path(servonaut.__file__).parent
# The site's own pages; documentation links are the same on every site.
SITE_PAGE = re.compile(r"https://servonaut\.dev/(account|billing|pricing)\b")
ALLOWED = {SOURCE / "services" / "plan_labels.py"}


def test_no_account_billing_or_pricing_link_is_written_out():
    found = [
        f"{path.relative_to(SOURCE)}:{number}: {line.strip()}"
        for path in sorted(SOURCE.rglob("*.py"))
        if path not in ALLOWED
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
        if SITE_PAGE.search(line)
    ]
    assert found == []
