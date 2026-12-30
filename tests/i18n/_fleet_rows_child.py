"""Print which servers the filters, the search and the match rules pick, as JSON.

Run as a child process, so the language is the one the process started with.
"""

from __future__ import annotations

import asyncio
import json

from tests.i18n._child import warnings  # noqa: F401  (installs the language first)

from textual.app import App, ComposeResult

from servonaut.screens._fleet_filter import (
    STATE_LABELS, STATES, FleetFilter, facets, provider_choices, provider_label, row_state, state_label,
)
from servonaut.utils.match_utils import matches_conditions
from servonaut.widgets.instance_table import InstanceTable
from tests.test_fleet_fields import FLEET as NAMED

# Rows whose provider has only the app's own word, which is translated.
FLEET = [
    *NAMED,
    {"id": "6", "name": "old-1", "is_shared": True, "provider": "", "state": "shared"},
    {"id": "7", "name": "odd-1", "provider": "", "state": ""},
]
SEARCHES = ("web", "aws", "ovh", "hetzner-robot", "custom", "team ops", "ops", "shared", "running", "run", "stopped")
RULES = (
    {"provider": "custom"}, {"provider": "OVH"}, {"name_contains": "1"}, {"type_contains": "t3"},
    {"region": "us-east-1"}, {"has_public_ip": "false"},
)


class _Table(App):
    def compose(self) -> ComposeResult:
        yield InstanceTable()


async def main() -> dict:
    app = _Table()
    async with app.run_test():
        table = app.query_one(InstanceTable)
        table.populate([dict(row) for row in FLEET])

        def found(query: str) -> list[str]:
            table.configure_filters(query, None)
            return [row["name"] for row in table.searched_rows()]

        choices = [FleetFilter(state=state) for state in STATES]
        choices += [FleetFilter(provider=provider) for provider in provider_choices()]
        counts = facets(FLEET, FleetFilter())
        return {
            "same": {
                "filters": [[row["name"] for row in FLEET if choice.matches(row)] for choice in choices],
                "counts": [counts.states, counts.providers],
                "rules": [[row["name"] for row in FLEET if matches_conditions(row, rule)] for rule in RULES],
                "searches": [found(query) for query in SEARCHES],
                "columns": [column.key for column in table._shown_columns],
            },
            "by_shown_word": [
                row["name"] in found(word) for row in FLEET
                for word in (provider_label(row), state_label(row), STATE_LABELS[row_state(row)]) if word
            ],
            "labels": [column.label for column in table._shown_columns],
        }


if __name__ == "__main__":
    print(json.dumps(asyncio.run(main())))
