"""Projects that are no longer in the config still stay out of bug reports.

The config names the projects listed now, so a removed one is recognised only
by the sentence that names it.
"""

from __future__ import annotations

import asyncio
import logging

import pytest

from servonaut.providers.cached import CachedProvider
from servonaut.providers.contract import ErrorCode, ListingProblem, ServerListing
from servonaut.services.gcp.backend import _unread_zone
from servonaut.services.gcp.client import _out_of_time, _unexpected_answer
from servonaut.services.gcp.errors import from_response
from servonaut.services.report_scrubber import InventoryScrubber

from .contract_fakes import CAPABILITIES, FakeBackend, record, registered_fake  # noqa: F401

PROJECTS = ("old-shop-4711", "oldshop", "example.com:shop-1")


def _scrub(text: str) -> str:
    return InventoryScrubber.from_inventory([], {}).scrub_text(text)


def _refusal(project: str, status: int, reason: str = "", message: str = "") -> str:
    body = {"error": {"message": message, "errors": [{"reason": reason}]}}
    return from_response(status, body, {}, project=project).message


def _sentences(project: str) -> list:
    return [
        _refusal(project, 403, "BILLING_DISABLED"),
        _refusal(project, 403, "accessNotConfigured"),
        _refusal(project, 403, message="Required 'compute.instances.list' permission"),
        _refusal(project, 403),
        _refusal(project, 404),
        _unread_zone(project).message,
        _out_of_time(project).message,
    ]


@pytest.mark.parametrize("project", PROJECTS)
def test_every_sentence_that_names_a_project_hides_it(project) -> None:
    for sentence in _sentences(project):
        assert project in sentence
        scrubbed = _scrub(f"2026-01-05 10:00:00 WARNING x: {sentence}")
        assert project not in scrubbed, sentence
        # The sentence itself is kept: it is what the report is for.
        assert " project " in scrubbed


@pytest.mark.parametrize("project", PROJECTS)
def test_the_logged_listing_problems_hide_the_project(
    project, tmp_path, caplog,
) -> None:
    backend = FakeBackend([record("101", "web-1")])
    messages = [
        _refusal(project, 403),
        _refusal(project, 500),
        _refusal(project, 429),
        _refusal(project, 418),
        _unexpected_answer(project).message,
        "A server with an invalid id is not listed.",
    ]
    backend.problems = tuple(
        ListingProblem(project, ErrorCode.INTERNAL, message) for message in messages
    ) + (ListingProblem(
        f"{project}/europe-west1-b", ErrorCode.PROVIDER_UNAVAILABLE,
        "Google Cloud could not read this zone.",
    ),)
    provider = CachedProvider(
        "examplecloud", backend, cache_path=tmp_path / "cache.json",
        cache_ttl_seconds=60, capabilities=CAPABILITIES,
    )
    with caplog.at_level(logging.WARNING):
        asyncio.run(provider.fetch_instances_cached())

    lines = [entry.getMessage() for entry in caplog.records]
    # The log lines one by one, and the joined summary other surfaces show.
    summary = provider.last_fetch_error
    for text in (*lines, summary, f"Note: account 'x' is partial ({summary})"):
        assert project in text
        assert project not in _scrub(text), text


@pytest.mark.parametrize("line", [
    "INFO servonaut.app: could not read the project settings",
    "ERROR no config for project manager, in project folder of project files",
    "WARNING servonaut.providers.cached: Google Cloud listing: Google Cloud is slow",
    "ERROR servonaut.app: refresh failed: Google Cloud could not be reached.",
    "ERROR servonaut.app: reading status: unexpected value",
    "INFO the project example-shop was opened",
])
def test_ordinary_lines_stay_as_they_are(line) -> None:
    assert _scrub(line) == line
