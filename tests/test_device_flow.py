"""The device-flow rules the TUI and ``servonaut login`` share."""

from __future__ import annotations

import pytest

from servonaut.services import device_flow


@pytest.mark.parametrize(
    ("flow", "expected"),
    [
        ({"expires_in": 600, "interval": 5}, 600),
        ({"expires_in": 3600, "interval": 5}, device_flow.MAX_DEVICE_FLOW_WAIT_SECONDS),
        ({"interval": 5}, 300),
        ({"expires_in": 2, "interval": 5}, 5),
    ],
    ids=["code-lifetime", "capped", "no-lifetime-given", "never-shorter-than-one-poll"],
)
def test_the_wait_lasts_as_long_as_the_code(flow, expected):
    assert device_flow.wait_seconds(flow) == expected


def test_poll_interval_defaults_to_five_seconds():
    assert device_flow.poll_interval({}) == 5
    assert device_flow.poll_interval({"interval": 1}) == 1


@pytest.mark.parametrize(
    ("flow", "expected"),
    [
        (
            {
                "verification_uri": "https://servonaut.dev/activate",
                "verification_uri_complete": "https://servonaut.dev/activate?user_code=AB",
            },
            "https://servonaut.dev/activate?user_code=AB",
        ),
        ({"verification_uri": "https://servonaut.dev/activate"}, "https://servonaut.dev/activate"),
        ({"verification_uri": "http://servonaut.dev/activate"}, ""),
        ({"verification_uri_complete": "javascript:alert(1)"}, ""),
        ({}, ""),
    ],
    ids=["code-filled-in", "address-only", "not-https", "not-a-web-page", "none"],
)
def test_only_an_https_page_from_the_api_is_opened(flow, expected):
    assert device_flow.browser_url(flow) == expected
