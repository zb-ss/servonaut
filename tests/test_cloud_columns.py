"""Which columns the cloud tables show in the room they have."""

from __future__ import annotations

import pytest

from servonaut.screens import _aws_columns, _cloud_columns, _cloudtrail_columns, _hetzner_columns, _ovh_columns
from servonaut.screens._ovh_columns import CELL_PADDING

AWS_ROW = (
    "1", "production-web-server-1", "i-0123456789abcdef0", "t3.medium",
    "running", "149.112.112.112", "eu-central-1",
)
HETZNER_ROW = (
    "1", "production-web-server-1", "48151623", "cx23",
    "running", "149.112.112.112", "nbg1-dc3", "2026-01-02T03:04:05",
)


def _used(widths: dict) -> int:
    return sum(widths.values()) + CELL_PADDING * len(widths)


@pytest.mark.parametrize("module,row", [(_aws_columns, AWS_ROW), (_hetzner_columns, HETZNER_ROW)])
def test_without_a_limit_every_column_is_shown(module, row) -> None:
    assert tuple(module.plan_columns([row], 0)) == module.COLUMNS


@pytest.mark.parametrize("module,row,dropped", [
    (_aws_columns, AWS_ROW, ("ID", "Region")),
    (_hetzner_columns, HETZNER_ROW, ("Created", "ID", "Region")),
])
def test_columns_go_in_order_as_the_room_shrinks(module, row, dropped) -> None:
    room = _used(module.plan_columns([row], 0))
    for count in range(1, len(dropped) + 1):
        widths = module.plan_columns([row], room - 1)
        assert set(module.COLUMNS) - set(widths) == set(dropped[:count])
        room = _used(widths)


@pytest.mark.parametrize("module,row", [(_aws_columns, AWS_ROW), (_hetzner_columns, HETZNER_ROW)])
@pytest.mark.parametrize("available", range(40, 100))
def test_the_plan_fits_and_never_cuts_state_or_address(module, row, available: int) -> None:
    widths = module.plan_columns([row], available)
    assert _used(widths) <= available
    assert widths["State"] == len("running")
    assert widths["Public IP"] == len("149.112.112.112")
    assert "Name" in widths


@pytest.mark.parametrize("module,headers,row", [
    (_aws_columns, _cloud_columns._HEADERS, AWS_ROW), (_ovh_columns, _ovh_columns.HEADERS, ("1", *AWS_ROW[1:2], "vps", "VPS", *AWS_ROW[4:])),
])
def test_a_long_translated_title_is_shown_whole(monkeypatch, module, headers, row) -> None:
    title = "A translated title longer than an address"
    monkeypatch.setitem(headers, "Public IP", title)
    assert module.plan_columns([row], 0)["Public IP"] == len(title)


EVENT_ROW = (
    "2026-01-02 03:04:05", "AuthorizeSecurityGroupIngress", "example-deployment-role",
    "149.112.112.112", "arn:aws:iam::123456789012:role/example-role-with-a-long-name",  # leak-guard:allow - AWS documentation account id
    "ap-southeast-2", "AccessDenied",
)


@pytest.mark.parametrize("available,labels", [
    (0, _cloudtrail_columns.COLUMNS),
    (150, _cloudtrail_columns.COLUMNS),
    (130, ("Time", "Event", "User", "Source IP", "Resource", "Error")),
    (100, ("Time", "Event", "User", "Source IP", "Error")),
    (77, ("Time", "Event", "User", "Error")),
])
def test_event_columns_go_in_order_as_the_room_shrinks(available: int, labels: tuple) -> None:
    assert tuple(_cloudtrail_columns.plan_columns([EVENT_ROW], available)) == labels


@pytest.mark.parametrize("available", range(30, 150))
def test_the_event_plan_never_needs_sideways_scrolling(available: int) -> None:
    widths = _cloudtrail_columns.plan_columns([EVENT_ROW], available)
    assert _used(widths) <= available
    assert {"Time", "Event", "Error"} <= set(widths)


def test_a_short_time_column_drops_the_year_and_marks_other_cuts() -> None:
    fit = _cloudtrail_columns.fit_cell
    assert fit("Time", EVENT_ROW[0], 19) == EVENT_ROW[0]
    assert fit("Time", EVENT_ROW[0], 14) == "01-02 03:04:05"
    assert fit("Event", EVENT_ROW[1], 12).endswith("…")
    resource = fit("Resource", EVENT_ROW[4], 24)
    assert "…" in resource and len(resource) == 24
