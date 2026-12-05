"""Listing a team's issued SSH certificates so a serial can be found to revoke."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from urllib.parse import parse_qs, urlparse

import pytest

from servonaut.services.api_client import APIError
from servonaut.services.vault.ca_certificates import (
    certificate_entry,
    certificate_line,
    is_revocable,
    login_labels,
    member_names,
    server_names,
)
from servonaut.services.vault.command_service import VaultCommandService

NOW = datetime(2026, 12, 4, 12, 0, tzinfo=timezone.utc)


def _row(serial: int, **overrides: Any) -> dict[str, Any]:
    row = {
        "serial": serial, "cert_type": "user", "key_id": f"u:7 d:dev-{serial}", "user_id": 7,
        "principals": ["deploy"], "issued_at": "2026-12-04T09:00:00Z",
        "valid_before": "2026-12-04T17:00:00Z", "revoked_at": None,
    }
    row.update(overrides)
    return row


class _Api:
    """The issued log in pages of two, as ``GET …/ssh-ca/issued`` serves it."""

    def __init__(self, rows: list[dict[str, Any]]) -> None:
        self.rows = rows
        self.paths: list[str] = []

    async def get(self, path: str) -> dict[str, Any]:
        self.paths.append(path)
        cursor = parse_qs(urlparse(path).query).get("cursor", ["0"])[0]
        start = int(cursor)
        page = self.rows[start:start + 2]
        more = start + 2 < len(self.rows)
        return {"data": page, "meta": {"next_cursor": str(start + 2) if more else None}}


class _Teams:
    def __init__(
        self, members: list[dict[str, Any]] | None = None, error: bool = False,
        servers: list[dict[str, Any]] | None = None,
    ) -> None:
        self.members = members or []
        self.servers = servers or []
        self.error = error

    async def get_team(self, slug: str) -> dict[str, Any]:
        if self.error:
            raise APIError(code="forbidden", message="forbidden", status=403)
        return {"id": "team-id", "slug": slug, "members": self.members}

    async def list_shared_servers(self, slug: str) -> list[dict[str, Any]]:
        if self.error:
            raise APIError(code="forbidden", message="forbidden", status=403)
        return self.servers


def _service(rows: list[dict[str, Any]], teams: _Teams | None = None) -> VaultCommandService:
    service = object.__new__(VaultCommandService)
    service.api = _Api(rows)
    service.teams = teams or _Teams()
    return service


class TestEntries:
    def test_states_follow_revocation_then_expiry(self) -> None:
        assert certificate_entry(_row(1), NOW)["state"] == "active"
        assert certificate_entry(_row(2, valid_before="2026-12-04T11:59:00Z"), NOW)["state"] == "expired"
        revoked = _row(3, revoked_at="2026-12-04T10:00:00Z", valid_before="2026-12-01T00:00:00Z")
        assert certificate_entry(revoked, NOW)["state"] == "revoked"

    def test_a_row_without_a_serial_is_skipped(self) -> None:
        assert certificate_entry({"serial": "x"}, NOW) is None
        assert certificate_entry({}, NOW) is None

    def test_only_live_user_certificates_can_be_revoked(self) -> None:
        assert is_revocable(certificate_entry(_row(1), NOW))
        assert not is_revocable(certificate_entry(_row(2, cert_type="host"), NOW))
        assert not is_revocable(certificate_entry(_row(3, revoked_at="2026-12-04T10:00:00Z"), NOW))
        assert not is_revocable(certificate_entry(_row(4, valid_before="2026-12-04T08:00:00Z"), NOW))

    def test_member_names_come_from_accepted_members(self) -> None:
        team = {"members": [
            {"user": {"id": 7, "email": "alice@example.com"}},
            {"user": None, "invitation_email": "pending@example.com"},
            {"user_id": 9, "user": {"name": "Bob"}},
            "not a member",
        ]}
        assert member_names(team) == {"7": "alice@example.com", "9": "Bob"}

    def test_a_line_names_serial_holder_logins_and_expiry(self) -> None:
        entry = {**certificate_entry(_row(12, principals=["deploy", "ubuntu"]), NOW), "member": "alice@example.com"}
        assert certificate_line(entry) == (
            "#12  alice@example.com  logins: deploy, ubuntu  valid until 2026-12-04 17:00 UTC"
        )

    def test_a_line_says_when_a_certificate_no_longer_works(self) -> None:
        revoked = certificate_entry(_row(3, revoked_at="2026-12-04T10:30:00Z"), NOW)
        assert certificate_line(revoked).endswith("member 7  logins: deploy  valid until 2026-12-04 17:00 UTC"
                                                  "  revoked 2026-12-04 10:30 UTC")
        host = certificate_entry(_row(4, cert_type="host", user_id=None, principals=["web-1"]), NOW)
        assert certificate_line(host).startswith("#4  server certificate  host names: web-1")

    def test_team_ca_logins_name_their_server(self) -> None:
        servers = server_names([{"id": "srv-1", "name": "web-1"}, {"id": "srv-2"}, "junk"])
        assert servers == {"srv-1": "web-1"}
        assert login_labels(["svn:srv-1:deploy", "svn:srv-9:ops", "ubuntu"], servers) == [
            "deploy on web-1", "ops on server srv-9", "ubuntu",
        ]
        entry = {**certificate_entry(_row(6), NOW), "member": "alice@example.com", "logins": ["deploy on web-1"]}
        assert "logins: deploy on web-1  valid until" in certificate_line(entry)

    def test_server_text_cannot_steer_the_terminal(self) -> None:
        entry = {**certificate_entry(_row(5, principals=["de\x1b[2Jploy"]), NOW), "member": "eve\x1b]0;x\x07"}
        line = certificate_line(entry)
        assert "\x1b" not in line and "\x07" not in line


@pytest.fixture(autouse=False)
def frozen_clock(monkeypatch: pytest.MonkeyPatch) -> None:
    """The service reads "now" to tell live certificates from expired ones."""
    monkeypatch.setattr(
        "servonaut.services.vault.command_service.datetime_module.datetime",
        type("_Clock", (datetime,), {"now": staticmethod(lambda tz=None: NOW)}),
    )


@pytest.mark.usefixtures("frozen_clock")
class TestService:
    @pytest.mark.asyncio
    async def test_lists_revocable_certificates_newest_first_with_member_emails(self) -> None:
        rows = [
            _row(1),
            _row(2, cert_type="host", user_id=None),
            _row(3, revoked_at="2026-12-04T10:00:00Z"),
            _row(4, valid_before="2026-12-04T08:00:00Z"),
            _row(5, user_id=9),
        ]
        rows[0]["principals"] = ["svn:srv-1:deploy"]
        service = _service(rows, _Teams(
            [{"user": {"id": 7, "email": "alice@example.com"}}], servers=[{"id": "srv-1", "name": "web-1"}],
        ))

        listed = await service.ca_certificates(team="ops")

        assert [(c["serial"], c["member"]) for c in listed["certificates"]] == [(5, None), (1, "alice@example.com")]
        assert listed["certificates"][1]["logins"] == ["deploy on web-1"]
        assert listed["certificates"][1]["principals"] == ["svn:srv-1:deploy"]  # JSON keeps the raw principal
        assert len(service.api.paths) == 3  # every page of the log was read
        every = await service.ca_certificates(team="ops", include_all=True)
        assert [(c["serial"], c["state"]) for c in every["certificates"]] == [
            (5, "active"), (4, "expired"), (3, "revoked"), (2, "active"), (1, "active"),
        ]
        assert "logins" not in every["certificates"][3]  # a server certificate has host names

    @pytest.mark.asyncio
    async def test_an_unreadable_team_still_lists_the_certificates(self) -> None:
        listed = await _service([_row(1)], _Teams(error=True)).ca_certificates(team="ops")
        assert [(c["serial"], c["member"]) for c in listed["certificates"]] == [(1, None)]

    @pytest.mark.asyncio
    async def test_a_malformed_log_is_an_error_not_an_empty_list(self) -> None:
        service = _service([])

        async def broken(path: str) -> dict[str, Any]:
            return {"data": "nope"}

        service.api.get = broken
        with pytest.raises(Exception, match="invalid shape"):
            await service.ca_certificates(team="ops")

    @pytest.mark.asyncio
    async def test_the_revoke_lookup_still_finds_a_serial_on_a_later_page(self) -> None:
        service = _service([_row(1), _row(2), _row(3, principals=["ops"])])

        found = await service.ca_certificate_summary(team="ops", serial=3)

        assert found == {"serial": 3, "key_id": "u:7 d:dev-3", "principals": ["ops"], "user_id": 7,
                         "cert_type": "user"}
        assert await service.ca_certificate_summary(team="ops", serial=9) is None
