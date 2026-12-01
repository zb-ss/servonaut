"""Own plan plus team coverage: parsing, the plan line, merged flags, the CLI."""
from __future__ import annotations

import argparse
import json
import time
from unittest.mock import MagicMock, patch

import pytest

from servonaut.cli.secrets import _EXIT_SUCCESS, handle_secrets_command
from servonaut.services.auth_service import AuthService
from servonaut.services.plan_labels import billing_url
from servonaut.services.plan_coverage import (
    REDUNDANT_OFFER_TEXT,
    PlanCoverage,
)

OPS = {"slug": "ops", "name": "Ops", "plan": "teams"}
INFRA = {"slug": "infra", "name": "Infra", "plan": "teams"}


def _service(tmp_path, monkeypatch, plan="solo", **entitlements):
    auth_file = tmp_path / "auth.json"
    payload = {"plan": plan, **entitlements}
    auth_file.write_text(json.dumps({
        "access_token": "t-1",
        "refresh_token": "r-1",
        "expires_at": time.time() + 3600,
        "plan": plan,
        "entitlements": payload,
        "entitlements_fetched_at": time.time(),
    }))
    monkeypatch.setattr("servonaut.services.auth_service.AUTH_FILE", auth_file)
    return AuthService()


class TestParsing:
    @pytest.mark.parametrize("payload", [None, [], "solo", 3, {}])
    def test_missing_or_malformed_payload_gives_defaults(self, payload):
        cov = PlanCoverage.from_entitlements(payload)
        assert cov == PlanCoverage()
        assert cov.own_plan is None and cov.coverage_teams == ()
        assert cov.own_subscription_redundant is False

    def test_malformed_fields_give_defaults(self):
        cov = PlanCoverage.from_entitlements({
            "own_plan": 7,
            "own_plan_source": ["x"],
            "covered_by_team": "ops",
            "coverage_teams": {"slug": "ops"},
            "own_subscription_redundant": "true",
        })
        assert cov == PlanCoverage()

    def test_redundant_needs_a_real_true(self):
        assert PlanCoverage.from_entitlements({"own_subscription_redundant": 1}).own_subscription_redundant is False
        assert PlanCoverage.from_entitlements({"own_subscription_redundant": True}).own_subscription_redundant is True

    def test_solo_member_of_a_team(self):
        cov = PlanCoverage.from_entitlements({
            "own_plan": "solo", "own_plan_source": "subscription",
            "covered_by_team": OPS, "coverage_teams": [OPS],
            "own_subscription_redundant": True,
        })
        assert cov.own_plan == "solo"
        assert cov.own_plan_source == "subscription"
        assert cov.covered_by_team.name == "Ops"
        assert cov.team_names() == ("Ops",)
        assert cov.plan_line() == "Solo, plus Teams through Ops"

    def test_entries_without_a_name_are_dropped(self):
        cov = PlanCoverage.from_entitlements({"coverage_teams": [OPS, {"plan": "teams"}, 4]})
        assert cov.team_names() == ("Ops",)


class TestPlanLine:
    def test_free_member_of_a_team(self):
        cov = PlanCoverage.from_entitlements({
            "own_plan": "free", "own_plan_source": "free",
            "covered_by_team": OPS, "coverage_teams": [OPS],
        })
        assert cov.plan_line("teams") == "Free, plus Teams through Ops"

    def test_no_coverage_is_just_the_plan(self):
        assert PlanCoverage.from_entitlements({"own_plan": "teams"}).plan_line() == "Teams"
        assert PlanCoverage.from_entitlements({"own_plan": "solo"}).plan_line() == "Solo"

    def test_a_team_owner_without_other_coverage_is_just_teams(self):
        # The service leaves out the team the user owns and pays for.
        cov = PlanCoverage.from_entitlements({
            "own_plan": "teams", "own_plan_source": "subscription",
            "covered_by_team": None, "coverage_teams": [],
            "own_subscription_redundant": False,
        })
        assert cov.plan_line("teams") == "Teams"
        assert cov.own_subscription_redundant is False

    def test_a_team_owner_covered_by_another_team_lists_only_that_team(self):
        cov = PlanCoverage.from_entitlements({
            "own_plan": "teams", "own_plan_source": "subscription",
            "covered_by_team": INFRA, "coverage_teams": [INFRA],
        })
        assert cov.plan_line("teams") == "Teams, plus Teams through Infra"

    def test_override_source_keeps_own_plan(self):
        cov = PlanCoverage.from_entitlements({
            "own_plan": "teams", "own_plan_source": "override",
        })
        assert cov.plan_line("free") == "Teams"

    def test_older_payload_falls_back_to_plan(self):
        assert PlanCoverage.from_entitlements({"plan": "solo"}).plan_line("solo") == "Solo"

    def test_several_teams_are_all_listed(self):
        cov = PlanCoverage.from_entitlements({
            "own_plan": "solo", "coverage_teams": [OPS, INFRA],
        })
        assert cov.plan_line() == "Solo, plus Teams through Ops and Infra"
        third = {"slug": "qa", "name": "QA"}
        cov = PlanCoverage.from_entitlements({"own_plan": "free", "coverage_teams": [OPS, INFRA, third]})
        assert cov.plan_line() == "Free, plus Teams through Ops, Infra and QA"

    def test_covered_by_team_alone_still_names_the_team(self):
        cov = PlanCoverage.from_entitlements({"own_plan": "free", "covered_by_team": OPS})
        assert cov.plan_line() == "Free, plus Teams through Ops"

    def test_hostile_name_stays_on_one_line(self):
        hostile = {"slug": "x", "name": "[bold red]Ops\n\x1b[2Jline2[/]"}
        cov = PlanCoverage.from_entitlements({"own_plan": "solo", "coverage_teams": [hostile]})
        line = cov.plan_line()
        assert "\n" not in line and "\x1b" not in line
        # Markup stays literal text; the caller escapes it for display.
        assert "[bold red]Ops" in line

    def test_demo_mode_redactor_hides_names(self):
        cov = PlanCoverage.from_entitlements({"own_plan": "solo", "coverage_teams": [OPS, INFRA]})
        line = cov.plan_line(redact=lambda name: "Demo Team")
        assert "Ops" not in line and "Infra" not in line
        assert line == "Solo, plus Teams through Demo Team and Demo Team"


class TestBillingOffer:
    def test_billing_url_is_the_site_billing_page(self, monkeypatch):
        monkeypatch.delenv("SERVONAUT_SITE_URL", raising=False)
        assert billing_url() == "https://servonaut.dev/account/billing"

    def test_site_url_default_override_and_invalid(self, monkeypatch):
        from servonaut.services.plan_labels import site_url

        monkeypatch.delenv("SERVONAUT_SITE_URL", raising=False)
        assert site_url() == "https://servonaut.dev"
        monkeypatch.setenv("SERVONAUT_SITE_URL", "https://staging.example.com/")
        assert site_url() == "https://staging.example.com"
        assert billing_url() == "https://staging.example.com/account/billing"
        monkeypatch.setenv("SERVONAUT_SITE_URL", "http://127.0.0.1:8000")
        assert site_url() == "http://127.0.0.1:8000"
        # Refused values (plain http to a remote host, credentials) never
        # redirect the link; the production site is used.
        for bad in ("http://example.com", "https://user@example.com", "ftp://x"):
            monkeypatch.setenv("SERVONAUT_SITE_URL", bad)
            assert site_url() == "https://servonaut.dev"
        monkeypatch.setenv("SERVONAUT_SITE_URL", "  ")
        assert site_url() == "https://servonaut.dev"

    def test_offer_text(self):
        assert REDUNDANT_OFFER_TEXT == (
            "Your team covers everything in Solo. "
            "You can cancel Solo at the end of this billing period."
        )


class TestAuthServiceFeatures:
    def test_has_feature_follows_merged_flags_on_solo(self, tmp_path, monkeypatch):
        auth = _service(
            tmp_path, monkeypatch, plan="solo",
            memory_team_share=True, team_vault=True, ssh_ca=True,
            config_sync=True, premium_ai=True,
        )
        assert auth.plan == "solo"
        for feature in ("memory_team_share", "team_vault", "ssh_ca"):
            assert auth.has_feature(feature) is True

    def test_a_sent_flag_wins_and_the_plan_fills_only_missing_keys(self, tmp_path, monkeypatch):
        auth = _service(tmp_path, monkeypatch, plan="teams", own_plan="teams", config_sync=True, team_vault=False)
        # Sent as off: off, whatever the plan table says.
        assert auth.has_feature("team_vault") is False
        # Not sent: the plan table fills it in.
        assert auth.has_feature("ssh_ca") is True

    def test_a_sent_flag_turns_a_feature_on_beyond_the_plan(self, tmp_path, monkeypatch):
        auth = _service(tmp_path, monkeypatch, plan="free", own_plan="free", memory_team_share=True)
        assert auth.has_feature("memory_team_share") is True

    def test_older_server_flags_still_fill_gaps_from_the_plan(self, tmp_path, monkeypatch):
        auth = _service(tmp_path, monkeypatch, plan="solo", config_sync=True)
        assert auth.has_feature("personal_vault") is True

    def test_plan_table_applies_when_no_flags_at_all(self, tmp_path, monkeypatch):
        auth = _service(tmp_path, monkeypatch, plan="solo", locale="en")
        assert auth.has_feature("memory_sync") is True
        assert auth.has_feature("team_vault") is False

    def test_older_payload_has_default_coverage(self, tmp_path, monkeypatch):
        auth = _service(tmp_path, monkeypatch, plan="solo", config_sync=True)
        assert auth.plan_coverage == PlanCoverage()

    def test_coverage_is_read_from_the_cached_payload(self, tmp_path, monkeypatch):
        auth = _service(
            tmp_path, monkeypatch, plan="solo", own_plan="solo",
            own_plan_source="subscription", covered_by_team=OPS,
            coverage_teams=[OPS], own_subscription_redundant=True,
        )
        assert auth.plan_coverage.own_subscription_redundant is True
        assert auth.plan_coverage.plan_line() == "Solo, plus Teams through Ops"

    def test_signed_out_has_no_coverage(self, tmp_path, monkeypatch):
        monkeypatch.setattr("servonaut.services.auth_service.AUTH_FILE", tmp_path / "none.json")
        assert AuthService().plan_coverage == PlanCoverage()


def _status(capsys, coverage):
    from tests.test_cli_secrets import _solo_local_auth, _run_status

    auth, guard, provider = _solo_local_auth()
    auth.plan_coverage = coverage
    rc, out = _run_status(capsys, auth, guard=guard, provider=provider)
    assert rc == _EXIT_SUCCESS
    return out.splitlines()


class TestStatusCommand:
    def test_no_coverage_changes_nothing(self, capsys):
        lines = _status(capsys, PlanCoverage())
        assert lines[0] == "Signed in on the Solo plan."
        assert not any(line.startswith(("Plan:", "Billing:")) for line in lines)

    def test_coverage_and_offer_lines(self, capsys):
        cov = PlanCoverage.from_entitlements({
            "own_plan": "solo", "coverage_teams": [OPS, INFRA],
            "own_subscription_redundant": True,
        })
        lines = _status(capsys, cov)
        assert lines[0] == "Signed in."
        assert lines[1:4] == [
            "Plan: Solo, plus Teams through Ops and Infra.",
            REDUNDANT_OFFER_TEXT,
            f"Billing: {billing_url()}",
        ]

    def test_covered_but_not_redundant_has_no_offer(self, capsys):
        cov = PlanCoverage.from_entitlements({"own_plan": "free", "coverage_teams": [OPS]})
        lines = _status(capsys, cov)
        # One statement of the plan, not "Teams" and then "Free, plus Teams".
        assert lines[:2] == ["Signed in.", "Plan: Free, plus Teams through Ops."]
        assert REDUNDANT_OFFER_TEXT not in lines
