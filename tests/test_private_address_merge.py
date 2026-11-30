"""The local merge of a team's copy follows the same-server answer."""
from __future__ import annotations

import pytest

from servonaut.config.schema import TeamServerAnswer
from tests.test_memory_team_merge import OWN_ID, _own, _put_copy, _run, _service, _shared

# The team recorded another id; only the private address ties the two together.
PRIVATE_OWN = _own(public_ip="10.0.0.5")
PRIVATE_COPY = _shared(hostname="10.0.0.5", instance_id="i-0def0def0def0def0")


def _merge(tmp_path, answer):
    service = _service(tmp_path)
    if answer is not None:
        service._config.team_server_answers = [TeamServerAnswer(OWN_ID, "team-a", answer)]
    _put_copy(service, notes="team runbook")
    report = _run(service, [dict(PRIVATE_OWN), dict(PRIVATE_COPY)])
    return service, report


@pytest.mark.parametrize("answer", [None, True])
def test_without_a_different_answer_the_copy_merges_as_before(tmp_path, answer):
    service, report = _merge(tmp_path, answer)
    assert service.read_annotations(OWN_ID, "aws") == "team runbook"
    assert report.copies == 1


def test_a_different_answer_keeps_the_copy_out_of_the_own_record(tmp_path):
    service, report = _merge(tmp_path, False)
    assert service.read_annotations(OWN_ID, "aws") == ""
    assert service.read_annotations(PRIVATE_COPY["id"], "shared") == "team runbook"


def test_the_answer_is_per_team(tmp_path):
    service = _service(tmp_path)
    service._config.team_server_answers = [TeamServerAnswer(OWN_ID, "other-team", False)]
    _put_copy(service, notes="team runbook")
    _run(service, [dict(PRIVATE_OWN), dict(PRIVATE_COPY)])
    assert service.read_annotations(OWN_ID, "aws") == "team runbook"
