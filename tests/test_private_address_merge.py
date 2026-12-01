"""The local merge of a team's copy follows the same-server answer."""
from __future__ import annotations

import asyncio

import pytest

from servonaut.config.schema import TeamServerAnswer
from servonaut.services.memory.headless_merge import HeadlessTeamMerge
from servonaut.services.memory.team_merge import merge_team_copies
from tests.test_memory_team_merge import OWN_ID, _own, _put_copy, _service, _shared

# The team recorded another id; only the private address ties the two together.
PRIVATE_OWN = _own(public_ip="10.0.0.5")
PRIVATE_COPY = _shared(hostname="10.0.0.5", instance_id="i-0def0def0def0def0")


def _answer(same, slug="team-a", shared=None):
    return TeamServerAnswer(
        OWN_ID, slug, same, shared_instance_id=shared or PRIVATE_COPY["instance_id"],
        shared_host="10.0.0.5", shared_port=22,
    )


def _run(service, rows, answers=None):
    return asyncio.run(merge_team_copies(service, None, rows, today="2026-10-31", answers=answers))


def _merge(tmp_path, answer):
    service = _service(tmp_path)
    _put_copy(service, notes="team runbook")
    report = _run(
        service, [dict(PRIVATE_OWN), dict(PRIVATE_COPY)],
        None if answer is None else [_answer(answer)],
    )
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
    _put_copy(service, notes="team runbook")
    _run(service, [dict(PRIVATE_OWN), dict(PRIVATE_COPY)], [_answer(False, slug="other-team")])
    assert service.read_annotations(OWN_ID, "aws") == "team runbook"


def test_an_answer_for_another_team_server_does_not_apply(tmp_path):
    service = _service(tmp_path)
    _put_copy(service, notes="team runbook")
    _run(service, [dict(PRIVATE_OWN), dict(PRIVATE_COPY)], [_answer(False, shared="i-other")])
    assert service.read_annotations(OWN_ID, "aws") == "team runbook"


def test_an_answer_saved_after_start_applies_to_the_next_pass(tmp_path):
    # The headless runner reads the answers for every pass, not once at
    # start-up, and a changed answer is a new pass.
    service = _service(tmp_path)
    _put_copy(service, notes="team runbook")
    saved = []
    runner = HeadlessTeamMerge(service, answers=lambda: list(saved))
    rows = [dict(PRIVATE_OWN), dict(PRIVATE_COPY)]
    saved.append(_answer(False))
    asyncio.run(runner.run(rows))
    assert service.read_annotations(OWN_ID, "aws") == ""


def test_the_headless_pass_follows_an_answer_given_while_running(tmp_path):
    service = _service(tmp_path)
    runner = HeadlessTeamMerge(service, answers=lambda: [])
    rows = [dict(PRIVATE_OWN), dict(PRIVATE_COPY)]
    asyncio.run(runner.run(rows))  # nothing to merge yet; the key is done
    _put_copy(service, notes="team runbook")
    saved = [_answer(False)]
    runner._answers = lambda: saved
    asyncio.run(runner.run(rows))
    assert service.read_annotations(OWN_ID, "aws") == ""
    assert service.read_annotations(PRIVATE_COPY["id"], "shared") == "team runbook"


def test_unreadable_answers_skip_the_headless_pass(tmp_path):
    service = _service(tmp_path)
    _put_copy(service, notes="team runbook")

    def boom():
        raise OSError("gone")

    assert asyncio.run(HeadlessTeamMerge(service, answers=boom).run(
        [dict(PRIVATE_OWN), dict(PRIVATE_COPY)])) is None
    assert service.read_annotations(OWN_ID, "aws") == ""
