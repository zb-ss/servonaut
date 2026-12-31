"""The rules for starting a run again when no hosted runner took a job."""

from __future__ import annotations

import importlib.util
import io
import json
from pathlib import Path
from typing import Any

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / ".github/scripts/retry-without-machine.py"
_SPEC = importlib.util.spec_from_file_location("retry_without_machine", SCRIPT)
policy = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(policy)

REPOSITORY = "example/app"
SHA = "a" * 40
OTHER_SHA = "b" * 40
TAG = "v1.2.3rc1"
LOST_NOTE = "The job was not acquired by Runner of type hosted even after multiple attempts"


def job(job_id: int, name: str, conclusion: str, *, ran: bool) -> dict[str, Any]:
    return {
        "id": job_id,
        "name": name,
        "status": "completed",
        "conclusion": conclusion,
        "runner_name": "GitHub Actions 7" if ran else "",
        "steps": [{"name": "Set up job"}] if ran else [],
    }


def facts(**run: Any) -> dict[str, Any]:
    """A release run in which the Intel job never got a machine."""
    return {
        "repository": REPOSITORY,
        "run": {
            "id": 1001,
            "name": "Desktop preview macOS",
            "event": "release",
            "status": "completed",
            "conclusion": "failure",
            "run_attempt": 1,
            "run_number": 5,
            "head_branch": TAG,
            "head_sha": SHA,
            "head_repository": {"full_name": REPOSITORY},
            **run,
        },
        "jobs": [
            job(1, "resolve", "success", ran=True),
            job(2, "qualify (macos-arm64)", "success", ran=True),
            job(3, "qualify (macos-x64)", "cancelled", ran=False),
            job(4, "sign (${{ matrix.target }})", "skipped", ran=False),
            job(5, "publish", "skipped", ran=False),
        ],
        "annotations": {"3": [{"annotation_level": "failure", "message": LOST_NOTE}]},
        "tips": {"branch": None, "tag": SHA},
        "runs": [],
    }


def branch_facts(event: str = "pull_request") -> dict[str, Any]:
    result = facts(name="Desktop probe", event=event, head_branch="feat/x")
    result["tips"] = {"branch": SHA, "tag": None}
    return result


def decide(data: dict[str, Any], attempt: int = 1) -> dict[str, str]:
    return policy.decide(data, attempt=attempt, release_limit=6, other_limit=3)


def test_a_job_without_a_machine_is_started_again():
    result = decide(facts())
    assert result["verdict"] == "retry"
    assert "qualify (macos-x64)" in result["message"]
    assert "attempt 2 of 6" in result["message"]


def test_one_real_failure_leaves_the_run_alone():
    data = facts()
    data["jobs"][1] = job(2, "qualify (macos-arm64)", "failure", ran=True)
    result = decide(data)
    assert result["verdict"] == "stop"
    assert "macos-arm64" in result["message"]


@pytest.mark.parametrize(
    "note",
    [
        "The run was canceled by @someone.",
        "Canceling since a higher priority waiting request for group exists",
        None,
    ],
)
def test_a_job_cancelled_while_waiting_stays_cancelled(note):
    data = facts(conclusion="cancelled")
    data["annotations"] = {"3": [{"message": note}] if note else []}
    assert decide(data)["verdict"] == "stop"


@pytest.mark.parametrize(
    "change", [{"runner_name": "GitHub Actions 7"}, {"steps": [{"name": "x"}]}]
)
def test_a_job_that_reached_a_machine_is_not_lost(change):
    data = facts()
    data["jobs"][2].update(change)
    assert decide(data)["verdict"] == "stop"


def test_a_timed_out_job_is_a_real_failure():
    data = facts()
    data["jobs"][1] = job(2, "qualify (macos-arm64)", "timed_out", ran=True)
    assert decide(data)["verdict"] == "stop"


def test_a_run_without_failed_jobs_is_left_alone():
    data = facts()
    data["jobs"] = data["jobs"][:2]
    assert decide(data)["verdict"] == "stop"


def test_a_successful_run_is_left_alone():
    assert decide(facts(conclusion="success"))["verdict"] == "stop"


@pytest.mark.parametrize("head", [{"full_name": "someone/app"}, None])
def test_a_fork_is_left_alone(head):
    assert decide(facts(head_repository=head))["verdict"] == "stop"


@pytest.mark.parametrize("run", [{"run_attempt": 2}, {"status": "queued"}])
def test_a_run_somebody_started_again_is_left_alone(run):
    assert decide(facts(**run))["verdict"] == "stop"


@pytest.mark.parametrize("tip", [OTHER_SHA, None])
def test_a_moved_or_deleted_tag_is_left_alone(tip):
    data = facts()
    data["tips"]["tag"] = tip
    assert decide(data)["verdict"] == "stop"


@pytest.mark.parametrize("tip", [OTHER_SHA, None])
def test_a_moved_or_deleted_branch_is_left_alone(tip):
    data = branch_facts()
    data["tips"]["branch"] = tip
    assert decide(data)["verdict"] == "stop"


@pytest.mark.parametrize(
    "event, newer_event, verdict",
    [
        ("push", "push", "stop"),
        ("push", "workflow_dispatch", "stop"),
        ("pull_request", "pull_request", "stop"),
        # The merge ref and the branch are separate concurrency groups.
        ("push", "pull_request", "retry"),
        ("pull_request", "push", "retry"),
    ],
)
def test_a_newer_run_of_the_same_group_wins(event, newer_event, verdict):
    data = branch_facts(event)
    data["runs"] = [{"run_number": 6, "head_branch": "feat/x", "event": newer_event}]
    assert decide(data)["verdict"] == verdict


@pytest.mark.parametrize(
    "other",
    [{"run_number": 4, "head_branch": TAG}, {"run_number": 6, "head_branch": "master"}],
)
def test_older_runs_and_other_branches_do_not_count(other):
    data = facts()
    data["runs"] = [{**other, "event": "release"}]
    assert decide(data)["verdict"] == "retry"


@pytest.mark.parametrize("attempt, verdict", [(5, "retry"), (6, "give_up")])
def test_a_release_gets_six_attempts(attempt, verdict):
    assert decide(facts(run_attempt=attempt), attempt)["verdict"] == verdict


def test_giving_up_on_a_release_names_it_and_what_to_do():
    result = decide(facts(run_attempt=6), 6)
    assert result["level"] == "error"
    for part in (
        f"Release {TAG}",
        "the macOS desktop preview (both disk images)",
        "qualify (macos-x64)",
        f"gh run rerun 1001 --failed --repo {REPOSITORY}",
    ):
        assert part in result["message"]


def test_a_manual_run_on_a_tag_counts_as_a_release():
    result = decide(facts(event="workflow_dispatch", run_attempt=3), 3)
    assert result["verdict"] == "retry"


@pytest.mark.parametrize("event", ["pull_request", "push", "schedule", "workflow_dispatch"])
def test_anything_else_gets_three_attempts_and_only_a_notice(event):
    data = branch_facts(event)
    assert decide(data)["verdict"] == "retry"
    data["run"]["run_attempt"] = 3
    result = decide(data, 3)
    assert (result["verdict"], result["level"]) == ("give_up", "notice")


def test_command_text_cannot_start_another_command():
    assert policy.command_text("a\r\n::error::b %0A") == "a  ::error::b %250A"


def test_main_reads_the_facts_and_prints_the_verdict(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(facts())))
    assert policy.main(["--attempt", "1", "--release-limit", "6", "--other-limit", "3"]) == 0
    assert json.loads(capsys.readouterr().out)["verdict"] == "retry"


def parts_and_collector(part: str, collector: str, *, part_ran: bool = False) -> dict[str, Any]:
    """A run with one failed part and one failed collecting job."""
    data = facts()
    data["jobs"] = [
        job(3, part, "failure" if part_ran else "cancelled", ran=part_ran),
        collecting_job(collector),
    ]
    return data


def collecting_job(name: str, *failed_steps: str) -> dict[str, Any]:
    """A collecting job that ran; by default its check of the results failed."""
    check = "shard" if name.startswith("test (") else "part"
    broken = failed_steps or (f"Require every {check} to have succeeded",)
    result = job(6, name, "failure", ran=True)
    result["steps"] = [
        {"name": "Set up job", "conclusion": "success"},
        *({"name": step, "conclusion": "failure"} for step in broken),
        {"name": "Upload coverage", "conclusion": "skipped"},
    ]
    return result


@pytest.mark.parametrize(
    ("part", "collector"),
    [
        ("unit (3.12, 5/8)", "test (3.12)"),
        ("end-to-end journeys part (2/3) / Python 3.12", "end-to-end journeys / Python 3.12"),
    ],
)
def test_a_collecting_job_does_not_stop_the_retry_of_its_part(part, collector):
    result = decide(parts_and_collector(part, collector))
    assert result["verdict"] == "retry"
    assert part in result["message"] and collector not in result["message"]


@pytest.mark.parametrize(
    ("part", "collector"),
    [
        ("unit (3.10, 1/4)", "test (3.12)"),
        ("unit (3.12, 5/8)", "end-to-end journeys / Python 3.12"),
        ("qualify (macos-x64)", "test (3.12)"),
    ],
)
def test_a_collecting_job_of_other_parts_is_a_real_failure(part, collector):
    result = decide(parts_and_collector(part, collector))
    assert result["verdict"] == "stop"
    assert collector in result["message"]


@pytest.mark.parametrize(
    "failed_steps",
    [
        ("Download the shard results",),
        ("Require every shard to have succeeded", "Combine the coverage"),
        ("Set up job",),
    ],
)
def test_a_collecting_job_with_a_failure_of_its_own_stops_the_retry(failed_steps):
    data = parts_and_collector("unit (3.12, 5/8)", "test (3.12)")
    data["jobs"][1] = collecting_job("test (3.12)", *failed_steps)
    result = decide(data)
    assert result["verdict"] == "stop"
    assert "test (3.12)" in result["message"]


@pytest.mark.parametrize(
    ("job_end", "step_end"),
    [
        ("cancelled", "cancelled"),
        ("cancelled", "failure"),
        ("timed_out", "failure"),
        ("timed_out", "timed_out"),
        ("failure", "cancelled"),
        ("failure", "timed_out"),
        ("failure", None),
    ],
)
def test_a_collecting_job_that_was_cancelled_or_timed_out_stops_the_retry(job_end, step_end):
    data = parts_and_collector("unit (3.12, 5/8)", "test (3.12)")
    data["jobs"][1]["conclusion"] = job_end
    data["jobs"][1]["steps"][1]["conclusion"] = step_end
    result = decide(data)
    assert result["verdict"] == "stop"
    assert "test (3.12)" in result["message"]


def test_a_part_that_failed_on_a_machine_stops_the_retry():
    data = parts_and_collector("unit (3.12, 5/8)", "test (3.12)", part_ran=True)
    assert decide(data)["verdict"] == "stop"


def test_a_collecting_job_that_failed_alone_is_a_real_failure():
    data = facts()
    data["jobs"] = [collecting_job("end-to-end journeys / Python 3.12")]
    assert decide(data)["verdict"] == "stop"


def test_the_collecting_jobs_and_their_parts_are_named_as_in_ci():
    workflow = (SCRIPT.parents[1] / "workflows" / "ci.yml").read_text(encoding="utf-8")
    for line in (
        "name: unit (${{ matrix.python-version }}, ${{ matrix.shard }}/${{ matrix.count }})",
        "name: test (${{ matrix.python-version }})",
        "name: end-to-end journeys part (${{ matrix.shard }}/${{ matrix.count }}) / Python 3.12",
        "name: end-to-end journeys / Python 3.12",
    ):
        assert f"    {line}\n" in workflow
    for _, check in policy.COLLECTORS.values():
        assert f"      - name: {check}\n" in workflow
