"""Decide whether a finished workflow run should start its failed jobs again.

A hosted runner can be unavailable long enough for GitHub to cancel a job that
never started. This script reads what the API said about one run, as one JSON
document on stdin, and prints a verdict as JSON. It makes no requests.

The document holds:

``repository``   this repository, ``owner/name``
``run``          the run, as ``GET /actions/runs/{id}`` returns it
``jobs``         the jobs of the judged attempt
``annotations``  check-run annotations by job id, for jobs that never started
``tips``         ``branch`` and ``tag``: the commit each ref of the run's name
                 points to now, or null
``runs``         runs of the same workflow for the same commit

The verdict is ``retry``, ``stop`` (nothing to do) or ``give_up`` (the attempt
limit is reached; the level says whether that fails the workflow).
"""

import argparse
import json
import sys
from typing import Any

# The annotation GitHub puts on a job no hosted runner took.
NOT_ACQUIRED = "was not acquired by Runner of type hosted"
# Jobs that need no look: they did their work or were never meant to run.
FINE = ("success", "skipped", "neutral")
# Jobs that add up the results of the parts before them, by name, with how the
# names of their parts begin and the step that checks the results. A part that
# got no machine reports nothing, so that step fails along with it.
COLLECTORS = {
    **{
        f"test ({python})": (f"unit ({python}, ", "Require every shard to have succeeded")
        for python in ("3.10", "3.12", "3.13")
    },
    "end-to-end journeys / Python 3.12": (
        "end-to-end journeys part (",
        "Require every part to have succeeded",
    ),
}
# What a release lacks when a workflow that attaches files to it gives up.
PACKAGES = {
    "Desktop preview macOS": "the macOS desktop preview (both disk images)",
}


def never_got_a_machine(job: dict[str, Any], annotations: list[dict[str, Any]]) -> bool:
    return (
        job.get("conclusion") in ("failure", "cancelled")
        and not job.get("runner_name")
        and not job.get("steps")
        and any(NOT_ACQUIRED in (note.get("message") or "") for note in annotations)
    )


def without_collectors(
    failed: list[dict[str, Any]], annotations: dict[str, list[dict[str, Any]]]
) -> list[dict[str, Any]]:
    """The failed jobs to judge: all but collectors of a part without a machine.

    Starting that part again also runs what collects it. A collecting job is
    left out only when one of its own parts got no machine, it failed, and the
    check of the results is the one step of it that did not pass, by failing.
    A cancellation, a timeout or anything else is its own matter.
    """
    lost = [
        job["name"]
        for job in failed
        if never_got_a_machine(job, annotations.get(str(job["id"]), []))
    ]

    def follows_a_lost_part(job: dict[str, Any]) -> bool:
        if job["name"] not in COLLECTORS or job.get("conclusion") != "failure":
            return False
        parts, check = COLLECTORS[job["name"]]
        broken = [
            (step.get("name"), step.get("conclusion"))
            for step in job.get("steps") or []
            if step.get("conclusion") not in FINE
        ]
        return broken == [(check, "failure")] and any(
            name.startswith(parts) for name in lost
        )

    return [job for job in failed if not follows_a_lost_part(job)]


def superseded(run: dict[str, Any], others: list[dict[str, Any]]) -> bool:
    """A later run of the workflow holds the same branch or tag.

    Pull request runs use the merge ref and every other event the branch or
    tag itself, so the two never share a concurrency group.
    """
    pull_request = run.get("event") == "pull_request"
    return any(
        other.get("run_number", 0) > run.get("run_number", 0)
        and other.get("head_branch") == run.get("head_branch")
        and (other.get("event") == "pull_request") == pull_request
        for other in others
    )


def verdict(action: str, message: str, level: str = "notice") -> dict[str, str]:
    return {"verdict": action, "level": level, "message": message}


def decide(
    facts: dict[str, Any], *, attempt: int, release_limit: int, other_limit: int
) -> dict[str, str]:
    run = facts["run"]
    repository = facts["repository"]
    if (run.get("head_repository") or {}).get("full_name") != repository:
        return verdict("stop", "The run is for another repository's code.")
    if run.get("run_attempt") != attempt or run.get("status") != "completed":
        return verdict("stop", "The run has been started again already.")
    if run.get("conclusion") == "success":
        return verdict("stop", "The run succeeded.")

    failed = [job for job in facts["jobs"] if job.get("conclusion") not in FINE]
    if not failed:
        return verdict("stop", "No job of the run failed or was cancelled.")
    annotations = facts["annotations"]
    failed = without_collectors(failed, annotations)
    for job in failed:
        if not never_got_a_machine(job, annotations.get(str(job["id"]), [])):
            return verdict(
                "stop",
                f"{job['name']} did not fail for want of a machine, so nothing is "
                "started again.",
            )

    ref = run.get("head_branch") or ""
    tips = facts["tips"]
    event = run.get("event")
    on_tag = event == "release" or (
        event == "workflow_dispatch" and tips.get("tag") == run.get("head_sha")
    )
    if tips.get("tag" if on_tag else "branch") != run.get("head_sha"):
        return verdict("stop", f"{ref} has moved on or is gone since this run.")
    if superseded(run, facts["runs"]):
        return verdict("stop", f"A newer run of this workflow exists for {ref}.")

    names = ", ".join(job["name"] for job in failed)
    limit = release_limit if on_tag else other_limit
    if attempt < limit:
        return verdict(
            "retry",
            f"GitHub had no machine for {names}: starting attempt {attempt + 1} "
            f"of {limit}.",
        )
    if not on_tag:
        return verdict(
            "give_up",
            f"GitHub had no machine for {names} in {attempt} attempts; start the "
            "failed jobs again by hand if the result is still needed.",
        )
    package = PACKAGES.get(run.get("name"), f"the files of {run.get('name')}")
    return verdict(
        "give_up",
        f"Release {ref} is missing {package} because GitHub had no machine for "
        f"{names} in {attempt} attempts, so start the failed jobs again by hand: "
        f"gh run rerun {run['id']} --failed --repo {repository}",
        "error",
    )


def command_text(text: str) -> str:
    """Make text safe as the message of a workflow command."""
    printable = "".join(char if char.isprintable() else " " for char in text)
    return printable.replace("%", "%25")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--attempt", type=int, required=True)
    parser.add_argument("--release-limit", type=int, required=True)
    parser.add_argument("--other-limit", type=int, required=True)
    args = parser.parse_args(argv)
    result = decide(
        json.load(sys.stdin),
        attempt=args.attempt,
        release_limit=args.release_limit,
        other_limit=args.other_limit,
    )
    result["message"] = command_text(result["message"])
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
