"""Contract tests for the workflow that retries jobs no hosted runner took.

Static checks pin its triggers, permissions and checkout; its step also runs
here under bash against a stand-in for ``gh``.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[2]
_WORKFLOWS = _REPO_ROOT / ".github" / "workflows"
_WORKFLOW_PATH = _WORKFLOWS / "retry-without-machine.yml"
_SHA = "a" * 40

_FAKE_GH = """\
#!{python}
import json, os, sys
from pathlib import Path

root = Path(os.environ["FAKE_GH"])
path = sys.argv[2]
with (root / "calls").open("a") as calls:
    calls.write(" ".join(sys.argv[2:]) + "\\n")
if "--method" in sys.argv:
    sys.exit(0)
answers = json.loads((root / "answers.json").read_text())
for key, answer in answers.items():
    if path.split("?")[0] == "repos/zb-ss/servonaut/" + key:
        print(json.dumps(answer))
        sys.exit(0)
sys.exit("unexpected request: " + path)
"""


@pytest.fixture(scope="module")
def workflow() -> str:
    return _WORKFLOW_PATH.read_text(encoding="utf-8")


def _block(text: str, header: str) -> list[str]:
    """The stripped, non-comment lines indented under ``header``."""
    lines = text.split(f"\n{header}\n", 1)[1].splitlines()
    indent = len(header) - len(header.lstrip())
    found = []
    for line in lines:
        if line.strip() and len(line) - len(line.lstrip()) <= indent:
            break
        if line.strip() and not line.strip().startswith("#"):
            found.append(line.strip())
    return found


def _env(workflow: str) -> dict[str, str]:
    return dict(
        (name, value.strip('"'))
        for name, value in (line.split(": ", 1) for line in _block(workflow, "env:"))
    )


def _script(workflow: str) -> str:
    return textwrap.dedent(workflow.split("        run: |\n", 1)[1])


def test_the_triggers_are_every_workflow_with_a_hosted_mac(workflow):
    with_mac = []
    for path in _WORKFLOWS.glob("*.yml"):
        text = path.read_text(encoding="utf-8")
        if re.search(r"^\s*(?:- )?(?:runs-on|runner|os):.*\bmacos-", text, re.M):
            with_mac.append(re.search(r"^name: (.+)$", text, re.M).group(1))
    listed = [line.removeprefix("- ") for line in _block(workflow, "    workflows:")]
    assert sorted(listed) == sorted(with_mac)
    assert _block(workflow, "on:")[0] == "workflow_run:"
    assert _block(workflow, "on:")[-1] == "types: [completed]"
    assert re.findall(r"^  (\w+):$", workflow.split("\nenv:\n")[0], re.M) == [
        "workflow_run"
    ]


def test_it_has_only_the_rights_it_needs(workflow):
    assert _block(workflow, "permissions:") == ["contents: read"]
    assert _block(workflow, "    permissions:") == [
        "actions: write",
        "checks: read",
        "contents: read",
    ]
    assert workflow.count("permissions:") == 2


def test_it_runs_only_the_default_branch_and_only_for_this_repository(workflow):
    assert "head_repository.full_name == github.repository" in workflow
    assert "github.repository == 'zb-ss/servonaut' &&" in workflow
    uses = re.findall(r"uses: (\S+)", workflow)
    assert len(uses) == 1
    assert re.fullmatch(r"actions/checkout@[0-9a-f]{40}", uses[0])
    assert "ref: ${{ github.event.repository.default_branch }}\n" in workflow
    assert "persist-credentials: false\n" in workflow
    assert "${{" not in _script(workflow)


def test_the_limits_stand_at_the_top(workflow):
    assert _env(workflow) == {
        "RELEASE_ATTEMPT_LIMIT": "6",
        "OTHER_ATTEMPT_LIMIT": "3",
        "WAIT_SECONDS": "600",
    }
    timeout = int(re.search(r"timeout-minutes: (\d+)", workflow).group(1))
    assert int(_env(workflow)["WAIT_SECONDS"]) < timeout * 60


needs_bash_tools = pytest.mark.skipif(
    sys.platform == "win32" or not all(map(shutil.which, ("bash", "jq"))),
    reason="Runs the Linux runner script under bash with jq",
)


def _answers(attempt: int = 1, tag: str = "v1.2.3") -> dict:
    job = {"runner_name": "", "steps": [], "conclusion": "cancelled"}
    return {
        "actions/runs/7": {
            "id": 7,
            "name": "Desktop preview macOS",
            "event": "release",
            "status": "completed",
            "conclusion": "failure",
            "run_attempt": attempt,
            "run_number": 2,
            "head_branch": tag,
            "head_sha": _SHA,
            "workflow_id": 9,
            "head_repository": {"full_name": "zb-ss/servonaut"},
        },
        f"actions/runs/7/attempts/{attempt}/jobs": {
            "jobs": [{**job, "id": 3, "name": "qualify (macos-x64)"}]
        },
        "check-runs/3/annotations": [
            {"message": "The job was not acquired by Runner of type hosted."}
        ],
        f"git/matching-refs/heads/{tag}": [],
        f"git/matching-refs/tags/{tag}": [{"ref": f"refs/tags/{tag}"}],
        f"commits/refs/tags/{tag}": {"sha": _SHA},
        "actions/workflows/9/runs": {"workflow_runs": []},
    }


def _run(workflow: str, tmp_path: Path, answers: dict, attempt: int = 1):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake = bin_dir / "gh"
    fake.write_text(_FAKE_GH.format(python=sys.executable), encoding="utf-8")
    fake.chmod(0o755)
    (tmp_path / "answers.json").write_text(json.dumps(answers), encoding="utf-8")
    result = subprocess.run(
        ["bash", "-c", _script(workflow)],
        cwd=_REPO_ROOT,
        text=True,
        capture_output=True,
        check=False,
        env={
            **_env(workflow),
            "WAIT_SECONDS": "0",
            "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
            "FAKE_GH": str(tmp_path),
            "GITHUB_REPOSITORY": "zb-ss/servonaut",
            "GITHUB_STEP_SUMMARY": str(tmp_path / "summary"),
            "RUNNER_TEMP": str(tmp_path),
            "RUN_ID": "7",
            "RUN_ATTEMPT": str(attempt),
        },
    )
    calls = (tmp_path / "calls").read_text(encoding="utf-8").splitlines()
    return result, [call for call in calls if "--method" in call], calls


@needs_bash_tools
def test_the_step_starts_the_failed_jobs_after_looking_twice(workflow, tmp_path):
    result, posts, calls = _run(workflow, tmp_path, _answers())
    assert result.returncode == 0, result.stderr
    assert posts == ["repos/zb-ss/servonaut/actions/runs/7/rerun-failed-jobs --method POST"]
    assert calls.count("repos/zb-ss/servonaut/actions/runs/7") == 2
    assert "::notice::GitHub had no machine" in result.stdout


@needs_bash_tools
def test_the_step_fails_at_the_limit_of_a_release(workflow, tmp_path):
    result, posts, _ = _run(workflow, tmp_path, _answers(attempt=6), attempt=6)
    assert result.returncode == 1, result.stderr
    assert not posts
    assert "::error::Release v1.2.3 is missing the macOS desktop preview" in result.stdout


@needs_bash_tools
def test_the_step_does_nothing_for_a_moved_tag(workflow, tmp_path):
    answers = _answers()
    answers["commits/refs/tags/v1.2.3"] = {"sha": "b" * 40}
    result, posts, _ = _run(workflow, tmp_path, answers)
    assert result.returncode == 0, result.stderr
    assert not posts
    assert "has moved on" in result.stdout


@needs_bash_tools
def test_a_failed_request_fails_the_step_instead_of_looking_like_nothing(
    workflow, tmp_path
):
    answers = _answers()
    del answers["commits/refs/tags/v1.2.3"]
    result, posts, _ = _run(workflow, tmp_path, answers)
    assert result.returncode != 0
    assert not posts
