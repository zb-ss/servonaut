"""Security contracts for the GitHub Actions workflows.

The workflows are parsed with a small line-based reader instead of a YAML
library, so these checks carry no extra test dependency. Every workflow uses
two-space job keys and six-space step items, which the reader relies on.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
GITHUB = ROOT / ".github"
WORKFLOWS = GITHUB / "workflows"
ALL_WORKFLOWS = sorted(WORKFLOWS.glob("*.yml"))
# Workflows whose third-party actions are pinned to commit SHAs here. The
# packaging workflows and the local composite action carry their own pins.
SHA_PINNED_WORKFLOWS = (
    "ci.yml",
    "connector-kit-release.yml",
    "desktop-probe.yml",
    "leak-guard.yml",
    "publish.yml",
    "release-candidate.yml",
    "release-install-scripts.yml",
    "release-mirror.yml",
    "release.yml",
    "unit-suite.yml",
    "waiting-for-author.yml",
)

_PINNED_USES = re.compile(
    r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40} # v[0-9]+(\.[0-9]+)*$"
)
_DEFAULT_PYTHON_PIP_INSTALL = re.compile(
    r"^\s*(?:run:\s*)?(?:python3?\s+-m\s+pip|pip3?)\s+(?:\S+\s+)*?install\b",
    re.MULTILINE,
)


def _top_level_block(source: str, key: str) -> list[str] | None:
    """The entries of a top-level mapping key, or its inline value as one entry."""
    lines = source.splitlines()
    starts = [index for index, line in enumerate(lines) if line.startswith(f"{key}:")]
    if not starts:
        return None
    start = starts[0]
    inline = lines[start].split(":", 1)[1].strip()
    if inline:
        return [f"all: {inline}"]
    block = []
    for line in lines[start + 1 :]:
        if line and not line.startswith(" "):
            break
        if line.strip() and not line.lstrip().startswith("#"):
            block.append(line.strip())
    return block


def _jobs(source: str) -> dict[str, str]:
    body = source.split("\njobs:\n", 1)[1]
    sections = re.split(r"^  ([A-Za-z0-9_-]+):[ \t]*\n", body, flags=re.MULTILINE)
    return dict(zip(sections[1::2], sections[2::2], strict=True))


def _steps(job: str) -> list[str]:
    if "    steps:\n" not in job:
        return []
    body = job.split("    steps:\n", 1)[1]
    return re.split(r"^      - ", body, flags=re.MULTILINE)[1:]


def _uses(text: str) -> list[str]:
    return [
        match.strip()
        for match in re.findall(r"^\s*(?:- )?uses: (.+)$", text, flags=re.MULTILINE)
    ]


JOBS = [
    (path.name, name, job)
    for path in ALL_WORKFLOWS
    for name, job in _jobs(path.read_text(encoding="utf-8")).items()
]
JOB_IDS = [f"{workflow}:{name}" for workflow, name, _ in JOBS]


@pytest.mark.parametrize("path", ALL_WORKFLOWS, ids=lambda path: path.name)
def test_every_workflow_declares_read_only_top_level_permissions(path: Path) -> None:
    block = _top_level_block(path.read_text(encoding="utf-8"), "permissions")
    assert block, f"{path.name} must declare top-level permissions"
    for entry in block:
        scope, _, level = entry.partition(":")
        assert level.strip() in {"read", "none", "read-all", "{}"}, (
            f"{path.name} grants {scope} {level.strip()} to every job; "
            "grant writes per job instead"
        )


@pytest.mark.parametrize("workflow,job_name,job", JOBS, ids=JOB_IDS)
def test_every_checkout_drops_its_credentials(
    workflow: str, job_name: str, job: str
) -> None:
    """No token is left in .git/config for later steps or actions to read."""
    for step in _steps(job):
        if "actions/checkout@" in step:
            assert "persist-credentials: false" in step, (workflow, job_name)


def test_only_the_release_jobs_push_with_a_per_command_token() -> None:
    pushing = [
        (workflow, name)
        for workflow, name, job in JOBS
        if "git push" in job or "release-push.sh" in job
    ]
    assert pushing == [("release.yml", "candidate"), ("release.yml", "promote")]
    for _, name in pushing:
        job = _jobs((WORKFLOWS / "release.yml").read_text(encoding="utf-8"))[name]
        assert "git push" not in job
        assert 'bash "$RUNNER_TEMP/release-push.sh"' in job


@pytest.mark.parametrize("workflow", SHA_PINNED_WORKFLOWS)
def test_actions_are_pinned_to_commit_shas(workflow: str) -> None:
    uses = _uses((WORKFLOWS / workflow).read_text(encoding="utf-8"))
    assert uses
    for reference in uses:
        if reference.startswith("./"):
            continue
        assert _PINNED_USES.fullmatch(reference), f"{workflow}: {reference}"


def test_only_issues_waiting_for_their_author_are_closed() -> None:
    jobs = _jobs((WORKFLOWS / "waiting-for-author.yml").read_text(encoding="utf-8"))
    assert set(jobs) == {"close-unanswered", "author-replied"}
    sweep = jobs["close-unanswered"]
    assert "only-labels: waiting-for-author" in sweep
    assert "days-before-pr-stale: -1" in sweep and "days-before-pr-close: -1" in sweep
    assert "days-before-stale:" not in sweep and "days-before-close:" not in sweep
    # A manual run only logs what it would do unless asked otherwise.
    assert "debug-only: ${{ github.event_name == 'workflow_dispatch' && inputs.dry_run }}" in sweep
    reply = jobs["author-replied"]
    assert "github.event.comment.user.login == github.event.issue.user.login" in reply
    assert "!github.event.issue.pull_request" in reply
    assert "permissions:\n      issues: write\n" in reply
    # Anyone can comment, so event values reach the shell only through env.
    for step in _steps(reply):
        script = step.split("run:", 1)[1] if "run:" in step else ""
        assert "${{" not in script, step


def test_nothing_downloads_a_moving_latest_release() -> None:
    sources = [*ALL_WORKFLOWS, *GITHUB.glob("actions/*/action.yml")]
    for path in sources:
        assert "releases/latest" not in path.read_text(encoding="utf-8"), path.name


@pytest.mark.parametrize("workflow,job_name,job", JOBS, ids=JOB_IDS)
def test_pip_installs_run_after_setup_python(
    workflow: str, job_name: str, job: str
) -> None:
    """The runner's system Python is externally managed; pip needs setup-python."""
    has_setup_python = False
    for step in _steps(job):
        if "actions/setup-python@" in step:
            has_setup_python = True
        if _DEFAULT_PYTHON_PIP_INSTALL.search(step):
            assert has_setup_python, (workflow, job_name)


def test_dependabot_updates_every_pinned_action() -> None:
    source = (GITHUB / "dependabot.yml").read_text(encoding="utf-8")
    assert "package-ecosystem: github-actions" in source
    assert '- "/"' in source
    for action in GITHUB.glob("actions/*/action.yml"):
        assert f'- "/.github/actions/{action.parent.name}"' in source



def test_dependabot_pull_requests_skip_release_notes() -> None:
    source = (GITHUB / "dependabot.yml").read_text(encoding="utf-8")
    assert "      - skip-changelog\n" in source


def _run_leak_guard(
    tmp_path: Path,
    commit_message: str,
    *,
    text: str = "head\n",
    before: str = "",
    **extra_env: str,
) -> subprocess.CompletedProcess:
    """Run the scan over one commit; *before* is shell code that runs first in its process."""
    repo = tmp_path / "repo"
    repo.mkdir()
    git = ["git", "-C", str(repo), "-c", "user.name=ci", "-c", "user.email=ci@example.com"]
    subprocess.run([*git, "init", "-q"], check=True)
    (repo / "notes.txt").write_text("base\n", encoding="utf-8")
    subprocess.run([*git, "add", "notes.txt"], check=True)
    subprocess.run([*git, "commit", "-q", "-m", "base"], check=True)
    base = subprocess.run(
        [*git, "rev-parse", "HEAD"], check=True, capture_output=True, text=True
    ).stdout.strip()
    (repo / "notes.txt").write_text(text, encoding="utf-8")
    subprocess.run([*git, "commit", "-q", "-am", commit_message], check=True)
    env = {
        **os.environ,
        "BASE_SHA": base,
        "HEAD_SHA": "HEAD",
        "ALLOWLIST_FILE": str(GITHUB / "leak-allowlist.txt"),
        **extra_env,
    }
    return subprocess.run(
        ["bash", "-c", f'{before}\nexec bash "$0"', str(GITHUB / "scripts" / "leak-scan.sh")],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
    )


@pytest.mark.skipif(shutil.which("git") is None, reason="git is required")
def test_leak_guard_accepts_the_dependabot_sign_off(tmp_path: Path) -> None:
    result = _run_leak_guard(
        tmp_path,
        "build(deps): bump actions\n\nSigned-off-by: dependabot[bot] <support@github.com>\n",  # leak-guard:allow
    )
    assert result.returncode == 0, result.stdout


@pytest.mark.skipif(shutil.which("git") is None, reason="git is required")
def test_leak_guard_still_flags_other_addresses_in_commits(tmp_path: Path) -> None:
    address = "someone@mail.invalid"  # leak-guard:allow (deliberate fixture)
    result = _run_leak_guard(tmp_path, f"fix: note\n\nContact: {address}\n")
    assert result.returncode != 0
    assert "email shape matched" in result.stdout
    assert address not in result.stdout


@pytest.mark.skipif(shutil.which("git") is None, reason="git is required")
def test_leak_guard_accepts_a_github_noreply_sign_off(tmp_path: Path) -> None:
    result = _run_leak_guard(
        tmp_path,
        "fix: note\n\nSigned-off-by: Example Dev <12345+example-dev@users.noreply.github.com>\n",  # leak-guard:allow
    )
    assert result.returncode == 0, result.stdout


@pytest.mark.skipif(shutil.which("git") is None, reason="git is required")
def test_leak_guard_flags_a_domain_that_only_starts_like_github_noreply(tmp_path: Path) -> None:
    address = "someone@users.noreply.github.com.mail.invalid"  # leak-guard:allow (deliberate fixture)
    result = _run_leak_guard(tmp_path, f"fix: note\n\nContact: {address}\n")
    assert result.returncode != 0
    assert "email shape matched" in result.stdout
    assert address not in result.stdout


# Every write to a file fails, as on a full disk.
_NO_SPACE = "trap '' XFSZ; ulimit -f 0"
_LEAKING = "head\nask someone@mail.invalid\n"  # leak-guard:allow (deliberate fixture)


@pytest.mark.skipif(shutil.which("git") is None, reason="git is required")
def test_leak_guard_flags_an_address_in_the_changed_text(tmp_path: Path) -> None:
    result = _run_leak_guard(tmp_path, "fix: note\n", text=_LEAKING)
    assert result.returncode != 0 and "[notes.txt] email shape matched" in result.stdout


def _shape_names() -> list[str]:
    source = (GITHUB / "scripts" / "leak-scan.sh").read_text(encoding="utf-8")
    block = source.split("SHAPE_PATTERNS=(\n", 1)[1].split("\n)\n", 1)[0]
    return re.findall(r'^  "([a-z-]+)\|', block, re.MULTILINE)


_SHAPE_SAMPLES = {
    "email": "someone@mail.invalid",  # leak-guard:allow (deliberate fixture)
    "aws-access-key": "AKIA" + "Q" * 16,
    "private-key": "-----BEGIN " + "OPENSSH PRIVATE KEY-----",
    "aws-arn-account-id": "arn:aws:iam::" + "1" * 12 + ":role/x",
    "home-path": "/home/" + "someone/notes",
    "uuid": "-".join(["0123abcd", "0123", "4123", "8123", "0123456789ab"]),
}


@pytest.mark.skipif(shutil.which("git") is None, reason="git is required")
@pytest.mark.parametrize("name", _shape_names())
def test_leak_guard_finds_every_shape_it_lists(tmp_path: Path, name: str) -> None:
    sample = _SHAPE_SAMPLES[name]
    result = _run_leak_guard(tmp_path, "fix: note\n", text=f"see {sample}\n")
    assert result.returncode != 0
    assert f"[notes.txt] {name} shape matched" in result.stdout
    assert sample not in result.stdout and "could not be scanned" not in result.stdout


@pytest.mark.skipif(shutil.which("git") is None, reason="git is required")
def test_leak_guard_does_not_pass_what_it_could_not_write_down(tmp_path: Path) -> None:
    result = _run_leak_guard(tmp_path, "fix: note\n", text=_LEAKING, before=_NO_SPACE)
    assert result.returncode != 0
    assert "[notes.txt] could not be scanned (failing closed)" in result.stdout
    assert "no internal markers" not in result.stdout


@pytest.mark.skipif(shutil.which("git") is None, reason="git is required")
def test_leak_guard_needs_a_folder_for_its_working_files(tmp_path: Path) -> None:
    result = _run_leak_guard(tmp_path, "fix: note\n", TMPDIR=str(tmp_path / "missing"))
    assert result.returncode != 0
    assert "no folder for the working files (failing closed)" in result.stdout


@pytest.mark.skipif(shutil.which("git") is None, reason="git is required")
def test_leak_guard_does_not_pass_when_a_search_fails(tmp_path: Path) -> None:
    tools = tmp_path / "tools"
    tools.mkdir()
    real = shutil.which("grep")
    (tools / "grep").write_text(
        f'#!/bin/sh\ncase "$1" in -oiP) exit 2 ;; esac\nexec {real} "$@"\n', encoding="utf-8")
    (tools / "grep").chmod(0o755)
    result = _run_leak_guard(
        tmp_path, "fix: note\n", text=_LEAKING, PATH=f"{tools}{os.pathsep}{os.environ['PATH']}")
    assert result.returncode != 0
    assert "[notes.txt] could not be scanned (failing closed): the search for email failed" in result.stdout


@pytest.mark.skipif(shutil.which("git") is None, reason="git is required")
def test_leak_guard_compares_the_confidential_terms_or_fails(tmp_path: Path) -> None:
    clean = _run_leak_guard(tmp_path, "fix: note\n", EXTRA_DENYLIST="northwind\n# note\n")
    assert clean.returncode == 0, clean.stdout
    (tmp_path / "named").mkdir()
    named = _run_leak_guard(
        tmp_path / "named", "fix: note\n", text="for Northwind\n", EXTRA_DENYLIST="northwind")
    assert named.returncode != 0 and "[denylist] a confidential term matched" in named.stdout
    assert "northwind" not in named.stdout.lower()
    (tmp_path / "full").mkdir()
    full = _run_leak_guard(
        tmp_path / "full", "fix: note\n", EXTRA_DENYLIST="northwind", before=_NO_SPACE)
    assert full.returncode != 0 and "[denylist] could not be scanned (failing closed)" in full.stdout


def _mcp_publisher_script() -> str:
    source = (WORKFLOWS / "publish.yml").read_text(encoding="utf-8")
    step = next(
        step
        for step in _steps(_jobs(source)["mcp-registry"])
        if step.startswith("name: Install mcp-publisher")
    )
    return textwrap.dedent(step.split("        run: |\n", 1)[1])


def _workflow_jobs(name: str) -> dict[str, str]:
    return _jobs((WORKFLOWS / name).read_text(encoding="utf-8"))


def _release_suite() -> str:
    return _workflow_jobs("unit-suite.yml")["unit"]


def _condition(job: str) -> str:
    """A job's `if`, folded to one line."""
    match = re.search(r"^    if: (>-\n((?:      .*\n)+)|.*\n)", job, re.MULTILINE)
    assert match, job
    return " ".join((match.group(2) or match.group(1)).split())


def test_release_suite_parts_are_complete() -> None:
    assert set(_workflow_jobs("unit-suite.yml")) == {"unit"}
    job = _release_suite()
    matrix = re.search(r"^      matrix:\n((?:        .*\n)+)", job, re.MULTILINE)
    assert matrix
    entries = [line.strip() for line in matrix.group(1).splitlines()]
    (parts,) = [line for line in entries if not line.startswith("#")]
    listed = re.fullmatch(r"shard: \[([0-9, ]+)\]", parts)
    assert listed, "the parts are the only matrix dimension"
    shards = [int(value) for value in listed.group(1).split(",")]
    assert len(shards) > 1 and shards == list(range(1, len(shards) + 1))
    # N is the number of jobs, so it can't disagree with the list.
    assert "SERVONAUT_TEST_SHARD: ${{ matrix.shard }}/${{ strategy.job-total }}\n" in job


def test_release_suite_runs_everything_and_cannot_pass_by_skipping() -> None:
    job = _release_suite()
    assert "      fail-fast: false\n" in job
    assert re.search(r"^    timeout-minutes: [0-9]+\n", job, re.MULTILINE)
    assert not re.search(r"^    if:", job, re.MULTILINE)
    assert "continue-on-error" not in job
    assert 'SERVONAUT_TEST_ALL_THEMES: "1"' in job
    (run,) = [step for step in _steps(job) if step.startswith("name: Run tests")]
    assert "if:" not in run
    (command,) = re.findall(r"^\s*run: (python -m pytest.*)$", run, re.MULTILINE)
    assert " -n auto " in command and " -p tests._ci_shard " in command
    # Nothing is left out of the release run, the screenshot tests included.
    assert "--ignore" not in command and "--deselect" not in command
    assert " -k " not in command and " -m " not in command.removeprefix("python -m")
    install = 'pip install -e ".[test,hetzner,ovh,mcp,gcp,azure]"'
    assert install in job
    assert install in _workflow_jobs("ci.yml")["unit"]


def test_release_suite_holds_no_secret_and_only_reads() -> None:
    source = (WORKFLOWS / "unit-suite.yml").read_text(encoding="utf-8")
    assert "secrets" not in source and "github.token" not in source
    assert _top_level_block(source, "permissions") == ["contents: read"]
    assert not re.search(r"^    permissions:", _release_suite(), re.MULTILINE)
    for workflow, name in (("publish.yml", "test"), ("release.yml", "suite")):
        caller = _workflow_jobs(workflow)[name]
        assert "    uses: ./.github/workflows/unit-suite.yml\n" in caller
        assert "    permissions:\n      contents: read\n" in caller
        assert "secrets" not in caller


def test_publishing_needs_every_part_of_the_suite() -> None:
    jobs = _workflow_jobs("publish.yml")
    assert "      revision: ${{ needs.eligibility.outputs.revision }}\n" in jobs["test"]
    assert "version:" not in jobs["test"]
    assert "    needs: [eligibility, cadence, test]\n" in jobs["publish"]
    assert "    needs: [eligibility, publish]\n" in jobs["mcp-registry"]
    # Without a status function a job runs only when all it needs succeeded.
    for name, job in jobs.items():
        if re.search(r"^    if:", job, re.MULTILINE):
            assert not re.search(r"always\(|failure\(|cancelled\(|!", _condition(job)), name
        assert "continue-on-error" not in job, name


def test_release_suite_tests_what_the_candidate_is_cut_from() -> None:
    jobs = _workflow_jobs("release.yml")
    suite, candidate = jobs["suite"], jobs["candidate"]
    assert "    needs: plan\n" in suite
    assert "      revision: ${{ needs.plan.outputs.base }}\n" in suite
    assert "      version: ${{ needs.plan.outputs.tag }}\n" in suite
    # The cut uses the same plan outputs, never the branch as it is by then.
    assert "      BASE: ${{ needs.plan.outputs.base }}\n" in candidate
    assert "      TAG: ${{ needs.plan.outputs.tag }}\n" in candidate
    (cut,) = [s for s in _steps(candidate) if s.startswith("name: Cut the candidate")]
    assert 'git switch --detach "$BASE"' in cut
    assert 'v="${TAG#v}"' in cut and 'set-version "$v"' in cut
    assert "    needs: [plan, suite]\n" in candidate
    # The final stage does not wait for this suite.
    for name in ("approval", "promote"):
        assert "suite" not in re.search(r"^    needs: .*$", jobs[name], re.MULTILINE).group()


def _runs(job: str, **values: str) -> bool:
    """Whether a job's `if` holds, for the few operators these conditions use."""
    expression = _condition(job)
    for name, value in values.items():
        expression = expression.replace("needs." + name.replace("__", "."), repr(value))
    assert "needs." not in expression and "!" not in expression.replace("!=", "")
    return eval(expression.replace("&&", " and ").replace("||", " or "))  # noqa: S307


@pytest.mark.parametrize("dry_run", ["false", "true"])
@pytest.mark.parametrize("stage", ["candidate", "final"])
@pytest.mark.parametrize("action", ["new", "next", "release", "none", "promote", ""])
def test_release_suite_runs_whenever_a_candidate_is_planned(
    stage: str, action: str, dry_run: str
) -> None:
    jobs = _workflow_jobs("release.yml")
    plan = {
        "plan__outputs__stage": stage,
        "plan__outputs__action": action,
        "plan__outputs__dry_run": dry_run,
    }
    planned = stage == "candidate" and action in ("new", "next", "release")
    condition = _condition(jobs["suite"])
    assert "dry_run" not in condition
    assert _runs(jobs["suite"], **plan) is planned
    for result in ("success", "failure", "cancelled", "skipped"):
        cut = _runs(jobs["candidate"], suite__result=result, **plan)
        assert cut is (planned and dry_run == "false" and result == "success")


def test_mcp_publisher_is_pinned_to_a_release_and_checksum() -> None:
    source = (WORKFLOWS / "publish.yml").read_text(encoding="utf-8")
    assert re.search(r"MCP_PUBLISHER_VERSION: v[0-9]+\.[0-9]+\.[0-9]+\n", source)
    assert re.search(r"MCP_PUBLISHER_SHA256: [0-9a-f]{64}\n", source)
    script = _mcp_publisher_script()
    assert script.index("sha256sum --check") < script.index("tar xzf")
    assert "| tar" not in script


def _run_mcp_publisher_install(
    tmp_path: Path, expected_sha256: str
) -> subprocess.CompletedProcess[str]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "curl").write_text(
        '#!/bin/sh\nwhile [ "$#" -gt 0 ] && [ "$1" != "-o" ]; do shift; done\n'
        'printf "archive" > "$2"\n',
        encoding="utf-8",
    )
    (bin_dir / "tar").write_text(
        '#!/bin/sh\ntouch "$TAR_MARKER"\n', encoding="utf-8"
    )
    (bin_dir / "uname").write_text(
        '#!/bin/sh\n[ "$1" = "-s" ] && echo Linux || echo x86_64\n', encoding="utf-8"
    )
    for stub in bin_dir.iterdir():
        stub.chmod(0o755)
    return subprocess.run(
        ["bash", "-c", _mcp_publisher_script()],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=False,
        env={
            **os.environ,
            "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
            "MCP_PUBLISHER_VERSION": "v1.0.0",
            "MCP_PUBLISHER_SHA256": expected_sha256,
            "TAR_MARKER": str(tmp_path / "extracted"),
        },
    )


needs_sha256sum = pytest.mark.skipif(
    sys.platform == "win32" or shutil.which("sha256sum") is None,
    reason="Runs the Linux runner script with POSIX shell stubs",
)


@needs_sha256sum
def test_mcp_publisher_archive_is_rejected_before_extraction(tmp_path: Path) -> None:
    result = _run_mcp_publisher_install(tmp_path, "0" * 64)
    assert result.returncode != 0
    assert not (tmp_path / "extracted").exists()


@needs_sha256sum
def test_mcp_publisher_archive_is_extracted_when_the_checksum_matches(
    tmp_path: Path,
) -> None:
    result = _run_mcp_publisher_install(
        tmp_path, hashlib.sha256(b"archive").hexdigest()
    )
    assert result.returncode == 0, result.stderr
    assert (tmp_path / "extracted").exists()


def test_ci_runs_the_desktop_suite_with_its_dependencies_required() -> None:
    job = _jobs((WORKFLOWS / "ci.yml").read_text(encoding="utf-8"))["desktop-host"]
    assert '.[test,desktop-test]"' in job
    assert 'SERVONAUT_REQUIRE_DESKTOP_TESTS: "1"' in job
    assert "pytest --tb=short -q tests/desktop" in job


def test_ci_runs_real_login_shells_in_one_job_with_pinned_ubuntu_packages() -> None:
    jobs = _jobs((WORKFLOWS / 'ci.yml').read_text(encoding='utf-8'))
    installers = [name for name, job in jobs.items() if 'name: Install pinned fish' in job]
    assert installers == ['desktop-host']
    job = jobs['desktop-host']
    assert 'runs-on: ubuntu-24.04' in job and 'matrix:' not in job
    assert "FISH_VERSION: '3.7.0-1'" in job
    assert "ZSH_DEB_VERSION: '5.9-6ubuntu2'" in job
    assert "TCSH_DEB_VERSION: '6.24.10-4build1'" in job
    install = next(step for step in _steps(job) if 'name: Install pinned fish' in step)
    assert (
        '.github/scripts/apt-install.sh --no-install-recommends'
        ' "fish=${FISH_VERSION}" "fish-common=${FISH_VERSION}"'
        ' "zsh=${ZSH_DEB_VERSION}" "zsh-common=${ZSH_DEB_VERSION}"'
        ' "tcsh=${TCSH_DEB_VERSION}"'
    ) in ' '.join(install.split())
    step = next(step for step in _steps(job) if 'name: Run shell quoting tests with fish' in step)
    assert all(f'{shell} --version' in step for shell in ('fish', 'zsh', 'tcsh'))
    # A missing shell fails the hop test instead of skipping it.
    assert 'SERVONAUT_REQUIRE_LOGIN_SHELLS: "1"' in step
    assert 'python -m pytest --tb=short -q tests/test_shell_quote.py' in step
    assert 'tests/test_ssh_host_keys.py::TestBastionHop::test_any_login_shell_runs_the_hop_as_sh_reads_it' in step
    assert job.index('name: Install pinned fish') < job.index('name: Run shell quoting tests with fish')


def test_ci_runs_native_job_object_containment_only_on_windows() -> None:
    job = _jobs((WORKFLOWS / 'ci.yml').read_text(encoding='utf-8'))['native-runtime']
    step = next(step for step in _steps(job) if 'name: Run native Windows process containment test' in step)
    assert "if: runner.os == 'Windows'" in step
    assert 'tests/desktop/test_process_tree.py::test_windows_native_job_object_reclaims_child_and_grandchild' in step


def test_ci_runs_the_connector_tests_on_every_native_runner() -> None:
    job = _jobs((WORKFLOWS / 'ci.yml').read_text(encoding='utf-8'))['native-runtime']
    assert 'os: [macos-latest, macos-15-intel, windows-latest]' in job
    assert 'timeout-minutes: 60' in job
    steps = _steps(job)
    names = [next(
        (line for line in step.splitlines() if 'name:' in line), '') for step in steps]
    step = next(step for step in steps if 'name: Run native connector tests' in step)
    assert ' '.join(step.split()).endswith(
        'run: >- python -m pytest --tb=short -q --timeout=120'
        ' tests/connectors tests/desktop/test_process_tree.py'
    )
    assert 'if:' not in step
    position = steps.index(step)
    assert 'name: Run native runtime tests' in names[position - 1]


def test_ci_runs_the_real_connector_installer_on_each_system() -> None:
    job = _jobs((WORKFLOWS / 'ci.yml').read_text(encoding='utf-8'))['real-installer']
    assert 'os: [ubuntu-latest, macos-latest, macos-15-intel, windows-latest]' in job
    assert 'timeout-minutes: 20' in job
    step = next(step for step in _steps(job) if 'name: Run the real installer' in step)
    assert 'SERVONAUT_REAL_INSTALLER: "1"' in step  # without it every test skips
    assert 'python -m pytest --tb=short -q tests/connectors/native' in step
    assert 'if:' not in job and 'continue-on-error' not in job


def test_ci_runs_the_browser_journeys_in_their_own_job() -> None:
    jobs = _jobs((WORKFLOWS / "ci.yml").read_text(encoding="utf-8"))
    # Together the two end-to-end jobs run every pull-request journey once.
    assert '-m "e2e_pr and not e2e_quarantine and not needs_browser"' in jobs["e2e-part"]
    desktop = jobs["e2e-desktop"]
    assert "playwright install --with-deps --only-shell chromium" in desktop
    assert '-m "needs_browser and e2e_pr and not e2e_quarantine"' in desktop
    assert "e2e-artifacts/" in desktop


def _e2e_parts() -> int:
    """How many parts the end-to-end journeys run in."""
    job = _jobs((WORKFLOWS / "ci.yml").read_text(encoding="utf-8"))["e2e-part"]
    listed = re.search(r"^        shard: \[([0-9, ]+)\]\n        count: \[([0-9]+)\]\n", job, re.MULTILINE)
    assert listed, job
    shards = [int(value) for value in listed.group(1).split(",")]
    count = int(listed.group(2))
    assert count > 1 and shards == list(range(1, count + 1))
    return count


def test_ci_runs_the_journeys_in_parts_that_cover_them_all() -> None:
    jobs = _jobs((WORKFLOWS / "ci.yml").read_text(encoding="utf-8"))
    job = jobs["e2e-part"]
    _e2e_parts()
    assert "fail-fast: false" in job
    assert re.search(r"^    timeout-minutes: 40\n", job, re.MULTILINE)
    assert "SERVONAUT_E2E_SHARD: ${{ matrix.shard }}/${{ matrix.count }}\n" in job
    # Without the plugin the variable does nothing and every part runs it all.
    command = " ".join(job.split())
    assert "python -m pytest e2e " in command and " -p e2e.harness.ci_shard " in command
    assert " -n auto --dist loadgroup " in command
    assert "name: e2e-failure-artifacts-${{ matrix.shard }}" in job
    # The required name belongs to the collecting job alone.
    assert "name: end-to-end journeys / Python 3.12\n" not in job


def test_ci_end_to_end_job_collects_every_part() -> None:
    jobs = _jobs((WORKFLOWS / "ci.yml").read_text(encoding="utf-8"))
    aggregate = jobs["e2e"]
    assert "name: end-to-end journeys / Python 3.12\n" in aggregate
    assert "    needs: e2e-part\n" in aggregate
    assert "    if: always()\n" in aggregate
    assert "continue-on-error" not in aggregate + jobs["e2e-part"]
    assert f'PARTS: "{_e2e_parts()}"\n' in aggregate
    assert "PARTS_RESULT: ${{ needs.e2e-part.result }}\n" in aggregate
    part_steps = _steps(jobs["e2e-part"])
    for name in ("Record the part result", "Upload the part result"):
        step = next(step for step in part_steps if f"name: {name}" in step)
        assert "if: always()" in step
    # A rerun of one part must replace its earlier artifact.
    assert "name: e2e-result-${{ matrix.shard }}" in jobs["e2e-part"]
    assert "pattern: e2e-result-*" in aggregate


@pytest.mark.parametrize(
    "result",
    [
        "success", "failure", "cancelled", "skipped", "missing",
        "absent", "empty", "extra", "misnumbered",
    ],
)
def test_ci_end_to_end_job_executes_with_exactly_the_successful_parts(
    tmp_path: Path, result: str
) -> None:
    jobs = _jobs((WORKFLOWS / "ci.yml").read_text(encoding="utf-8"))
    step = next(
        step for step in _steps(jobs["e2e"])
        if step.startswith("name: Require every part to have succeeded")
    )
    script = textwrap.dedent(step.split("        run: |\n", 1)[1])
    assert "${{" not in script
    count = _e2e_parts()
    statuses = {part: "success\n" for part in range(1, count + 1)}
    if result in {"failure", "cancelled", "skipped"}:
        statuses[count] = f"{result}\n"
    elif result == "empty":
        statuses[count] = ""
    elif result == "missing":
        del statuses[count]
    elif result == "absent":
        statuses.clear()
    elif result == "extra":
        statuses[count + 1] = "success\n"
    elif result == "misnumbered":
        statuses[count + 1] = statuses.pop(count)
    for part, status in statuses.items():
        directory = tmp_path / "results" / f"e2e-result-{part}"
        directory.mkdir(parents=True)
        (directory / "part-result.txt").write_text(status, encoding="utf-8")
    completed = subprocess.run(
        ["bash", "-e", "-o", "pipefail", "-c", script],
        cwd=tmp_path, capture_output=True, text=True, check=False,
        env={**os.environ, "PARTS": str(count), "PARTS_RESULT": "success"},
    )
    assert (completed.returncode == 0) == (result == "success"), (
        completed.stdout + completed.stderr
    )
    if result in {"missing", "misnumbered", "absent"}:
        assert f"part {count}/{count} reported no result" in completed.stdout
    if result == "extra":
        assert f"expected {count} part results" in completed.stdout


@pytest.mark.parametrize("outcome", ["failure", "cancelled", "skipped", ""])
def test_ci_end_to_end_job_does_not_trust_results_of_an_earlier_attempt(
    tmp_path: Path, outcome: str
) -> None:
    jobs = _jobs((WORKFLOWS / "ci.yml").read_text(encoding="utf-8"))
    step = next(
        step for step in _steps(jobs["e2e"])
        if step.startswith("name: Require every part to have succeeded")
    )
    script = textwrap.dedent(step.split("        run: |\n", 1)[1])
    count = _e2e_parts()
    for part in range(1, count + 1):
        directory = tmp_path / "results" / f"e2e-result-{part}"
        directory.mkdir(parents=True)
        (directory / "part-result.txt").write_text("success\n", encoding="utf-8")
    completed = subprocess.run(
        ["bash", "-e", "-o", "pipefail", "-c", script],
        cwd=tmp_path, capture_output=True, text=True, check=False,
        env={**os.environ, "PARTS": str(count), "PARTS_RESULT": outcome},
    )
    assert completed.returncode != 0, completed.stdout
    assert f"the parts finished as {outcome or 'unknown'}" in completed.stdout


def test_ci_runs_the_switched_on_vault_tests_in_parts() -> None:
    job = _jobs((WORKFLOWS / "ci.yml").read_text(encoding="utf-8"))["vault-format-on"]
    assert "part: [services, screens-1, screens-2, journeys]" in job
    assert "fail-fast: false" in job and "timeout-minutes: 45" in job
    assert "vault-format-on-artifacts-${{ matrix.part }}" in job
    runs = {}
    for step in _steps(job):
        part = re.search(r"if: (?:matrix\.part == |startsWith\(matrix\.part, )'([\w-]+)'", step)
        if part:
            runs[part[1]] = " ".join(step.split())
    assert sorted(runs) == ["journeys", "screens-", "services"]
    assert all("python -m pytest -p tests.format2_on " in command for command in runs.values())
    assert "tests/services/vault tests/test_cli_vault*.py" in runs["services"]
    assert "tests/test_vault_*.py" in runs["screens-"]
    # Both halves of the screen tests run, and only they are cut in two.
    halves = "SERVONAUT_TEST_SHARD: ${{ matrix.part == 'screens-1' && '1/2' || '2/2' }}"
    assert halves in runs["screens-"] and "-p tests._ci_shard " in runs["screens-"]
    assert job.count("SERVONAUT_TEST_SHARD") == job.count("tests._ci_shard") == 1
    assert "e2e/journeys/vault e2e/journeys/custody" in runs["journeys"]
    assert '-m "e2e_pr and not e2e_quarantine and not needs_browser"' in runs["journeys"]


def test_ci_runs_the_screenshot_tests_strictly_in_their_own_job() -> None:
    jobs = _jobs((WORKFLOWS / "ci.yml").read_text(encoding="utf-8"))
    job = jobs["screenshots"]
    assert '.[test]"' in job
    assert 'SERVONAUT_SNAPSHOTS_STRICT: "1"' in job
    assert "pytest --tb=short -q -n auto tests/snapshots" in job
    assert "tests/snapshots/__failures__/" in job
    # The unit shards leave them out, so they run once, strictly, here.
    assert "SERVONAUT_SNAPSHOTS_STRICT" not in jobs["unit"]
    assert "SERVONAUT_SNAPSHOTS_STRICT" not in jobs["test"]
    pytest_commands = [
        line for line in jobs["unit"].splitlines() if "python -m pytest" in line
    ]
    assert len(pytest_commands) == 2
    for command in pytest_commands:
        assert "--ignore=tests/snapshots" in command
        assert "-p tests._ci_shard" in command


def test_ci_test_matrix_lets_every_python_version_finish() -> None:
    jobs = _jobs((WORKFLOWS / "ci.yml").read_text(encoding="utf-8"))
    assert "fail-fast: false" in jobs["unit"]
    assert "fail-fast: false" in jobs["test"]


def test_ci_test_job_aggregates_every_unit_shard() -> None:
    jobs = _jobs((WORKFLOWS / "ci.yml").read_text(encoding="utf-8"))
    aggregate = jobs["test"]
    assert "    needs: unit\n" in aggregate
    assert "    if: always()\n" in aggregate
    assert "count=${{ matrix.count }}" in aggregate
    assert "shard <= count" in aggregate
    assert "reported no result" in aggregate
    unit_steps = _steps(jobs["unit"])
    for name in ("Record the shard result", "Upload the shard result"):
        (step,) = [step for step in unit_steps if f"name: {name}" in step]
        assert "if: always()" in step
    # A rerun of one shard must replace its earlier artifact.
    for job in (jobs["unit"], jobs["test"]):
        uploads = [s for s in _steps(job) if "actions/upload-artifact@" in s]
        assert uploads
        for step in uploads:
            assert "overwrite: true" in step


def _python_matrix_rows(job: str) -> list[tuple[str, dict[str, int]]]:
    rows = re.findall(
        r'^          - python-version: "([^"]+)"\n((?:            [^\n]+\n)*)',
        job,
        re.MULTILINE,
    )
    return [
        (version, {
            key: int(value) for key, value in re.findall(r"(\w+): (\d+)", fields)
        })
        for version, fields in rows
    ]


def test_ci_unit_and_aggregate_matrices_agree_on_every_shard() -> None:
    jobs = _jobs((WORKFLOWS / "ci.yml").read_text(encoding="utf-8"))
    # Coverage is collected only on 3.12, so that version gets more shards.
    counts = {"3.10": 4, "3.12": 8, "3.13": 4}
    expected = [
        (version, {"shard": shard, "count": count})
        for version, count in counts.items()
        for shard in range(1, count + 1)
    ]
    assert _python_matrix_rows(jobs["unit"]) == expected
    assert _python_matrix_rows(jobs["test"]) == [
        (version, {"count": count}) for version, count in counts.items()
    ]
    assert "SERVONAUT_TEST_SHARD: ${{ matrix.shard }}/${{ matrix.count }}" in jobs["unit"]
    assert (
        "unit (${{ matrix.python-version }}, ${{ matrix.shard }}/${{ matrix.count }})"
        in jobs["unit"]
    )
    assert "name: test (${{ matrix.python-version }})" in jobs["test"]


def _ci_aggregate_script(version: str, count: int) -> str:
    jobs = _jobs((WORKFLOWS / "ci.yml").read_text(encoding="utf-8"))
    step = next(
        step for step in _steps(jobs["test"])
        if step.startswith("name: Require every shard to have succeeded")
    )
    script = textwrap.dedent(step.split("        run: |\n", 1)[1])
    script = script.replace("${{ matrix.count }}", str(count))
    script = script.replace("${{ matrix.python-version }}", version)
    assert "${{" not in script
    return script


def _write_shard_results(
    tmp_path: Path, version: str, count: int, result: str
) -> None:
    statuses: dict[int, str | None] = {
        shard: "success\n" for shard in range(1, count + 1)
    }
    if result in {"failure", "cancelled", "skipped"}:
        statuses[count] = f"{result}\n"
    elif result == "empty":
        statuses[count] = ""
    elif result == "missing":
        statuses[count] = None
    elif result == "absent":
        statuses.clear()
    if result in {"extra", "misnumbered"}:
        if result == "misnumbered":
            del statuses[count]
        statuses[count + 1] = "success\n"
    for shard, status in statuses.items():
        directory = tmp_path / "results" / f"unit-result-{version}-{shard}"
        directory.mkdir(parents=True)
        if status is not None:
            (directory / "shard-result.txt").write_text(
                status, encoding="utf-8",
            )


@pytest.mark.parametrize("count", [4, 8])
@pytest.mark.parametrize(
    "result",
    [
        "success", "failure", "cancelled", "skipped", "missing",
        "absent", "empty", "extra", "misnumbered",
    ],
)
def test_ci_aggregate_executes_with_exactly_the_successful_shards(
    tmp_path: Path, count: int, result: str
) -> None:
    version = "3.12" if count == 8 else "3.10"
    script = _ci_aggregate_script(version, count)
    _write_shard_results(tmp_path, version, count, result)
    completed = subprocess.run(
        ["bash", "-e", "-o", "pipefail", "-c", script],
        cwd=tmp_path, capture_output=True, text=True, check=False,
    )
    assert (completed.returncode == 0) == (result == "success"), (
        completed.stdout + completed.stderr
    )
    if result in {"missing", "misnumbered", "absent"}:
        assert f"shard {count}/{count} reported no result" in completed.stdout
    if result == "extra":
        assert f"expected {count} shard results" in completed.stdout


def test_ci_combines_coverage_from_every_coverage_shard() -> None:
    jobs = _jobs((WORKFLOWS / "ci.yml").read_text(encoding="utf-8"))
    upload = next(
        step for step in _steps(jobs["unit"])
        if "name: Upload coverage data" in step
    )
    download = next(
        step for step in _steps(jobs["test"])
        if "name: Download the coverage data" in step
    )
    combine = next(
        step for step in _steps(jobs["test"])
        if "name: Combine the coverage" in step
    )
    assert (
        "name: coverage-data-3.12-${{ matrix.shard }}"
        in upload
    )
    assert "pattern: coverage-data-3.12-*" in download
    assert "coverage combine coverage-data/*/.coverage" in combine


def test_desktop_test_extra_matches_the_desktop_shell_pins() -> None:
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    extra = re.search(r"^desktop-test = \[(.*)\]$", pyproject, re.MULTILINE)
    assert extra is not None
    pins = set(re.findall(r'"([^"]+)"', extra.group(1)))
    shipped = (
        ROOT / "packaging/desktop_shell/requirements/requirements.in"
    ).read_text(encoding="utf-8")
    for pin in pins:
        assert re.search(rf"^{re.escape(pin)}$", shipped, re.MULTILINE), pin
    assert {pin.split("==")[0] for pin in pins} == {"aiohttp", "textual-serve"}


def _collect_desktop_tests(
    tmp_path: Path, *, required: bool
) -> subprocess.CompletedProcess[str]:
    # A package that reports itself missing stands in for an absent
    # dependency, even where the real one is installed.
    blocked = tmp_path / "blocked"
    (blocked / "aiohttp").mkdir(parents=True)
    (blocked / "aiohttp" / "__init__.py").write_text(
        'raise ModuleNotFoundError("No module named \'aiohttp\'", name="aiohttp")\n',
        encoding="utf-8",
    )
    env = {**os.environ, "PYTHONPATH": str(blocked)}
    env.pop("SERVONAUT_REQUIRE_DESKTOP_TESTS", None)
    if required:
        env["SERVONAUT_REQUIRE_DESKTOP_TESTS"] = "1"
    return subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "--collect-only",
            "-q",
            "-p",
            "no:cacheprovider",
            "tests/desktop",
        ],
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=False,
        env=env,
    )


def test_desktop_tests_skip_a_missing_host_dependency_by_default(
    tmp_path: Path,
) -> None:
    result = _collect_desktop_tests(tmp_path, required=False)
    assert result.returncode == 0, result.stdout + result.stderr


def test_desktop_tests_fail_on_a_missing_host_dependency_when_required(
    tmp_path: Path,
) -> None:
    result = _collect_desktop_tests(tmp_path, required=True)
    assert result.returncode != 0
    assert "servonaut[desktop-test]" in result.stdout + result.stderr


def test_ci_coverage_shards_get_a_longer_per_test_timeout() -> None:
    jobs = _jobs((WORKFLOWS / "ci.yml").read_text(encoding="utf-8"))
    (step,) = [s for s in _steps(jobs["unit"]) if "name: Run tests with coverage" in s]
    assert "--timeout=180" in step
    assert "--cov=servonaut" in step


def test_the_connector_kit_is_published_only_on_request_without_a_token() -> None:
    source = (WORKFLOWS / "connector-kit-release.yml").read_text(encoding="utf-8")
    assert _top_level_block(source, "on")[0] == "workflow_dispatch:"
    assert "type: boolean\n        default: true\n" in source
    assert "secrets." not in source
    jobs = _jobs(source)
    assert "id-token" not in jobs["build"]
    publish = jobs["publish"]
    assert "if: ${{ !inputs.dry_run }}" in publish
    assert "environment: connector-kit-pypi" in publish
    assert "permissions:\n      id-token: write\n" in publish
    assert "actions/checkout@" not in publish and "run:" not in publish


def test_the_connector_kit_release_takes_master_and_locked_build_tools() -> None:
    source = (WORKFLOWS / "connector-kit-release.yml").read_text(encoding="utf-8")
    build = _jobs(source)["build"]
    assert "fetch-depth: 0" in build
    assert 'git merge-base --is-ancestor "${GITHUB_SHA}" origin/master' in build
    assert "--require-hashes" in build and "--no-isolation" in build
    assert "packaging/standalone_cli/requirements/wheel-build-tools.txt" in build
    assert "pip install build" not in build
