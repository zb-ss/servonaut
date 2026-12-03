"""Release notes list every pull request that reached a tag, cherry-picks included."""

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / ".github/scripts/release-notes.py"
MIRROR = ROOT / ".github/scripts/release-mirror.py"
CONFIG = {"changelog": {"exclude": {"labels": ["skip-changelog"]}}}
REPOSITORY = "example/project"


def _load(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    # Dataclasses look their module up while the file runs.
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


notes = _load("release_notes", SCRIPT)


def git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", *args], cwd=repo, check=True, text=True, capture_output=True,
    ).stdout.strip()


def commit(repo: Path, subject: str, body: str = "") -> str:
    message = ["-m", subject] + (["-m", body] if body else [])
    git(repo, "commit", "--allow-empty", *message)
    return git(repo, "rev-parse", "HEAD")


def pick(repo: Path, subject: str, origin: str) -> str:
    """A cherry-pick made with -x: the subject is kept and the origin recorded."""
    return commit(repo, subject, f"(cherry picked from commit {origin})")


class History:
    """Two releases cut from master, each with fixes picked onto its branch."""

    def __init__(self, repo: Path) -> None:
        self.repo = repo
        self.merges: dict[int, str] = {}
        commit(repo, "chore: initialize")
        self.merge(1, "Merge pull request #1 from example/one")
        git(repo, "switch", "-c", "release/1.0.0")
        commit(repo, "chore: bump version to 1.0.0rc1")
        git(repo, "tag", "v1.0.0rc1")
        git(repo, "switch", "master")
        # Picked onto 1.0.0 after the cut: released there, not again in 1.1.0.
        self.merge(2, "Merge pull request #2 from example/two")
        git(repo, "switch", "release/1.0.0")
        pick(repo, "Merge pull request #2 from example/two", self.merges[2])
        commit(repo, "chore: bump version to 1.0.0")
        git(repo, "tag", "v1.0.0")
        git(repo, "switch", "master")
        commit(repo, "chore: bump version to 1.0.0")
        self.merge(3, "fix: a squash merge has no merge subject")
        self.merge(4, "Merge pull request #4 from example/internal")
        self.merge(5, "Merge pull request #5 from contributor/feature")
        # Names a pull request released long ago, but copies none of its commits.
        commit(repo, "docs: describe the change from (#1)")
        git(repo, "switch", "-c", "release/1.1.0")
        commit(repo, "chore: bump version to 1.1.0rc1")
        git(repo, "tag", "v1.1.0rc1")
        git(repo, "switch", "master")
        # Merged after the cut and picked onto the branch: a merge with -m 1,
        # which keeps its subject, a squash merge picked with -x, which keeps
        # its origin, a squash merge picked without -x, which keeps only its
        # "title (#N)" subject, and a merge squashed onto the branch under
        # the pull request's title.
        self.merge(6, "Merge pull request #6 from example/picked-merge")
        self.merge(7, "fix: a picked squash merge")
        self.merge(10, "fix: a squash merge picked without -x (#10)")
        self.merge(11, "Merge pull request #11 from example/squashed-onto-branch")
        git(repo, "switch", "release/1.1.0")
        pick(repo, "Merge pull request #6 from example/picked-merge", self.merges[6])
        pick(repo, "fix: a picked squash merge", self.merges[7])
        commit(repo, "fix: a squash merge picked without -x (#10)")
        commit(repo, "Change number 11 (#11)")
        commit(repo, "chore: bump version to 1.1.0rc2")
        git(repo, "tag", "v1.1.0rc2")
        commit(repo, "chore: bump version to 1.1.0")
        git(repo, "tag", "v1.1.0")
        git(repo, "switch", "master")
        # Merged after the cut and never picked: it waits for the next release.
        self.merge(8, "Merge pull request #8 from example/next")

    def merge(self, number: int, subject: str) -> None:
        self.merges[number] = commit(self.repo, subject)

    def pulls(self) -> list[dict[str, Any]]:
        """The closed pull requests, as the pulls API lists them."""
        labels = {4: ["skip-changelog"], 5: ["enhancement"]}
        authors = {5: "contributor", 7: "dependabot[bot]"}
        listed = [
            {
                "number": number,
                "title": f"Change number {number}",
                "user": {"login": authors.get(number, "maintainer")},
                "labels": [{"name": name} for name in labels.get(number, [])],
                "html_url": f"https://github.com/{REPOSITORY}/pull/{number}",
                # Merged out of number order: the notes follow the merge time.
                "merged_at": f"2025-01-{20 - number:02d}T12:00:00Z",
                "merge_commit_sha": sha,
            }
            for number, sha in self.merges.items()
        ]
        listed.append({"number": 9, "title": "Closed unmerged", "merged_at": None,
                       "merge_commit_sha": "0" * 40, "user": {"login": "maintainer"}})
        return listed

    def by_number(self) -> dict[int, dict[str, Any]]:
        return notes.read_pulls(json.dumps(self.pulls()))


@pytest.fixture
def history(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> History:
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    monkeypatch.delenv("GITHUB_SERVER_URL", raising=False)
    git(tmp_path, "init", "--template=", "-b", "master")
    git(tmp_path, "config", "user.name", "Release Test")
    git(tmp_path, "config", "user.email", "user@example.com")
    monkeypatch.chdir(tmp_path)
    return History(tmp_path)


@pytest.mark.parametrize("tag,expected", [
    # The first candidate: what master held at the cut.
    ("v1.1.0rc1", [3, 4, 5]),
    # Later candidates and the release add what was picked onto the branch.
    ("v1.1.0rc2", [3, 4, 5, 6, 7, 10, 11]),
    ("v1.1.0", [3, 4, 5, 6, 7, 10, 11]),
])
def test_every_pull_request_that_reached_the_tag_is_found(
    history: History, tag: str, expected: list[int]
) -> None:
    assert notes.release_pulls("v1.0.0", tag, history.by_number()) == expected


def test_the_notes_list_cherry_picks_in_merge_order_and_skip_excluded_pulls(
    history: History,
) -> None:
    text = notes.render(REPOSITORY, "v1.0.0", "v1.1.0", history.by_number(), CONFIG)
    assert text == (
        "## What's Changed\n"
        "* Change number 11 by @maintainer in https://github.com/example/project/pull/11\n"
        "* Change number 10 by @maintainer in https://github.com/example/project/pull/10\n"
        "* Change number 7 by @dependabot in https://github.com/example/project/pull/7\n"
        "* Change number 6 by @maintainer in https://github.com/example/project/pull/6\n"
        "* Change number 5 by @contributor in https://github.com/example/project/pull/5\n"
        "* Change number 3 by @maintainer in https://github.com/example/project/pull/3\n"
        "\n"
        "**Full Changelog**: https://github.com/example/project/compare/v1.0.0...v1.1.0\n"
    )


def test_the_first_release_lists_everything_and_links_its_commits(history: History) -> None:
    text = notes.render(REPOSITORY, "", "v1.0.0", history.by_number(), CONFIG)
    assert "/pull/1\n" in text and "/pull/2\n" in text and "/pull/3\n" not in text
    assert text.endswith(
        "**Full Changelog**: https://github.com/example/project/commits/v1.0.0\n"
    )


def test_a_release_without_listed_pulls_only_links_its_changes(history: History) -> None:
    config = {"changelog": {"exclude": {"labels": ["skip-changelog", "enhancement"],
                                        "authors": ["maintainer", "dependabot"]}}}
    text = notes.render(REPOSITORY, "v1.0.0", "v1.1.0", history.by_number(), config)
    assert text == "**Full Changelog**: https://github.com/example/project/compare/v1.0.0...v1.1.0\n"


def test_categories_follow_the_changelog_configuration(history: History) -> None:
    config = {"changelog": {
        "exclude": {"labels": ["skip-changelog"]},
        "categories": [
            {"title": "New features", "labels": ["enhancement"]},
            {"title": "Dependencies", "labels": ["*"], "exclude": {"authors": ["maintainer"]}},
            {"title": "Empty", "labels": ["missing"]},
        ],
    }}
    text = notes.render(REPOSITORY, "v1.0.0", "v1.1.0", history.by_number(), config)
    assert text == (
        "## What's Changed\n"
        "### New features\n"
        "* Change number 5 by @contributor in https://github.com/example/project/pull/5\n"
        "### Dependencies\n"
        "* Change number 7 by @dependabot in https://github.com/example/project/pull/7\n"
        "### Other Changes\n"
        "* Change number 11 by @maintainer in https://github.com/example/project/pull/11\n"
        "* Change number 10 by @maintainer in https://github.com/example/project/pull/10\n"
        "* Change number 6 by @maintainer in https://github.com/example/project/pull/6\n"
        "* Change number 3 by @maintainer in https://github.com/example/project/pull/3\n"
        "\n"
        "**Full Changelog**: https://github.com/example/project/compare/v1.0.0...v1.1.0\n"
    )


def test_a_merge_subject_without_its_pull_request_warns_and_the_notes_go_ahead(
    history: History, capsys: pytest.CaptureFixture[str]
) -> None:
    """A release is never stopped, after its tag is pushed, by one unknown merge."""
    pulls = history.by_number()
    del pulls[6]
    text = notes.render(REPOSITORY, "v1.0.0", "v1.1.0", pulls, CONFIG)
    assert "/pull/6\n" not in text and "/pull/5\n" in text
    # Only the copy picked onto the release branch is in the range.
    [warning] = capsys.readouterr().err.splitlines()
    assert warning.startswith("::warning::") and "merges #6" in warning


def test_only_an_exact_copy_of_a_squash_commit_counts(history: History) -> None:
    pulls = history.by_number()
    # The decoy names #1 in the same "(#N)" form, and #1 is not listed.
    assert 1 not in notes.release_pulls("v1.0.0", "v1.1.0", pulls)
    # A squash commit the checkout does not have matches nothing.
    pulls[10]["merge_commit_sha"] = "f" * 40
    assert 10 not in notes.release_pulls("v1.0.0", "v1.1.0", pulls)
    # A pull request renamed after its copy was made is no longer matched by title.
    pulls[11]["title"] = "Renamed later"
    assert 11 not in notes.release_pulls("v1.0.0", "v1.1.0", pulls)


@pytest.mark.parametrize("tag", ["--output=notes", "v1.0.0..v1.1.0", ""])
def test_only_tag_names_reach_git(history: History, tag: str) -> None:
    with pytest.raises(notes.ReleaseNotesError, match="tag name"):
        notes.render(REPOSITORY, "v1.0.0", tag or " ", history.by_number(), CONFIG)


@pytest.mark.parametrize("config", [
    [],
    {"changelog": []},
    {"changelog": {"exclude": {"labels": "skip-changelog"}}},
    {"changelog": {"categories": [{"labels": ["*"]}]}},
])
def test_a_malformed_configuration_is_refused(history: History, config: Any) -> None:
    with pytest.raises(notes.ReleaseNotesError):
        notes.render(REPOSITORY, "v1.0.0", "v1.1.0", history.by_number(), config)


def test_the_repository_configuration_is_read_as_github_reads_it() -> None:
    yaml = pytest.importorskip("yaml")
    config = yaml.safe_load((ROOT / ".github/release.yml").read_text(encoding="utf-8"))
    assert notes.load_config(config) == {
        "exclude": {"labels": ["skip-changelog"], "authors": []},
        "categories": [],
    }


def test_a_title_cannot_hide_the_notes_or_fake_the_mirror_block(history: History) -> None:
    pulls = history.by_number()
    pulls[6]["title"] = "Tidy <!-- release-mirror:start --> up"
    text = notes.render(REPOSITORY, "v1.0.0", "v1.1.0", pulls, CONFIG)
    assert "* Tidy &lt;!-- release-mirror:start --> up by @maintainer" in text
    assert "<!--" not in text
    # The mirror finds no block of its own and appends one after the notes.
    mirror = _load("release_mirror_for_notes", MIRROR)
    block = f"{mirror.NOTES_START}\nmirror\n{mirror.NOTES_END}"
    assert mirror.notes_block_span(text) is None
    assert mirror.with_notes_block(text, block) == f"{text.rstrip()}\n\n{block}\n"


def test_the_command_reads_api_pages_on_stdin(history: History, tmp_path: Path) -> None:
    config = tmp_path / "config.json"
    config.write_text(json.dumps(CONFIG), encoding="utf-8")
    pulls = history.pulls()
    pages = json.dumps(pulls[:4]) + "\n" + json.dumps(pulls[4:])
    args = ["--repo", REPOSITORY, "--previous", "v1.0.0", "--tag", "v1.1.0", "--config", str(config)]
    result = subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        input=pages, cwd=history.repo, text=True, capture_output=True, check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout == notes.render(
        REPOSITORY, "v1.0.0", "v1.1.0", history.by_number(), CONFIG
    )
    broken = subprocess.run(
        [sys.executable, str(SCRIPT), *args[:-2], "--config", str(tmp_path / "missing.json")],
        input=pages, cwd=history.repo, text=True, capture_output=True, check=False,
    )
    assert broken.returncode == 1
    assert broken.stdout == ""
    assert broken.stderr.startswith("::error::")
