"""Release notes that list every pull request whose changes reached the tag.

GitHub's generated notes list only the pull requests whose own commits are in
the range, so a pull request that reached the release branch as a cherry-pick
is left out. These notes count a pull request when a commit in PREVIOUS..TAG

  - has its "Merge pull request #N" subject (a merge, or a merge picked with
    ``cherry-pick -m 1``, which keeps the subject),
  - is its merge commit (also a squash or rebase merge),
  - was picked with ``cherry-pick -x`` from its merge commit, or
  - is a squashed copy of it, picked without -x: a "TITLE (#N)" subject,
    where TITLE is the pull request's title or the subject is the one of
    the commit that merged it.

A merge subject naming a pull request that the data does not show as merged
is reported as a warning and left out, so the release itself goes ahead.

A pull request that the same rules find in TAG..PREVIOUS, picked onto the
previous release's branch, was released there and is not listed again.
Direct commits such as version bumps belong to no pull request.

Reads the closed pull requests of the repository on stdin (the pages of
``gh api --paginate repos/OWNER/NAME/pulls?state=closed&per_page=100``) and the
local Git checkout, which needs the full history and both tags. The changelog
configuration is .github/release.yml converted to JSON: excluded labels and
authors, and categories if it has any. Prints the notes in the format GitHub
generates. Read-only.
"""

import argparse
import functools
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Iterable

MERGE_SUBJECT = re.compile(r"Merge pull request #([1-9][0-9]*) from \S")
SQUASH_SUBJECT = re.compile(r"(.+) \(#([1-9][0-9]*)\)")
CHERRY_PICKED = re.compile(r"\(cherry picked from commit ([0-9a-f]{40})\)")
COMMIT = re.compile(r"[0-9a-f]{40}")
# Tags only; never anything Git could read as an option or a range.
REVISION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]*")
REPOSITORY = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9._-]+")
OTHER_CHANGES = "Other Changes"
ANY_LABEL = "*"
FIELD, RECORD = "\x1f", "\x1e"


class ReleaseNotesError(Exception):
    """The notes cannot be written from this history, data or configuration."""


# --- which pull requests reached the tag -------------------------------------


def read_pulls(stream: str) -> dict[int, dict[str, Any]]:
    """The merged pull requests in the API pages on stdin, by number."""
    decoder = json.JSONDecoder()
    pulls: dict[int, dict[str, Any]] = {}
    index = 0
    while True:
        while index < len(stream) and stream[index].isspace():
            index += 1
        if index == len(stream):
            return pulls
        page, index = decoder.raw_decode(stream, index)
        for pull in page if isinstance(page, list) else [page]:
            if not isinstance(pull, dict) or not isinstance(pull.get("number"), int):
                raise ReleaseNotesError("The pull request data on stdin is not what gh api returns.")
            if pull.get("merged_at"):
                pulls[pull["number"]] = pull


def _revision(value: str, name: str) -> str:
    if not REVISION.fullmatch(value) or ".." in value:
        raise ReleaseNotesError(f"The {name} must be a tag name, not {value!r}.")
    return value


def commits(revisions: str) -> list[tuple[str, str, str]]:
    """(sha, subject, body) of every commit in the Git range."""
    output = subprocess.run(
        ["git", "log", f"--format=%H{FIELD}%s{FIELD}%b{RECORD}", revisions, "--"],
        check=True,
        text=True,
        capture_output=True,
    ).stdout
    found = []
    for record in output.split(RECORD):
        if record.strip():
            sha, subject, body = record.strip("\n").split(FIELD, 2)
            found.append((sha, subject, body))
    return found


@functools.lru_cache(maxsize=None)
def _subject(sha: str) -> str | None:
    """The subject of a commit, or None when the checkout does not have it."""
    result = subprocess.run(
        ["git", "log", "-1", "--format=%s", sha, "--"], text=True, capture_output=True
    )
    return result.stdout.rstrip("\n") if result.returncode == 0 else None


def _squash_copy(sha: str, subject: str, pulls: dict[int, dict[str, Any]]) -> int | None:
    """The pull request this commit is a squashed copy of, if any."""
    match = SQUASH_SUBJECT.fullmatch(subject)
    pull = pulls.get(int(match.group(2))) if match else None
    if pull is None:
        return None
    if match.group(1) == pull.get("title"):
        return pull["number"]
    merge = pull.get("merge_commit_sha")
    if not isinstance(merge, str) or not COMMIT.fullmatch(merge) or merge == sha:
        return None
    return pull["number"] if _subject(merge) == subject else None


def reached(history: Iterable[tuple[str, str, str]], pulls: dict[int, dict[str, Any]]) -> set[int]:
    """The pull requests whose changes these commits carry."""
    by_merge = {
        pull["merge_commit_sha"]: number
        for number, pull in pulls.items()
        if isinstance(pull.get("merge_commit_sha"), str)
    }
    numbers: set[int] = set()
    for sha, subject, body in history:
        match = MERGE_SUBJECT.match(subject)
        if match:
            number = int(match.group(1))
            if number in pulls:
                numbers.add(number)
            else:
                print(
                    f"::warning::{sha[:12]} merges #{number}, which is not a merged pull "
                    "request of this repository; it is left out of the notes.",
                    file=sys.stderr,
                )
        if sha in by_merge:
            numbers.add(by_merge[sha])
        numbers.update(by_merge[origin] for origin in CHERRY_PICKED.findall(body) if origin in by_merge)
        copied = _squash_copy(sha, subject, pulls)
        if copied is not None:
            numbers.add(copied)
    return numbers


def release_pulls(previous: str, tag: str, pulls: dict[int, dict[str, Any]]) -> list[int]:
    """The pull requests released in TAG and not already in PREVIOUS."""
    tag = _revision(tag, "tag")
    if not previous:
        return sorted(reached(commits(tag), pulls))
    previous = _revision(previous, "previous tag")
    shipped = reached(commits(f"{tag}..{previous}"), pulls)
    return sorted(reached(commits(f"{previous}..{tag}"), pulls) - shipped)


# --- the changelog configuration ---------------------------------------------


def _strings(value: Any, where: str) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ReleaseNotesError(f"{where} in the changelog configuration must be a list of names.")
    return value


def _exclusions(value: Any, where: str) -> dict[str, list[str]]:
    if value is None:
        return {"labels": [], "authors": []}
    if not isinstance(value, dict):
        raise ReleaseNotesError(f"{where} in the changelog configuration must be a mapping.")
    return {
        "labels": _strings(value.get("labels"), f"{where}.labels"),
        "authors": _strings(value.get("authors"), f"{where}.authors"),
    }


def load_config(data: Any) -> dict[str, Any]:
    """The changelog part of .github/release.yml, checked, with defaults filled in."""
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise ReleaseNotesError("The changelog configuration must be a mapping.")
    changelog = data.get("changelog")
    if changelog is None:
        changelog = {}
    if not isinstance(changelog, dict):
        raise ReleaseNotesError("changelog in the changelog configuration must be a mapping.")
    raw_categories = changelog.get("categories") or []
    if not isinstance(raw_categories, list):
        raise ReleaseNotesError("changelog.categories must be a list.")
    categories = []
    for index, category in enumerate(raw_categories):
        where = f"changelog.categories[{index}]"
        if not isinstance(category, dict) or not isinstance(category.get("title"), str):
            raise ReleaseNotesError(f"{where} needs a title.")
        categories.append({
            "title": category["title"],
            "labels": _strings(category.get("labels"), f"{where}.labels"),
            "exclude": _exclusions(category.get("exclude"), f"{where}.exclude"),
        })
    return {
        "exclude": _exclusions(changelog.get("exclude"), "changelog.exclude"),
        "categories": categories,
    }


# --- the notes ---------------------------------------------------------------


def _author(pull: dict[str, Any]) -> str:
    return str((pull.get("user") or {}).get("login") or "ghost")


def _labels(pull: dict[str, Any]) -> set[str]:
    return {str(label.get("name")) for label in pull.get("labels") or [] if isinstance(label, dict)}


def _excluded(pull: dict[str, Any], exclusions: dict[str, list[str]]) -> bool:
    author = _author(pull)
    authors = set(exclusions["authors"])
    if author in authors or author.removesuffix("[bot]") in authors:
        return True
    return bool(_labels(pull) & set(exclusions["labels"]))


def _line(pull: dict[str, Any]) -> str:
    # An HTML comment opener in a title could hide the rest of the notes, or
    # pass for the release mirror's markers; its escaped form looks the same.
    title = str(pull.get("title") or "").replace("<!--", "&lt;!--")
    author = _author(pull).removesuffix("[bot]")
    return f"* {title} by @{author} in {pull.get('html_url')}"


def _sections(pulls: list[dict[str, Any]], config: dict[str, Any]) -> list[tuple[str, list[str]]]:
    if not config["categories"]:
        return [("", [_line(pull) for pull in pulls])]
    sections: list[tuple[str, list[str]]] = [(c["title"], []) for c in config["categories"]]
    other: list[str] = []
    for pull in pulls:
        for (_title, lines), category in zip(sections, config["categories"]):
            matches = ANY_LABEL in category["labels"] or _labels(pull) & set(category["labels"])
            if matches and not _excluded(pull, category["exclude"]):
                lines.append(_line(pull))
                break
        else:
            other.append(_line(pull))
    return [*sections, (OTHER_CHANGES, other)]


def render(
    repository: str, previous: str, tag: str, pulls: dict[int, dict[str, Any]], data: Any
) -> str:
    """The release notes for TAG, in the format GitHub generates."""
    if not REPOSITORY.fullmatch(repository):
        raise ReleaseNotesError(f"The repository must be OWNER/NAME, not {repository!r}.")
    config = load_config(data)
    listed = sorted(
        (
            pulls[number]
            for number in release_pulls(previous, tag, pulls)
            if not _excluded(pulls[number], config["exclude"])
        ),
        key=lambda pull: (str(pull["merged_at"]), pull["number"]),
    )
    server = os.environ.get("GITHUB_SERVER_URL") or "https://github.com"
    if previous:
        changes = f"{server}/{repository}/compare/{previous}...{tag}"
    else:
        changes = f"{server}/{repository}/commits/{tag}"
    lines: list[str] = []
    sections = [(title, items) for title, items in _sections(listed, config) if items]
    if sections:
        lines.append("## What's Changed")
        for title, items in sections:
            if title:
                lines.append(f"### {title}")
            lines.extend(items)
        lines.append("")
    lines.append(f"**Full Changelog**: {changes}")
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--repo", required=True, help="OWNER/NAME")
    parser.add_argument(
        "--previous", default="", help="The previous release's tag; empty for the first release"
    )
    parser.add_argument("--tag", required=True, help="The tag being released")
    parser.add_argument(
        "--config", type=Path, required=True, help=".github/release.yml converted to JSON"
    )
    args = parser.parse_args()
    try:
        data = json.loads(args.config.read_text(encoding="utf-8"))
        pulls = read_pulls(sys.stdin.read())
        sys.stdout.write(render(args.repo, args.previous, args.tag, pulls, data))
    except ReleaseNotesError as error:
        print(f"::error::{error}", file=sys.stderr)
        return 1
    except subprocess.CalledProcessError:
        print(
            "::error::Git log failed. Fetch the full history and both release tags.",
            file=sys.stderr,
        )
        return 1
    except (OSError, TypeError, ValueError, AttributeError, KeyError):
        print(
            "::error::Release notes failed. Check the changelog configuration and the pull request data.",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
