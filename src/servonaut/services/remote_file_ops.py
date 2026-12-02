"""Write and measure operations on a remote server's files.

Every path or name that reaches a remote command goes through the helpers in
``utils/remote_shell.py``: ``shell_word`` for absolute paths (a value that
starts with ``-`` is anchored, and ``--`` precedes every operand) and
``shell_path`` only where a leading ``~`` must still mean the login home.
The builders are pure; the async helpers take any connection that exposes
``async run(remote_command, *, timeout=None) -> (stdout, error | None)``.
"""

from __future__ import annotations

import fnmatch
import posixpath
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Tuple

from servonaut.utils.remote_shell import posix_command, shell_path, shell_word


class RemoteOpError(RuntimeError):
    """A remote operation failed; the message is the server's last error line."""

    def __init__(self, message: str, *, connection_failed: bool = False) -> None:
        super().__init__(message)
        # True when ssh itself failed (exit 255 or a timeout), not the command.
        self.connection_failed = connection_failed


class RemoteDeleteTimeout(RemoteOpError):
    """The delete outlasted its allowance; it may well still be running on the server."""

    def __init__(self) -> None:
        super().__init__(
            "The server is still deleting; this took longer than expected. "
            "Refresh in a moment to check.",
        )


@dataclass(frozen=True)
class RemoteStat:
    size: int
    mtime: int
    is_dir: bool


# --- validation -------------------------------------------------------------

def _check_no_nul(value: str, what: str) -> None:
    if "\0" in value:
        raise ValueError(f"{what} contains a NUL character")


def _clean_absolute(path: str, what: str = "path") -> str:
    """Return *path* without trailing slashes, or raise ValueError if unsafe."""
    if not isinstance(path, str) or not path:
        raise ValueError(f"The {what} is empty")
    _check_no_nul(path, what)
    if not path.startswith("/"):
        raise ValueError(f"The {what} must be an absolute path")
    cleaned = path.rstrip("/")
    if not cleaned:
        raise ValueError("Refusing to act on the root folder")
    parts = cleaned.split("/")[1:]
    if any(part in ("", ".", "..") for part in parts):
        raise ValueError(f"The {what} contains '.', '..' or an empty component")
    return cleaned


def validate_name(name: str) -> str:
    """A single entry name for a new folder or a rename."""
    if not name or name in (".", ".."):
        raise ValueError("Enter a name")
    if "/" in name or "\0" in name:
        raise ValueError("A name cannot contain '/' or NUL")
    return name


def join_name(folder: str, name: str) -> str:
    """The full path of a new entry *name* inside *folder*."""
    validate_name(name)
    return posixpath.join(folder.rstrip("/") or "/", name)


# --- builders ---------------------------------------------------------------

def resolve_folder_command(path: str) -> str:
    """Print the absolute form of *path* if it is a folder (``~`` and relative ok)."""
    if not path:
        raise ValueError("The path is empty")
    _check_no_nul(path, "path")
    return posix_command(f"cd -- {shell_path(path)} && pwd")


def mkdir_command(path: str) -> str:
    """Create one folder; fails when it already exists."""
    cleaned = _clean_absolute(path)
    return posix_command(f"mkdir -- {shell_word(cleaned)}")


def rename_command(old: str, new: str) -> str:
    """Rename or move; refuses to replace an existing entry."""
    old_clean = _clean_absolute(old, "source path")
    new_clean = _clean_absolute(new, "target path")
    target = shell_word(new_clean)
    return posix_command(
        f"if [ -e {target} ] || [ -L {target} ]; then "
        'printf "%s\\n" "The target already exists" >&2; exit 1; fi; '
        f"mv -- {shell_word(old_clean)} {target}"
    )


def delete_command(paths: Iterable[str]) -> str:
    """Remove files and folders recursively; refuses unsafe paths."""
    cleaned = [_clean_absolute(p) for p in paths]
    if not cleaned:
        raise ValueError("Nothing to delete")
    return posix_command("rm -rf -- " + " ".join(shell_word(p) for p in cleaned))


_STAT_SCRIPT = (
    'for p in "$@"; do '
    'if [ -e "$p" ] || [ -L "$p" ]; then '
    'v=$(stat -c "%s %Y" -- "$p" 2>/dev/null || stat -f "%z %m" -- "$p" 2>/dev/null) || continue; '
    'if [ -d "$p" ]; then d=d; else d=f; fi; '
    'printf "%s\\0%s\\0%s\\0" "$p" "$v" "$d"; '
    'fi; done; true'
)


def stat_command(paths: Iterable[str]) -> str:
    """Print NUL-separated ``path, "size mtime", d|f`` records for existing paths."""
    cleaned = [_clean_absolute(p) for p in paths]
    if not cleaned:
        raise ValueError("Nothing to inspect")
    words = " ".join(shell_word(p) for p in cleaned)
    return posix_command(f"set -- {words}; {_STAT_SCRIPT}")


def parse_stat(output: str) -> Dict[str, RemoteStat]:
    fields = output.split("\0")
    if fields and fields[-1] == "":
        fields.pop()
    if len(fields) % 3:
        raise RemoteOpError("The server returned an invalid file listing")
    result: Dict[str, RemoteStat] = {}
    for offset in range(0, len(fields), 3):
        path, numbers, kind = fields[offset:offset + 3]
        try:
            size_text, mtime_text = numbers.split()
            result[path] = RemoteStat(int(size_text), int(mtime_text), kind == "d")
        except ValueError:
            continue
    return result


def summary_command(path: str) -> str:
    """Print the file count, then the disk usage in KiB, of a folder."""
    word = shell_word(_clean_absolute(path))
    return posix_command(
        f"n=$(find {word} -type f -exec printf '.%.0s' {{}} + 2>/dev/null | wc -c); "
        'printf "%s\\n" $((n + 0)); '
        f"du -sk -- {word} 2>/dev/null | {{ read -r k _; printf '%s\\n' \"$k\"; }}; true"
    )


def parse_summary(output: str) -> Tuple[int, int]:
    """(file_count, total_bytes)."""
    lines = [line.strip() for line in output.strip().splitlines() if line.strip()]
    if len(lines) != 2:
        raise RemoteOpError("The server returned an invalid folder summary")
    try:
        return int(lines[0]), int(lines[1]) * 1024
    except ValueError as error:
        raise RemoteOpError("The server returned an invalid folder summary") from error


def size_command(path: str, is_dir: bool) -> str:
    word = shell_word(_clean_absolute(path))
    if is_dir:
        return posix_command(
            f"du -sk -- {word} | {{ read -r k _; printf '%s\\n' \"$k\"; }}"
        )
    return posix_command(
        f'stat -c "%s" -- {word} 2>/dev/null || stat -f "%z" -- {word}'
    )


def parse_size(output: str, is_dir: bool) -> int:
    try:
        value = int(output.strip().splitlines()[0].strip())
    except (ValueError, IndexError) as error:
        raise RemoteOpError("The server returned an invalid size") from error
    return value * 1024 if is_dir else value


def is_log_like(path: str) -> bool:
    """True for files worth following in the Console."""
    if path.startswith("/var/log/"):
        return True
    name = posixpath.basename(path)
    return any(fnmatch.fnmatchcase(name, pattern) for pattern in ("*.log", "*.log.*", "*.out", "*.err"))


# --- async helpers ----------------------------------------------------------

TIMED_OUT = "Connection timed out"


def _last_line(error: str) -> str:
    lines = [line.strip() for line in str(error).splitlines() if line.strip()]
    return lines[-1] if lines else "The server reported an error"


async def _run(conn, command: str, timeout: Optional[float] = None) -> str:
    stdout, error = await conn.run(command, timeout=timeout)
    if error:
        failed = getattr(error, "returncode", None) == 255 or str(error) == TIMED_OUT
        raise RemoteOpError(_last_line(error), connection_failed=failed)
    return stdout


async def resolve_folder(conn, path: str) -> str:
    out = await _run(conn, resolve_folder_command(path))
    resolved = out.strip("\n")
    if not resolved.startswith("/") or "\0" in resolved:
        raise RemoteOpError("Could not resolve the folder")
    return resolved


async def make_folder(conn, path: str) -> None:
    await _run(conn, mkdir_command(path))


async def rename(conn, old: str, new: str) -> None:
    await _run(conn, rename_command(old, new))


async def delete(conn, paths: List[str], timeout: Optional[float] = None) -> None:
    """Delete *paths*; *timeout* is the delete's own allowance (a big folder takes a while)."""
    try:
        await _run(conn, delete_command(paths), timeout)
    except RemoteOpError as error:
        if str(error) == TIMED_OUT:
            raise RemoteDeleteTimeout() from error
        raise


async def stat_many(conn, paths: List[str]) -> Dict[str, RemoteStat]:
    if not paths:
        return {}
    return parse_stat(await _run(conn, stat_command(paths)))


async def summarise(conn, path: str) -> Optional[Tuple[int, int]]:
    try:
        return parse_summary(await _run(conn, summary_command(path)))
    except (RemoteOpError, ValueError):
        return None


async def current_size(conn, path: str, is_dir: bool) -> Optional[int]:
    try:
        return parse_size(await _run(conn, size_command(path, is_dir)), is_dir)
    except (RemoteOpError, ValueError):
        return None
