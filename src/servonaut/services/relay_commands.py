"""Remote command builders for server-to-server copies and on-server copies.

Pure builders in the style of ``remote_file_ops``: every path or name is one
``shell_word`` after ``--`` and nothing read from a listing is ever placed
outside a quoted word. A relayed copy packs on the source (``pack_command``),
streams through this computer and is received into a hidden partial folder on
the target (``receive_command``); ``commit_command`` moves the entry into place
only after both legs succeeded.
"""

from __future__ import annotations

import posixpath
import secrets
from typing import Tuple

from servonaut.services.remote_file_ops import _clean_absolute, validate_name
from servonaut.utils.remote_shell import posix_command, shell_quote, shell_word

PARTIAL_PREFIX = ".servonaut-partial-"
TAR_MISSING_EXIT = 127
TAR_MISSING_TEXT = "tar is not installed"
FIND_MISSING_EXIT = 125
FIND_MISSING_TEXT = "find is not installed"
# tar's own wording when a file grew or changed while it was being read.
PROBE_EXISTS = "exists"
PROBE_ABSENT = "absent"
FILE_CHANGED_MARKER = "file changed as we read it"

_TAR_CHECK = (
    "command -v tar >/dev/null 2>&1 || "
    f"{{ printf '%s\\n' '{TAR_MISSING_TEXT}' >&2; exit {TAR_MISSING_EXIT}; }}"
)
_FIND_CHECK = (
    "command -v find >/dev/null 2>&1 || "
    f"{{ printf '%s\\n' '{FIND_MISSING_TEXT}' >&2; exit {FIND_MISSING_EXIT}; }}"
)
_LINK_TEXT = "The entry is a link; copy the file or folder it points to instead"
_SPECIAL_FILE_TEXT = "the copy holds a device file, which is not accepted"
_FIND_FAILED_TEXT = "could not check the copy for device files"
SAME_FOLDER_TEXT = "The source and the target are the same folder"
_FOLDER_EXISTS_TEXT = "A folder with this name already exists"
_FILE_EXISTS_TEXT = "A file with this name already exists"
_DEST_LINK_TEXT = "A link with this name already exists; remove it first"


def missing_tool_text(exit_code: int) -> str:
    """The text for a missing-tool exit code; empty for any other code."""
    return {
        TAR_MISSING_EXIT: TAR_MISSING_TEXT,
        FIND_MISSING_EXIT: FIND_MISSING_TEXT,
    }.get(exit_code, "")


def _link_check(path: str) -> str:
    """Refuse a top-level link: tar and cp would copy the link, not its content."""
    message = shell_quote(_LINK_TEXT)
    return f"if [ -L {shell_word(path)} ]; then printf '%s\\n' {message} >&2; exit 1; fi"


def _sanitize(partial_dir: str) -> str:
    """Refuse device files and drop setuid/setgid bits from received data.

    The archive owner is dropped on extract, so a kept special bit would hand
    the file to the login user.
    """
    word = shell_word(partial_dir)
    message = shell_quote(_SPECIAL_FILE_TEXT)
    return (
        f"{{ if ! device=$(find {word} \\( -type b -o -type c \\) -print -quit); then "
        f"printf '%s\\n' {shell_quote(_FIND_FAILED_TEXT)} >&2; false; "
        f"elif [ -n \"$device\" ]; then "
        f"printf '%s\\n' {message} >&2; false; "
        f"else find {word} ! -type l \\( -perm -4000 -o -perm -2000 \\) "
        f"-exec chmod ug-s -- {{}} +; fi; }}"
    )


def _dest_folder(dest_dir: str) -> str:
    """The destination folder; the root is allowed here (never as a source or rm target)."""
    if isinstance(dest_dir, str) and dest_dir and set(dest_dir) == {"/"}:
        return "/"
    return _clean_absolute(dest_dir, "target folder")


def partial_name() -> str:
    """A fresh hidden folder name for one incoming item."""
    return PARTIAL_PREFIX + secrets.token_hex(8)


def partial_path(dest_dir: str, partial: str) -> str:
    """The partial folder inside *dest_dir*."""
    if not partial.startswith(PARTIAL_PREFIX):
        raise ValueError("Not a partial folder name")
    validate_name(partial)
    return posixpath.join(_dest_folder(dest_dir), partial)


def staged_path(dest_dir: str, partial: str, name: str) -> str:
    """Where the entry *name* sits inside the partial folder."""
    return posixpath.join(partial_path(dest_dir, partial), validate_name(name))


def _split_source(source_path: str) -> Tuple[str, str]:
    cleaned = _clean_absolute(source_path, "source path")
    folder, name = posixpath.split(cleaned)
    return folder or "/", validate_name(name)


def pack_command(source_path: str) -> str:
    """Write the source entry as a tar stream on stdout."""
    folder, name = _split_source(source_path)
    link = _link_check(posixpath.join(folder, name))
    return posix_command(
        f"{_TAR_CHECK}; {link}; tar -C {shell_word(folder)} -cf - -- "
        # Anchored: bsdtar reads an operand starting with '@' as an archive.
        f"{shell_word('./' + name)}"
    )


def _guard(partial_dir: str) -> str:
    """Create the partial folder (fails on a collision) and clean up on a signal."""
    word = shell_word(partial_dir)
    trap_body = shell_quote(f"rm -rf -- {word}")
    # Mode 700: tar restores setuid bits while extracting, and the sanitising
    # pass only runs after the stream, so no other local user may enter meanwhile.
    return f"mkdir -m 700 -- {word} || exit 1; trap {trap_body} HUP INT TERM"


def _finish(partial_dir: str) -> str:
    word = shell_word(partial_dir)
    return f'rc=$?; [ "$rc" -eq 0 ] || rm -rf -- {word}; exit "$rc"'


def receive_command(dest_dir: str, partial: str) -> str:
    """Extract a tar stream from stdin into a new partial folder."""
    pdir = partial_path(dest_dir, partial)
    return posix_command(
        f"{_TAR_CHECK}; {_FIND_CHECK}; {_guard(pdir)}; "
        f"tar -C {shell_word(pdir)} -xpof - && {_sanitize(pdir)}; {_finish(pdir)}"
    )


def stage_copy_command(source_path: str, dest_dir: str, partial: str) -> str:
    """Copy a source entry into a new partial folder on the same server."""
    source = _clean_absolute(source_path, "source path")
    validate_name(posixpath.basename(source))
    pdir = partial_path(dest_dir, partial)
    link = _link_check(source)
    return posix_command(
        f"{link}; {_guard(pdir)}; cp -a -- {shell_word(source)} {shell_word(pdir + '/')}; "
        f"{_finish(pdir)}"
    )


def _place_script(src: str, dst: str, merge: str, move: str) -> str:
    """Pick merge, move or an error from what *src* and *dst* are."""
    src_dir = f"[ -d {shell_word(src)} ] && [ ! -L {shell_word(src)} ]"
    dst_dir = f"[ -d {shell_word(dst)} ] && [ ! -L {shell_word(dst)} ]"
    dst_any = f"{{ [ -e {shell_word(dst)} ] || [ -L {shell_word(dst)} ]; }}"
    dst_link = (
        f"if [ -L {shell_word(dst)} ]; then "
        f"printf '%s\\n' '{_DEST_LINK_TEXT}' >&2; exit 1; fi; "
    )
    return (
        f"{dst_link}"
        f"if {dst_dir}; then "
        f"if {src_dir}; then {merge}; "
        f"else printf '%s\\n' '{_FOLDER_EXISTS_TEXT}' >&2; exit 1; fi; "
        f"elif {src_dir} && {dst_any}; then "
        f"printf '%s\\n' '{_FILE_EXISTS_TEXT}' >&2; exit 1; "
        f"else {move}; fi"
    )


def commit_command(dest_dir: str, partial: str, name: str) -> str:
    """Move the received entry into place, then drop the partial folder."""
    pdir = partial_path(dest_dir, partial)
    entry = validate_name(name)
    src = posixpath.join(pdir, entry)
    dst = posixpath.join(_dest_folder(dest_dir), entry)
    merge = f"cp -a -- {shell_word(src + '/.')} {shell_word(dst + '/')} || exit 1"
    move = f"mv -f -- {shell_word(src)} {shell_word(dst)} || exit 1"
    return posix_command(
        f"{_place_script(src, dst, merge, move)}; rm -rf -- {shell_word(pdir)}"
    )


def same_folder_probe_command(source_path: str, partial: str) -> str:
    """Print 'exists' when the partial folder is visible beside the source.

    Run on the SOURCE server: when two fleet entries share storage, the
    destination's partial folder is then seen next to the source entry.
    """
    folder, _name = _split_source(source_path)
    if not partial.startswith(PARTIAL_PREFIX):
        raise ValueError("Not a partial folder name")
    probe = shell_word(posixpath.join(folder, validate_name(partial)))
    return posix_command(
        f"if [ -e {probe} ] || [ -L {probe} ]; then "
        f"printf '%s\\n' {shell_quote(PROBE_EXISTS)}; "
        f"else printf '%s\\n' {shell_quote(PROBE_ABSENT)}; fi"
    )


def discard_command(dest_dir: str, partial: str) -> str:
    """Remove the partial folder."""
    return posix_command(f"rm -rf -- {shell_word(partial_path(dest_dir, partial))}")


def move_in_place_command(source_path: str, dest_dir: str) -> str:
    """Move an entry into *dest_dir* on the same server (merging folders)."""
    source = _clean_absolute(source_path, "source path")
    name = validate_name(posixpath.basename(source))
    dst = posixpath.join(_dest_folder(dest_dir), name)
    merge = (
        f"cp -a -- {shell_word(source + '/.')} {shell_word(dst + '/')} "
        f"&& rm -rf -- {shell_word(source)} || exit 1"
    )
    move = f"mv -f -- {shell_word(source)} {shell_word(dst)} || exit 1"
    return posix_command(_place_script(source, dst, merge, move))
