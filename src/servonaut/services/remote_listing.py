"""Listing a remote folder over SSH, shared by the file panes and the folder tree.

Moved out of ``widgets/remote_tree.py`` without changing behaviour: the sudo
retry, symlink resolution, literal-path handling and the classification of a
refused login are the same as the tree always had. Entries gain one additive
key, ``modified``.
"""

from __future__ import annotations

import asyncio
import logging
import re
from typing import List, Optional, TYPE_CHECKING

from servonaut.services.bw_key_notice import bw_key_notice
from servonaut.services.ssh_host_keys import SSH_FAILURE_EXIT_CODE
from servonaut.utils.remote_shell import posix_command, shell_path
from servonaut.utils.ssh_utils import is_ssh_own_login_refusal

if TYPE_CHECKING:
    from servonaut.services.remote_session import RemoteSession

logger = logging.getLogger(__name__)


class RemoteLoginRefusedError(RuntimeError):
    """ssh itself refused the login (its exit code 255 and its own refusal line)."""


class RemoteCredentialError(RemoteLoginRefusedError):
    """Why the server's Bitwarden key was not used, shown as it is when ssh then refuses the login."""


class _ListingError(str):
    """A failed listing's error text, with the exit code (255: ssh itself failed)."""

    returncode: Optional[int] = None


def _listing_error(text: str, returncode: int) -> str:
    error = _ListingError(text)
    error.returncode = returncode
    return error


class RemoteListing:
    """Lists remote folders through a :class:`RemoteSession`."""

    def __init__(self, session: "RemoteSession", *, literal_paths: bool = False) -> None:
        self._session = session
        self.literal_paths = literal_paths

    async def list_async(self, path: str) -> List[dict]:
        """List *path* off the event loop (resolving the vault credential first)."""
        await self._session.ensure_resolved()
        loop = asyncio.get_event_loop()
        try:
            return await loop.run_in_executor(None, lambda: self.list(path))
        except RuntimeError:
            if self._session.login_refused:
                self._session.drop_refused_key()
            raise

    def _run(self, remote_command: str) -> tuple:
        return self._session.run(
            remote_command, binary=self.literal_paths, full_error=self.literal_paths,
        )

    def list(self, path: str) -> List[dict]:
        """Fetch directory contents via SSH ls command.

        Args:
            path: Directory path to list.

        Returns:
            List of entry dictionaries with keys: name, type, size, permissions.

        Raises:
            RuntimeError: If SSH command fails or times out.
        """
        safe_path = shell_path(path)

        logger.debug("Fetching directory contents: %s", path)

        flags = '-lab' if self.literal_paths else '-la'
        command = f'ls {flags} {safe_path}'
        portable = False
        if self.literal_paths:
            stdout, error_msg, portable = self._read_literal_listing(safe_path)
        else:
            stdout, error_msg = self._run(command)
        if error_msg is not None:
            # Only ssh itself (exit 255, its own line) refuses a login; a
            # remote error can contain the same words.
            login_refused = is_ssh_own_login_refusal(
                error_msg, ssh_failed=getattr(error_msg, "returncode", None) == SSH_FAILURE_EXIT_CODE,
            )
            if login_refused:
                self._session.login_refused = True
            # EFS / NFS shares and other root-owned mounts are commonly
            # unreadable by the login user (ec2-user / ubuntu). Retry once with
            # non-interactive sudo — read-only, and `-n` never prompts, so it
            # fails fast where passwordless sudo isn't available and we fall
            # back to the original "Permission denied" message.
            # A refused login is not fixed by sudo and must not cost a second connection.
            if "permission denied" in error_msg.lower() and not login_refused:
                if self.literal_paths:
                    sudo_out, sudo_err, sudo_portable = self._read_literal_listing(safe_path, sudo=True)
                else:
                    sudo_out, sudo_err = self._run(f'sudo -n ls {flags} {safe_path}')
                    sudo_portable = False
                if sudo_err is None:
                    stdout, error_msg = sudo_out, None
                    portable = sudo_portable
            if error_msg is not None:
                notice = bw_key_notice(self._session.bw_key_reason) if login_refused else None
                if notice:
                    raise RemoteCredentialError(notice)
                if login_refused:
                    raise RemoteLoginRefusedError(str(error_msg))
                raise RuntimeError(error_msg)

        if portable:
            return self._parse_portable_listing(stdout, path)

        if self.literal_paths and re.match(r'^[bcdlps-][rwxstST-]{9}[.+@]?\s', stdout):
            raise RuntimeError('Not a directory: enter a folder location')
        return self._resolve_symlinks(self._parse_ls_output(stdout, path), safe_path)

    def _read_literal_listing(self, safe_path: str, *, sudo: bool = False) -> tuple:
        prefix = 'sudo -n ' if sudo else ''
        stdout, error = self._run(prefix + self._literal_listing_command(safe_path))
        unsupported = error and re.search(
            r'''(?mi)^ls:\s+(?:invalid|illegal|unrecognized|unknown) option(?: --|:)?\s+['"`-]*b\b''', error,
        )
        if unsupported:
            stdout, error = self._run(prefix + self._portable_listing_command(safe_path))
        return stdout, error, bool(unsupported)

    @staticmethod
    def _literal_listing_command(safe_path: str) -> str:
        """A successful ls of a file must never validate it as a folder."""
        return posix_command(
            f'if [ -d {safe_path} ]; then cd {safe_path} && ls -lab .; '
            f'elif [ -e {safe_path} ] || [ -L {safe_path} ]; then '
            'printf "%s\\n" "Not a directory" >&2; exit 1; '
            f'else ls -ld {safe_path} >&2; exit 1; fi'
        )

    @staticmethod
    def _portable_listing_command(safe_path: str) -> str:
        """BusyBox-compatible NUL records; never parse a filename from ls text."""
        return posix_command(
            f'cd {safe_path} && ls -a . >/dev/null && {{ '
            'printf "%s\\0" servonaut-paths-v1; '
            'for f in ./* ./.[!.]* ./..?*; do '
            'if [ -e "$f" ] || [ -L "$f" ]; then '
            'if [ -d "$f" ]; then kind=directory; '
            'elif [ -f "$f" ]; then kind=file; else kind=other; fi; '
            'if [ -L "$f" ]; then link=1; else link=0; fi; '
            'printf "%s\\0%s\\0%s\\0" "$kind" "${f#./}" "$link"; '
            'fi; done; }'
        )

    def _parse_portable_listing(self, output: str, parent_path: str) -> List[dict]:
        fields = output.split('\0')
        if fields[0] != 'servonaut-paths-v1' or fields[-1] or (len(fields) - 2) % 3:
            raise RuntimeError('The server returned an invalid folder listing')
        entries = []
        for offset in range(1, len(fields) - 1, 3):
            kind, name, link = fields[offset:offset + 3]
            if kind not in {'directory', 'file', 'other'} or link not in {'0', '1'}:
                raise RuntimeError('The server returned an invalid folder entry')
            if self._valid_basename(name):
                entries.append(dict(
                    name=name, path=parent_path.rstrip('/') + '/' + name,
                    type=kind, size='?', permissions='', modified='', symlink=link == '1',
                ))
        return sorted(entries, key=lambda entry: (entry['type'] != 'directory', entry['name'].lower()))

    @staticmethod
    def _valid_basename(name: str) -> bool:
        return bool(name) and name not in {'.', '..'} and '/' not in name and '\0' not in name

    def _resolve_symlinks(self, entries: List[dict], safe_path: str) -> List[dict]:
        """Type each symlink by what it points to: a file link becomes a file.

        ``ls -la`` only says "link". Links stay expandable directories unless
        one extra read-only call shows they point at a regular file; if that
        call fails, the listing is kept as it was.
        """
        if not any(e.get('symlink') for e in entries):
            return entries
        if self.literal_paths:
            return self._resolve_literal_symlinks(entries, safe_path)
        stdout, error_msg = self._run(
            f'cd {safe_path} && for f in * .*; do [ -L "$f" ] && [ -f "$f" ] '
            '&& printf "%s\\n" "$f"; done; true'
        )
        if error_msg is not None:
            logger.debug("Could not resolve symlinks in %s: %s", safe_path, error_msg)
            return entries
        file_links = set(stdout.splitlines())
        for entry in entries:
            if entry.get('symlink') and entry['name'] in file_links:
                entry['type'] = 'file'
        entries.sort(key=lambda e: (e['type'] != 'directory', e['name'].lower()))
        return entries

    def _resolve_literal_symlinks(self, entries: List[dict], safe_path: str) -> List[dict]:
        """NUL records keep link names containing newlines unambiguous."""
        stdout, error = self._run(posix_command(
            f'cd {safe_path} && for f in * .*; do if [ -L "$f" ]; then '
            'if [ -d "$f" ]; then printf "directory\\0%s\\0" "$f"; '
            'elif [ -f "$f" ]; then printf "file\\0%s\\0" "$f"; '
            'else printf "other\\0%s\\0" "$f"; fi; fi; done'
        ))
        if error is not None:
            # An unknown target must not become a selectable source folder.
            for entry in entries:
                if entry.get('symlink'):
                    entry['type'] = 'other'
            return entries
        records = stdout.split('\0')
        kinds = dict(zip(records[1::2], records[0::2]))
        for entry in entries:
            if entry.get('symlink'):
                entry['type'] = kinds.get(entry['name'], 'other')
        entries.sort(key=lambda item: (item['type'] != 'directory', item['name'].lower()))
        return entries

    def _parse_ls_output(self, output: str, parent_path: str) -> List[dict]:
        """Parse ls -la output into entry dictionaries.

        Args:
            output: Raw ls -la output.
            parent_path: Parent directory path.

        Returns:
            List of entry dictionaries with keys: name, type, size, permissions, path.
        """
        entries = []
        lines = output.split('\n')

        for line in lines[1:]:  # Skip "total" line
            parts = line.split(None, 8)  # Split on whitespace, max 9 parts
            if len(parts) < 9:
                continue

            permissions = parts[0]
            size = parts[4]
            modified = ' '.join(parts[5:8])
            name = parts[8]

            # Skip . and ..
            if name in ('.', '..'):
                continue

            # Determine type
            is_directory = permissions.startswith('d')
            is_link = permissions.startswith('l')

            # Handle symlinks — strip target, treat as expandable (may be dir)
            link_target = None
            if is_link and ' -> ' in name:
                name, link_target = name.split(' -> ', 1)
            if self.literal_paths:
                name = self._unescape_name(name)
            if not self._valid_basename(name):
                continue

            # Build full path
            full_path = f"{parent_path.rstrip('/')}/{name}"

            # Symlinks start as directories (expandable) so mount points and
            # linked directories (e.g. EFS/NFS) can be navigated;
            # _resolve_symlinks retypes the ones that point at a file.
            entry_type = "directory" if (is_directory or is_link) else "file" if permissions.startswith('-') else "other"

            entries.append({
                'name': name,
                'type': entry_type,
                'size': size,
                'permissions': permissions,
                'modified': modified,
                'path': full_path,
                'symlink': is_link,
            })

        # Sort: directories first, then files, both alphabetically
        entries.sort(key=lambda e: (e['type'] != 'directory', e['name'].lower()))
        return entries

    @staticmethod
    def _unescape_name(name: str) -> str:
        """Decode ls -b escapes without interpreting unescaped Unicode."""
        escapes = {'a': '\a', 'b': '\b', 'f': '\f', 'n': '\n', 'r': '\r', 't': '\t', 'v': '\v'}
        result = bytearray()
        offset = 0
        for match in re.finditer(r'\\([0-3][0-7]{2}|.)', name):
            result.extend(name[offset:match.start()].encode('utf-8'))
            token = match.group(1)
            if len(token) == 3 and token.isdigit():
                result.append(int(token, 8))
            else:
                result.extend(escapes.get(token, token).encode('utf-8'))
            offset = match.end()
        result.extend(name[offset:].encode('utf-8'))
        return result.decode('utf-8', errors='surrogateescape')
