"""Remote file tree widget for browsing SSH server filesystems."""

from __future__ import annotations
import logging
from typing import List, Optional, Dict, TYPE_CHECKING

from rich.text import Text
from textual.widgets import Tree
from textual.widgets.tree import TreeNode
from textual.worker import Worker
from textual.message import Message

from servonaut.i18n import tr
from servonaut.utils.markup import single_line_text
from servonaut.utils.ssh_names import SSHRefusal
from servonaut.services.remote_listing import (  # noqa: F401  (re-exported)
    RemoteCredentialError, RemoteListing, RemoteLoginRefusedError,
)
from servonaut.services.remote_session import RemoteSession

if TYPE_CHECKING:
    from servonaut.services.ssh_service import SSHService
    from servonaut.services.connection_service import ConnectionService

logger = logging.getLogger(__name__)


class RemoteTree(Tree):
    """Tree widget for browsing remote server filesystem via SSH.

    Populates nodes lazily by executing SSH ls commands on node expansion.
    Caches expanded directories to avoid redundant SSH calls.
    """

    DEFAULT_CSS = """
    RemoteTree:ansi:focus > .tree--cursor {
        text-style: underline not bold;
    }
    """

    class LoadState(Message):
        """A directory's settled or pending listing, with its real path."""

        def __init__(self, path: str, loading: bool, error: str = "", empty: bool = False) -> None:
            super().__init__()
            self.path, self.loading, self.error, self.empty = path, loading, error, empty

    def __init__(
        self,
        instance: dict,
        ssh_service: SSHService,
        connection_service: ConnectionService,
        username: str,
        scan_paths: List[str],
        connection_options: Optional[dict] = None,
        connection_timeout: Optional[int] = None,
        literal_paths: bool = False,
        scrub=None,
        bw_key_reason: Optional[str] = None,
        **kwargs
    ) -> None:
        """Initialize remote tree widget.

        Args:
            instance: Instance dictionary with connection details.
            ssh_service: SSH service for building commands.
            connection_service: Connection service for profile resolution.
            username: SSH username for connection.
            scan_paths: List of root paths to display in tree.
            **kwargs: Additional arguments passed to Tree.
        """
        super().__init__(tr("Remote Files"), **kwargs)
        self._scan_paths = scan_paths
        self._current_path = scan_paths[0] if scan_paths else '~'
        self._cache: Dict[str, List] = {}
        self._pending_fetch: dict[Worker, tuple[TreeNode, str, int]] = {}
        self._generation = 0
        self._errors: dict[str, str] = {}
        self._literal_paths = literal_paths
        self._scrub = scrub
        # Connection resolution and listing live in services; the tree only shows them.
        self._session = RemoteSession(
            instance=instance,
            ssh_service=ssh_service,
            connection_service=connection_service,
            username=username,
            app_getter=lambda: self.app,
            connection_options=connection_options,
            connection_timeout=connection_timeout,
            bw_key_reason=bw_key_reason,
        )
        self._listing = RemoteListing(self._session, literal_paths=literal_paths)

    def on_mount(self) -> None:
        """Populate root nodes on mount."""
        root = self.root
        root.expand()

        # Add scan paths as root nodes
        for path in self._scan_paths:
            # Create expandable directory node
            node = root.add(self._label(f"📁 {path}"), expand=False)
            node.data = {"path": path, "type": "directory"}
            node.allow_expand = True

    @property
    def is_listing(self) -> bool:
        return bool(self._pending_fetch)

    def _label(self, text: str) -> Text:
        text = single_line_text(text)
        return Text(single_line_text(self._scrub(text) if self._scrub else text))

    def refresh_labels(self) -> None:
        def visit(node: TreeNode) -> None:
            if node.data:
                data = node.data
                if data.get('type') == 'error':
                    node.set_label(self._label(self._error_label(
                        data['error'], refused=data.get('refused', False),
                        login_refused=data.get('login_refused', False),
                    )))
                    return
                name = data.get('name', data['path'])
                prefix = '📁' if data['type'] == 'directory' else '📄'
                suffix = f" ({self._format_size(data['size'])})" if 'size' in data else ''
                node.set_label(self._label(f'{prefix} {name}{suffix}'))
            for child in node.children:
                visit(child)
        visit(self.root)

    def cancel_loads(self) -> None:
        self._generation += 1
        for worker in self._pending_fetch:
            worker.cancel()
        self._pending_fetch.clear()

    def on_unmount(self) -> None:
        self.cancel_loads()

    def navigate(self, path: str, *, include_scan_paths: bool = False) -> None:
        """Replace the visible roots and invalidate late results."""
        self.cancel_loads()
        self._current_path = path
        self._errors.clear()
        self._cache.pop(path, None)
        self.root.remove_children()
        node = self.root.add(self._label(f'📁 {path}'), data={'path': path, 'type': 'directory'})
        node.allow_expand = True
        if include_scan_paths:
            for extra in self._scan_paths:
                if extra.rstrip('/') != path.rstrip('/'):
                    self.root.add(self._label(f'📁 {extra}'), data={'path': extra, 'type': 'directory'}).allow_expand = True
        self.root.expand()
        node.expand()
        self.move_cursor(node)
        self.call_after_refresh(self._restore_root_cursor, node, self._generation)
        self._load_node(node, path)

    def _restore_root_cursor(self, node: TreeNode, generation: int) -> None:
        if generation == self._generation and self.is_attached and self._node_current(node):
            self.move_cursor(node)

    def retry(self, path: str) -> None:
        def visit(node: TreeNode) -> None:
            if node.data and node.data['path'] == path:
                self._cache.pop(path, None)
                self._load_node(node, path)
            else:
                for child in list(node.children):
                    visit(child)
        visit(self.root)

    def on_tree_node_expanded(self, event: Tree.NodeExpanded) -> None:
        """Handle node expansion by loading directory contents.

        Args:
            event: Node expanded event.
        """
        node = event.node
        if node.data is None:
            return

        path = node.data.get("path")
        if not path:
            return

        self._load_node(node, path)

    def _load_node(self, node: TreeNode, path: str) -> None:
        if any(pending[0] is node for pending in self._pending_fetch.values()):
            return
        node.remove_children()
        self._errors.pop(path, None)
        if path in self._cache:
            self._populate_node_from_cache(node, path)
            self.post_message(self.LoadState(path, self.is_listing, empty=not self._cache[path]))
            return
        node.add(tr('⏳ Loading...')).allow_expand = False
        worker = self.run_worker(
            self._fetch_directory_async(path), name='fetch_dir',
            group='remote_directory', exit_on_error=False,
        )
        self._pending_fetch[worker] = (node, path, self._generation)
        self.post_message(self.LoadState(path, True))

    async def _fetch_directory_async(self, path: str) -> List[dict]:
        return await self._listing.list_async(path)

    def on_worker_state_changed(self, event: Worker.StateChanged) -> None:
        if event.worker not in self._pending_fetch or not event.worker.is_finished:
            return
        node, path, generation = self._pending_fetch.pop(event.worker)
        if generation != self._generation or not self.is_attached or event.worker.is_cancelled or not self._node_current(node):
            return
        node.remove_children()
        error = str(event.worker.error) if event.worker.error else ''
        if error:
            refused = isinstance(event.worker.error, (SSHRefusal, RemoteCredentialError))
            login_refused = isinstance(event.worker.error, RemoteLoginRefusedError)
            self._errors[path] = error
            logger.warning('Could not list remote folder %s: %s', path, error)
            node.add(
                self._label(self._error_label(error, refused=refused, login_refused=login_refused)),
                data={
                    'path': path, 'type': 'error', 'error': error, 'refused': refused,
                    'login_refused': login_refused,
                },
            ).allow_expand = False
            if refused:
                self.app.notify(error, severity='error', markup=False)
        else:
            self._cache[path] = event.worker.result
            self._populate_node_from_cache(node, path)
        self.post_message(self.LoadState(
            path, self.is_listing, error, not error and not self._cache.get(path),
        ))
        self.refresh()

    def _node_current(self, node: TreeNode) -> bool:
        while node is not self.root:
            parent = node.parent
            if parent is None or node not in parent.children:
                return False
            node = parent
        return True

    def _error_label(self, error: str, *, refused: bool = False, login_refused: bool = False) -> str:
        if refused:
            return error
        if login_refused:
            return tr('🔑 Authentication failed')
        if not self._literal_paths:
            return f'❌ {error}'
        lowered = error.lower()
        if 'permission denied' in lowered:
            return tr('🔒 Permission denied')
        if any(word in lowered for word in ('no such file', 'cannot access', 'does not exist', 'not found', 'not a directory')):  # not-ui: matched against ls error text
            return tr('📭 Path not found on server')
        if 'timed out' in lowered:
            return tr('⏱ Connection timed out')
        if 'authentication' in lowered:
            return tr('🔑 Authentication failed')
        if 'connection refused' in lowered:
            return tr('🚫 Connection refused')
        return tr('❌ Could not open this folder.')

    def _populate_node_from_cache(self, node: TreeNode, path: str) -> None:
        """Populate node from cached directory contents.

        Args:
            node: Tree node to populate.
            path: Directory path (cache key).
        """
        entries = self._cache.get(path, [])
        node.remove_children()
        if not entries:
            node.add(tr('📭 Empty directory')).allow_expand = False
        self._add_entries_to_node(node, entries)

    def _add_entries_to_node(self, parent: TreeNode, entries: List[dict]) -> None:
        """Add entries to a tree node.

        Args:
            parent: Parent tree node.
            entries: List of entry dictionaries.
        """
        for entry in entries:
            if entry['type'] == 'directory':
                icon = "📁"
                child = parent.add(self._label(f"{icon} {entry['name']}"), expand=False)
                child.data = {
                    "path": entry['path'],
                    "type": "directory", "name": entry['name'], "verified": True,
                }
                child.allow_expand = True
            else:
                icon = "📄"
                size_str = self._format_size(entry['size'])
                child = parent.add(self._label(f"{icon} {entry['name']} ({size_str})"))
                child.data = {
                    "path": entry['path'],
                    "type": entry['type'], "name": entry['name'], "size": entry['size'],
                }
                child.allow_expand = False

    def _format_size(self, size_str: str) -> str:
        """Format file size for display.

        Args:
            size_str: Size string from ls output.

        Returns:
            Formatted size string.
        """
        try:
            size = int(size_str)
            if size < 1024:
                return f"{size}B"
            elif size < 1024 * 1024:
                return f"{size / 1024:.1f}KB"
            elif size < 1024 * 1024 * 1024:
                return f"{size / (1024 * 1024):.1f}MB"
            else:
                return f"{size / (1024 * 1024 * 1024):.1f}GB"
        except ValueError:
            return size_str
