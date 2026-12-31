"""Custom server service for managing non-AWS servers."""

from __future__ import annotations

import logging
from typing import List, Optional

from servonaut.config.manager import ConfigManager
from servonaut.config.schema import ConnectorsConfig, CustomServer, HiddenCustomServer
from servonaut.connectors.hand_added import Pair, dismissed_key
from servonaut.services.interfaces import CustomServerServiceInterface
from servonaut.utils.ssh_option_policy import option_entries

logger = logging.getLogger(__name__)


class CustomServerService(CustomServerServiceInterface):
    """CRUD service for custom (non-AWS) server entries stored in config."""

    def __init__(self, config_manager: ConfigManager) -> None:
        """Initialize the custom server service.

        Args:
            config_manager: Configuration manager instance.
        """
        self._config_manager = config_manager

    def add_server(self, server: CustomServer) -> None:
        """Add a custom server to config and persist.

        Args:
            server: CustomServer instance to add.

        Raises:
            ValueError: If a server with the same name already exists.
        """
        config = self._config_manager.get()
        if any(s.name == server.name for s in config.custom_servers):
            raise ValueError(f"Custom server '{server.name}' already exists")
        config.custom_servers.append(server)
        self._config_manager.save(config)
        logger.info("Added custom server: %s (%s)", server.name, server.host)

    def remove_server(self, name: str) -> bool:
        """Remove a custom server by name and persist.

        Args:
            name: Server name to remove.

        Returns:
            True if found and removed, False otherwise.
        """
        config = self._config_manager.get()
        original_count = len(config.custom_servers)
        config.custom_servers = [s for s in config.custom_servers if s.name != name]
        if len(config.custom_servers) == original_count:
            return False
        self._config_manager.save(config)
        logger.info("Removed custom server: %s", name)
        return True

    def update_server(self, name: str, server: CustomServer) -> bool:
        """Replace a custom server entry by name (preserving order) and persist.

        Args:
            name: Existing server name to replace.
            server: New CustomServer data.

        Returns:
            True if found and updated, False otherwise.

        Raises:
            ValueError: If renaming to a name already used by another server.
        """
        config = self._config_manager.get()
        for idx, existing in enumerate(config.custom_servers):
            if existing.name == name:
                if server.name != name and any(
                    other_idx != idx and other.name == server.name
                    for other_idx, other in enumerate(config.custom_servers)
                ):
                    raise ValueError(f"Custom server '{server.name}' already exists")
                config.custom_servers[idx] = server
                self._config_manager.save(config)
                logger.info("Updated custom server: %s -> %s", name, server.name)
                return True
        return False

    def list_servers(self) -> List[CustomServer]:
        """Return all custom servers from config.

        Returns:
            List of CustomServer instances.
        """
        return self._config_manager.get().custom_servers

    def get_server(self, name: str) -> Optional[CustomServer]:
        """Get a custom server by name.

        Args:
            name: Server name to look up.

        Returns:
            CustomServer if found, None otherwise.
        """
        for server in self._config_manager.get().custom_servers:
            if server.name == name:
                return server
        return None

    def to_instance_dict(self, server: CustomServer) -> dict:
        """Convert a CustomServer to instance dict format.

        Args:
            server: CustomServer to convert.

        Returns:
            Instance dictionary compatible with app.instances format.
        """
        return {
            'id': f'custom-{server.name}',
            'name': server.name,
            'type': 'custom',
            'state': 'unknown',
            'public_ip': server.host,
            'private_ip': server.host,
            'region': server.provider or 'custom',
            'key_name': server.ssh_key,
            'ssh_key': server.ssh_key,
            'provider': server.provider or 'custom',
            'group': server.group,
            'tags': server.tags,
            'port': server.port,
            'username': server.username,
            'is_custom': True,
            'extra_ssh_options': option_entries(server.extra_ssh_options),
        }

    def hide(self, pair: Pair) -> None:
        """Leave the hand-added server of *pair* out of listings.

        Only the config's list of hidden servers is written; the entry itself
        stays as it is. See ``connectors.hand_added.hidden_custom_ids`` for
        when a listing shows it all the same.
        """
        hidden = HiddenCustomServer(pair.name, pair.family, pair.server_id)

        def change(section: ConnectorsConfig) -> None:
            if hidden not in section.hidden_custom_servers:
                section.hidden_custom_servers.append(hidden)

        self._config_manager.update_connectors(change)

    def show_again(self, name: str) -> None:
        """List the hand-added server *name* again, whatever it was hidden for."""

        def change(section: ConnectorsConfig) -> None:
            section.hidden_custom_servers = [
                item for item in section.hidden_custom_servers if item.name != name
            ]

        self._config_manager.update_connectors(change)

    def keep_both(self, pair: Pair) -> None:
        """List both servers of *pair* and do not offer to hide one again."""
        key = dismissed_key(pair.name, pair.family, pair.server_id)
        hidden = HiddenCustomServer(pair.name, pair.family, pair.server_id)

        def change(section: ConnectorsConfig) -> None:
            if key not in section.dismissed_matches:
                section.dismissed_matches.append(key)
            section.hidden_custom_servers = [
                item for item in section.hidden_custom_servers if item != hidden
            ]

        self._config_manager.update_connectors(change)

    def list_as_instances(self) -> List[dict]:
        """Return all custom servers as instance dicts.

        Hidden ones included: what a listing leaves out depends on the other
        servers it shows, so the listing decides (``connectors.hand_added``).

        Returns:
            List of instance dictionaries.
        """
        return [self.to_instance_dict(s) for s in self.list_servers()]
