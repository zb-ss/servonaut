"""One journey's computer with the pretend marketplace, and what is on it."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, Callable, Optional

from e2e.harness import fleet
from e2e.harness.fake_providers import contract
from e2e.harness.marketplace import Marketplace
from e2e.harness.seed import HomeSeeder
from e2e.harness.terminal import Conversation

_WAIT_SECONDS = 15.0


class MarketWorld:
    """A home, the marketplace, and the commands run against them."""

    def __init__(self, journey: Any, cli: Callable, command: list[str]) -> None:
        self.journey, self._cli, self._command = journey, cli, command
        self.sandbox = journey.new_sandbox()
        self.market = Marketplace(self.sandbox.base / "market")
        self.market.arm(journey.child_env(self.sandbox))
        self.providers: Any = None

    @classmethod
    def open(
        cls, journey: Any, fake_cloud: Any, providers: Any, cli: Callable,
        command: list[str], **config: Any,
    ) -> "MarketWorld":
        from servonaut.config.schema import ConnectorsConfig

        world = cls(journey, cli, command)
        world.market.start()
        world.providers = providers
        journey.env_overrides.update(world.market.child_env())
        contract.seed_fleet(providers.contract, ssh_port=22)
        seeder = HomeSeeder(world.sandbox.home, api_url=fake_cloud.url)
        seeder.cache(fleet.cache_rows(fleet.APP_1), fresh=True)
        seeder.config(
            connectors=ConnectorsConfig(package_index_url=world.market.index_url), **config,
        )
        return world

    def close(self) -> None:
        self.market.stop()

    @property
    def root(self) -> Path:
        return self.journey.ctx.root

    # -- running -------------------------------------------------------------

    def run(self, *arguments: str) -> Any:
        """``servonaut connector …`` without a terminal."""
        return self._cli(self.sandbox, "connector", *arguments)

    def talk(self, *arguments: str) -> Conversation:
        """``servonaut connector …`` on a terminal; the app itself without arguments."""
        tail = ["connector", *arguments] if arguments else []
        return Conversation(
            [*self._command, *tail], env=self.journey.child_env(self.sandbox),
            cwd=self.sandbox.base,
        )

    def install(self) -> None:
        from e2e.harness.fake_registry import connector

        with self.talk("install", connector.FAMILY) as app:
            app.expect("[y/N] ")
            app.send("y")
            assert app.finish() == 0, app.text

    def add_account(self, label: str = "lab") -> str:
        """``connector account add`` for the fake provider's first account."""
        from e2e.harness.fake_registry import connector

        token = self.sandbox.home / f"{label}.token"
        token.write_text(
            self.providers.contract.get(contract.PRIMARY_ACCOUNT).token, encoding="utf-8",
        )
        with self.talk("account", "add", connector.FAMILY, "--label", label) as app:
            app.expect("API address (required): ")
            app.send(f"{self.market_api}")
            app.expect("Token (required): ")
            app.send(f"file:{token}")
            assert app.finish() == 0, app.text
        # A real terminal makes getpass open /dev/tty; nothing else may have left.
        escapes = self.journey.take_escapes()
        assert all(
            (e.get("kind"), e.get("target")) == ("filesystem", "open /dev/tty")
            for e in escapes
        ), escapes
        return app.text

    @property
    def market_api(self) -> str:
        """The address of the fake provider the connector talks to."""
        return self.providers.contract_url

    def wait_until(self, predicate: Callable[[], Any], what: str) -> None:
        deadline = time.monotonic() + _WAIT_SECONDS
        while not predicate():
            if time.monotonic() > deadline:
                raise AssertionError(f"timed out after {_WAIT_SECONDS:.0f}s waiting for {what}")
            time.sleep(0.05)

    # -- what is listed ------------------------------------------------------

    def listing(self) -> str:
        """``list_instances`` of a new agent server."""
        return self.ask("list_instances")

    def ask(self, tool: str, **arguments: Any) -> str:
        """One call of a new agent server."""
        import asyncio

        from e2e.harness.processes import mcp_session

        async def one() -> str:
            async with mcp_session(
                self._command, env=self.journey.child_env(self.sandbox),
                cwd=self.sandbox.base,
                stderr_path=self.journey.staging / "agent.stderr.log",
                armed_log=self.journey.armed_log,
            ) as session:
                return await session.call(tool, arguments)

        self.journey.staging.mkdir(parents=True, exist_ok=True)
        return asyncio.run(one())

    @staticmethod
    def shown(listing: str) -> set[str]:
        """The names of the connector's servers in a listing."""
        return {
            line.split()[0] for line in listing.splitlines()
            if line.strip() and "journeycloud" in line.lower() and not line.startswith("Warning")
        }

    def servers(self) -> set[str]:
        listing = self.listing()
        found = self.shown(listing)
        assert found, listing
        return found

    # -- what is on the disk -------------------------------------------------

    @property
    def data(self) -> Path:
        return self.sandbox.home / ".servonaut" / "connectors"

    def config(self) -> dict:
        return json.loads((self.sandbox.home / ".servonaut" / "config.json").read_text())

    def installed_record(self) -> Optional[dict]:
        try:
            stored = json.loads((self.data / "installed.json").read_text())
        except FileNotFoundError:
            return None
        records = stored["connectors"] if isinstance(stored, dict) else stored
        records = list(records.values()) if isinstance(records, dict) else records
        return records[0] if records else None

    def releases(self) -> list[Path]:
        return sorted(
            path for path in (self.data / "releases").glob("*/*")
            if path.is_dir() and not path.name.endswith(".use")
        )

    def left_over(self, *parts: str) -> set[str]:
        """The folders below the connectors folder, or below *parts* of it."""
        folder = self.data.joinpath(*parts)
        try:
            return {path.name for path in folder.iterdir() if path.is_dir()}
        except FileNotFoundError:
            return set()
