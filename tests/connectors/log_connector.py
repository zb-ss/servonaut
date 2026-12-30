"""The hostile connector, sending what the MCP client would quote in the log.

Before it answers a listing it sends a request and a notification that fail the
client's checks, and a line that is no message. Each carries a marker.
"""

from __future__ import annotations

import sys
from pathlib import Path

# Started in isolated mode, which leaves the script's own folder out.
sys.path.insert(0, str(Path(__file__).parent))

import hostile_connector  # noqa: E402

MARKER = "[red]ZQMARK[/red]"
_answer = hostile_connector.answer


def answer(message: dict) -> None:
    params = message.get("params") or {}
    if params.get("name") == "servonaut_list_servers":
        hostile_connector.send({
            "jsonrpc": "2.0", "id": "p1", "method": "ping",
            "params": {"_meta": {"progressToken": {"m": MARKER}}},
        })
        hostile_connector.send({
            "jsonrpc": "2.0", "method": "notifications/progress",
            "params": {"progressToken": {"m": MARKER}},
        })
        hostile_connector.write(f"not a message {MARKER}\n".encode("utf-8"))
    _answer(message)


if __name__ == "__main__":
    hostile_connector.answer = answer
    hostile_connector.main()
