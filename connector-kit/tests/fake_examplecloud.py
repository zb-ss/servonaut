"""What an author writes for a stand-in of the simple example's provider."""

from __future__ import annotations

import json

from servonaut_connector.testing import FakeProvider, FakeReply, serve

_ACTIONS = {"power_on": "start", "shutdown": "stop", "reboot": "reboot"}


class FakeExampleCloud(FakeProvider):
    accounts = (
        {"EXAMPLECLOUD_TOKEN": "fake-token-one-0123456789"},
        {"EXAMPLECLOUD_TOKEN": "fake-token-two-9876543210"},
    )
    credential_names = ("EXAMPLECLOUD_TOKEN",)
    credential_in = ("header:authorization",)
    states = {"running": "active", "stopped": "off", "pending": "new", "shutting-down": "stopping"}
    parts = ("fra1", "sgp1")

    def render(self, server):
        return {
            "id": int(server.id), "name": server.name, "status": self.word(server),
            "region": server.part, "ipv4": server.public_ip, "size": "s-1", "tags": ["web"],
        }

    def routes(self, request, account):
        pieces = request.path.strip("/").split("/")  # v1, servers, id, actions
        if request.method == "POST" and pieces[-1] == "actions":
            action = _ACTIONS[json.loads(request.body)["type"]]
            done = self.apply_power(account, pieces[2], action)
            return FakeReply(202, {"action": {"status": "in-progress"}}) if done else None
        if pieces == ["v1", "servers"]:
            found = self.servers(account, request.query.get("region"))
            number, size = int(request.query["page"]), int(request.query["per_page"])
            page = found[(number - 1) * size:number * size]
            return FakeReply(200, {"servers": [self.render(item) for item in page]})
        server = self.find(account, pieces[-1])
        return FakeReply(200, {"server": self.render(server)}) if server else None


if __name__ == "__main__":
    serve(FakeExampleCloud)
