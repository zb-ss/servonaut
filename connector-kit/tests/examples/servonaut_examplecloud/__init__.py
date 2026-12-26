"""Example Cloud for Servonaut."""
from servonaut_connector import Connector, Server, bearer, by_page

connector = Connector(__name__)
api = connector.api(
    "https://api.examplecloud.test/v1",
    auth=bearer("token"),
    paging=by_page(page_param="page", size_param="per_page", per_page=100),
)
state = connector.states({"active": "running", "off": "stopped", "new": "pending", "stopping": "shutting-down"})
ACTIONS = {"start": "power_on", "stop": "shutdown", "reboot": "reboot"}


def server(item: dict) -> Server:
    return Server(
        id=str(item["id"]), name=item["name"], state=state(item["status"]),
        type=item.get("size"), region=item.get("region"), public_ip=item.get("ipv4"),
        tags={tag: "" for tag in item.get("tags", [])},
    )


@connector.list_servers
def list_servers():
    for region in connector.setting("regions") or ["fra1", "sgp1"]:
        with connector.scope(region):
            for item in api.items("/servers", "servers", params={"region": region}):
                yield server(item)


@connector.server_state
def server_state(id: str) -> str:
    return state(api.get(f"/servers/{id}")["server"]["status"])


@connector.power
def power(id: str, action: str) -> None:
    api.post(f"/servers/{id}/actions", {"type": ACTIONS[action]})
