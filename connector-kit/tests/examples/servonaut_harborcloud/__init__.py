"""Harbor Cloud for Servonaut."""
import hashlib
import hmac
import time

from servonaut_connector import (
    Connector,
    ProviderError,
    Server,
    RequestToSign,
    by_cursor,
    signed,
)

connector = Connector(__name__)


def sign(request: RequestToSign) -> None:
    """HMAC-SHA256 over method, path with query, time and the hash of the body (docs: "Authentication")."""
    stamp = str(int(time.time()))
    text = "\n".join([request.method, request.path_and_query, stamp, hashlib.sha256(request.body).hexdigest()])
    key = connector.setting("secret_key").encode()
    request.headers["X-Access-Key"] = connector.setting("access_key")
    request.headers["X-Timestamp"] = stamp
    request.headers["X-Signature"] = hmac.new(key, text.encode(), hashlib.sha256).hexdigest()


api = connector.api(
    "https://api.harborcloud.test/v2",
    auth=signed(sign),
    paging=by_cursor(cursor_param="marker", next_field="next_marker", size_param="limit", per_page=200),
    retry_after="X-RateLimit-Reset", retry_after_is="timestamp",   # this provider sends a Unix time, not seconds
    requests_per_second=5,                                     # docs: "Limits", 300 requests a minute
)
state = connector.states({
    "RUNNING": "running", "STOPPED": "stopped", "CREATING": "pending", "STARTING": "pending",
    "REBOOTING": "pending", "STOPPING": "shutting-down", "DELETED": "terminated",
})


def server(zone: str, item: dict) -> Server:
    nic = (item.get("nics") or [{}])[0]
    return Server(
        id=f"{zone}.{item['uuid']}",   # ids repeat per zone (docs: "Instances"), so the zone is part of the id
        name=item["display_name"], state=state(item["state"]), type=item["flavor"], region=zone,
        public_ip=nic.get("public_ipv4"), private_ip=nic.get("private_ipv4"),
        ssh_username=item.get("default_user"), tags=item.get("labels", {}),
    )


@connector.list_servers
def list_servers():
    zones = connector.setting("zones") or [zone["id"] for zone in api.get("/zones")["zones"]]
    for zone in zones:
        with connector.scope(zone):
            for item in api.items(f"/zones/{zone}/instances", "instances"):
                yield server(zone, item)


def place(id: str) -> tuple[str, str]:
    zone, _, uuid = id.partition(".")
    if not uuid:
        raise ProviderError("not_found", "There is no such server.")
    return zone, uuid


@connector.server_state
def server_state(id: str) -> str:
    zone, uuid = place(id)
    return state(api.get(f"/zones/{zone}/instances/{uuid}")["instance"]["state"])


@connector.power
def power(id: str, action: str) -> None:
    zone, uuid = place(id)
    api.post(f"/zones/{zone}/instances/{uuid}/{action}")   # "stop" is a graceful shutdown at this provider
