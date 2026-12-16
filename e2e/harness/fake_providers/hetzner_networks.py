"""State transitions for a single project in the fake Hetzner Networks API."""

from __future__ import annotations

from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network
from typing import Iterable

MAX_NETWORK_PREFIX_LENGTH = 24
MAX_SUBNET_PREFIX_LENGTH = 30


class NetworkProblem(ValueError):
    def __init__(self, message: str, *, code: str = "invalid_input", status: int = 422) -> None:
        super().__init__(message)
        self.code = code
        self.status = status


@dataclass(frozen=True)
class SeedNetworkMember:
    id: int
    ip: str
    subnet: str
    type: str = "server"
    alias_ips: tuple[str, ...] = ()


def network_json(network_id: int, name: str, ip_range: str, created: str) -> dict:
    return {
        "id": network_id,
        "name": name,
        "ip_range": ip_range,
        "created": created,
        "subnets": [],
        "routes": [],
        "servers": [],
        "load_balancers": [],
        "protection": {"delete": False},
        "expose_routes_to_vswitch": False,
        "labels": {},
    }


def subnet_json(network: dict, ip_range: str, network_zone: str, subnet_type: str) -> dict:
    return {
        "type": subnet_type,
        "ip_range": ip_range,
        "network_zone": network_zone,
        "gateway": str(IPv4Network(network["ip_range"]).network_address + 1),
        "vswitch_id": None,
    }


class Networks:
    """Project-local resource and membership tables, protected by the project's lock."""

    def __init__(self) -> None:
        self.by_id: dict[int, dict] = {}
        self.members: dict[int, dict[tuple[str, int], dict]] = {}
        self.member_page_size = 25
        self.skip_member_page = False
        self.reject_next_subnet_removal = False
        self.next_attach = "ready"
        self.pending_attach: dict[tuple[int, int], int] = {}

    def add(self, network: dict) -> None:
        self.by_id[network["id"]] = network
        self.members[network["id"]] = {}

    def require(self, network_id: int) -> dict:
        try:
            return self.by_id[network_id]
        except KeyError as exc:
            raise NetworkProblem("network not found", code="not_found", status=404) from exc

    def seed_members(
        self, network: dict, seeds: Iterable[SeedNetworkMember], servers: dict[int, dict]
    ) -> None:
        for seed in seeds:
            server = servers[seed.id] if seed.type == "server" else None
            self.add_member(network, seed, server, "ok")

    def add_member(
        self, network: dict, seed: SeedNetworkMember, server: dict | None, status: str
    ) -> None:
        member = {
            "id": seed.id,
            "type": seed.type,
            "ip": seed.ip,
            "subnet": seed.subnet,
            "alias_ips": list(seed.alias_ips),
            "status": status,
        }
        self.members[network["id"]][seed.type, seed.id] = member
        if server and status == "ok":
            self.publish_member(network, server, member)
        elif seed.type == "load_balancer":
            network["load_balancers"].append(seed.id)

    @staticmethod
    def publish_member(network: dict, server: dict, member: dict) -> None:
        network["servers"].append(server["id"])
        subnet = next(s for s in network["subnets"] if s["ip_range"] == member["subnet"])
        server["private_net"].append({
            "network": network["id"], "ip": member["ip"], "alias_ips": member["alias_ips"],
            "mac_address": "02:00:00:00:00:01", "gateway": subnet["gateway"],
        })

    def detach(self, network: dict, server: dict) -> None:
        network_id, server_id = network["id"], server["id"]
        del self.members[network_id]["server", server_id]
        self.pending_attach.pop((network_id, server_id), None)
        if server_id in network["servers"]:
            network["servers"].remove(server_id)
        server["private_net"] = [item for item in server["private_net"] if item["network"] != network_id]

    def delete(self, network: dict, servers: dict[int, dict]) -> None:
        if network["protection"]["delete"]:
            raise NetworkProblem("network is protected", code="protected", status=403)
        network_id = network["id"]
        for kind, member_id in list(self.members[network_id]):
            if kind == "server":
                self.detach(network, servers[member_id])
        del self.members[network_id]
        del self.by_id[network_id]

    def change_subnet(self, network: dict, verb: str, body: dict) -> None:
        cidr = IPv4Network(body["ip_range"])
        subnets = network["subnets"]
        if verb == "add_subnet":
            if cidr.prefixlen > MAX_SUBNET_PREFIX_LENGTH:
                raise NetworkProblem(f"the smallest subnet range is /{MAX_SUBNET_PREFIX_LENGTH}")
            if not cidr.subnet_of(IPv4Network(network["ip_range"])) or any(
                cidr.overlaps(IPv4Network(subnet["ip_range"])) for subnet in subnets
            ):
                raise NetworkProblem("subnet is outside the network or overlaps an existing subnet")
            if body["type"] != "cloud":
                raise NetworkProblem("new server subnets must use type 'cloud'")
            subnets.append(subnet_json(network, str(cidr), body["network_zone"], body["type"]))
            return
        selected = next((s for s in subnets if s["ip_range"] == str(cidr)), None)
        if selected is None:
            raise NetworkProblem("subnet not found", code="not_found", status=404)
        members = self.members[network["id"]].values()
        forced_refusal = self.reject_next_subnet_removal
        self.reject_next_subnet_removal = False
        if forced_refusal or any(member["subnet"] == str(cidr) for member in members):
            raise NetworkProblem("subnet still has members", code="resource_in_use")
        subnets.remove(selected)

    @staticmethod
    def change_route(network: dict, verb: str, body: dict) -> None:
        route = {
            "destination": str(IPv4Network(body["destination"])),
            "gateway": str(IPv4Address(body["gateway"])),
        }
        if verb == "add_route":
            if IPv4Address(route["gateway"]) not in IPv4Network(network["ip_range"]):
                raise NetworkProblem("route gateway is outside the network")
            if any(r["destination"] == route["destination"] for r in network["routes"]):
                raise NetworkProblem("route destination already used", code="uniqueness_error", status=409)
            network["routes"].append(route)
        elif route in network["routes"]:
            network["routes"].remove(route)
        else:
            raise NetworkProblem("route not found", code="not_found", status=404)

    def attachment(self, network: dict, server: dict, body: dict) -> SeedNetworkMember:
        members = self.members[network["id"]]
        if ("server", server["id"]) in members:
            raise NetworkProblem("server is already attached", code="server_already_attached", status=409)
        if "ip" in body and "ip_range" in body:
            raise NetworkProblem("choose an explicit address or a subnet for automatic assignment")
        taken = {ip for member in members.values() for ip in [member["ip"], *member["alias_ips"]]}
        requested_ip = IPv4Address(body["ip"]) if "ip" in body else None
        zone = server["location"]["network_zone"]
        for subnet in network["subnets"]:
            if subnet["type"] not in {"cloud", "server"} or subnet["network_zone"] != zone:
                continue
            if body.get("ip_range") not in (None, subnet["ip_range"]):
                continue
            cidr = IPv4Network(subnet["ip_range"])
            candidates = (requested_ip,) if requested_ip is not None else cidr.hosts()
            reserved = {
                subnet["gateway"], "172.31.1.1", str(cidr.network_address), str(cidr.broadcast_address),
            }
            for candidate in candidates:
                if candidate in cidr and str(candidate) not in taken | reserved:
                    return SeedNetworkMember(server["id"], str(candidate), subnet["ip_range"])
        raise NetworkProblem("no usable IP in a matching subnet", code="no_subnet_available")
