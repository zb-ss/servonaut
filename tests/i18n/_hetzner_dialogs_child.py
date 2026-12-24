"""Mount every Hetzner dialog and print its text.

Run as a child process: see ``tests/i18n/_child.py``.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any
from unittest.mock import MagicMock

from tests.i18n._child import page_texts, screen_texts, warnings

from textual.content import Content

from servonaut.screens import (
    _hetzner_dns_dialogs as dns, _hetzner_firewall_dialogs as firewall,
    _hetzner_floating_ip_dialogs as floating, _hetzner_image_write as image_write,
    _hetzner_storage_box_dialogs as boxes, hetzner_disposable_cleanup as cleanup,
    hetzner_image_dialogs as images, hetzner_load_balancer_dialogs as balancers,
    hetzner_network_dialogs as networks, hetzner_volume_dialogs as volumes,
)
from servonaut.screens._hetzner_receipt_acknowledgement import HetznerReceiptAcknowledgement
from servonaut.screens.hetzner_firewalls import _FirewallChoices
from servonaut.screens.hetzner_load_balancers import HetznerLoadBalancerChoices
from servonaut.screens.hetzner_robot import HetznerRobotScreen
from tests.i18n._hetzner_samples import (
    ADDRESS, BALANCER, BOX, BOX_SNAPSHOT, FIREWALL, IMAGE, MARKER, NETWORK, PRICE, PROJECT, ROBOT_ROW, RRSET, RULE,
    SERVER, SERVICE_WORDS, SUBACCOUNT, VALUES, VOLUME, ZONE, Host,
)


def _change(operation: str, **values: Any) -> dict:
    return {"operation": operation, "arguments": {}, "target": "801", "marker": MARKER, **values}


def _dns_dialogs() -> dict[str, object]:
    changes = {"removed": RRSET["records"], "added": RRSET["records"]}
    shown: dict[str, object] = {
        f"dns form {name}": dns.DNSActionForm(name, ZONE, RRSET, RRSET["records"][0])
        for name in ("create_zone", "set_zone_ttl", "create_rrset", "set_rrset_ttl", "set_records", "add_record",
                     "edit_record")
    }
    review = {"zone": ZONE, "before": RRSET, "after": None, "changes": changes}
    shown["dns review change"] = dns.DNSReviewDialog(PROJECT, _change(
        "set_records", **{**review, "after": RRSET, "arguments": {"name": "www", "record_type": "A"}},
    ))
    shown["dns review delete"] = dns.DNSReviewDialog(PROJECT, _change(
        "delete_zone", **review, affected_rrsets=[RRSET],
    ))
    return shown


def _firewall_dialogs() -> dict[str, object]:
    changes = {"removed": [RULE], "added": []}
    empty = {**FIREWALL, "rules": [], "no_inbound_rules": True}
    done = [{"id": 1, "command": "set_rules", "status": "error", "server_ids": [801]}]
    shown: dict[str, object] = {
        f"firewall review {name}": firewall.HetznerFirewallConfirmation(PROJECT, _change(
            name, before=FIREWALL, after=None if name == "delete" else empty, changes=changes,
            affected_servers=[SERVER], arguments={"resource": FIREWALL["assignments"][0]},
        ), changed=name == "delete", previous_actions=done)
        for name in firewall.ACTIONS
    }
    shown.update({
        f"firewall form {name}": firewall.HetznerFirewallForm(name, PROJECT, FIREWALL, servers=[SERVER])
        for name in firewall.ACTIONS if name not in ("delete", "remove")
    })
    shown["firewall choices"] = _FirewallChoices(PROJECT, firewall=FIREWALL)
    return shown


def _address_dialogs() -> dict[str, object]:
    free = {**ADDRESS, "server_id": None}
    protected = {**free, "delete_protected": True, "blocked": True}
    unknown = {**free, "assignment_known": False, "delete_protected": None}
    prices = {"currency": "EUR", "monthly_net": "3.00", "monthly_gross": "3.57"}
    allocation = {"name": "ip-1", "family": "ipv4", "home_location": "fsn1"}
    shown: dict[str, object] = {
        f"address choices {index}": floating.FloatingIPChoices(PROJECT, address)
        for index, address in enumerate((ADDRESS, free, protected, unknown))
    }
    for index, extra in enumerate(({"pricing": prices}, {"pricing": None, "earlier_allocation_uncertain": True})):
        shown[f"address review allocate {index}"] = floating.FloatingIPReview(PROJECT, _change(
            "allocate", arguments=allocation, network_zone="eu-central", **extra,
        ))
    for name, step in (("assign", 0), ("assign", 2), ("unassign", 0), ("move", 1), ("protect", 0), ("release", 0)):
        shown[f"address review {name} {step}"] = floating.FloatingIPReview(PROJECT, _change(
            name, arguments={"delete": True}, before=ADDRESS, current_server=SERVER, target_server=SERVER,
        ), move_step=step, changed=step == 2)
    shown["address form allocate"] = floating.FloatingIPForm(
        PROJECT, "allocate", [{"id": 1, "name": "fsn1", "network_zone": "eu-central"}])
    shown["address form move"] = floating.FloatingIPForm(PROJECT, "move", [SERVER], ADDRESS)
    shown["address pending"] = floating.FloatingIPPending(PROJECT, [Content("ip-1")])
    return shown


def _balancer_dialogs() -> dict[str, object]:
    options = {
        "types": [{"name": "lb11"}], "locations": [{"name": "fsn1"}],
        "certificates": [{"id": 1, "name": "cert-1"}], "networks": [NETWORK, {**NETWORK, "id": 32}],
        "target_servers": {801: "web-1"},
    }
    impact = "example.net"
    shown: dict[str, object] = {
        f"balancer form {name}": balancers.HetznerLoadBalancerForm(PROJECT, name, BALANCER, options=options)
        for name in balancers.ACTION_LABELS if name != "delete"
    }
    review = {"load_balancer": BALANCER, "impact": impact}
    for index, price in enumerate((PRICE, None)):
        shown[f"balancer review create {index}"] = balancers.HetznerLoadBalancerConfirmation(PROJECT, _change(
            "create", load_balancer={key: BALANCER[key] for key in ("name", "location", "load_balancer_type")},
            impact=impact, price=price, repeat_warning=MARKER,
        ))
    shown["balancer review delete"] = balancers.HetznerLoadBalancerConfirmation(PROJECT, _change("delete", **review))
    shown["balancer review listener"] = balancers.HetznerLoadBalancerConfirmation(PROJECT, _change(
        "update_service", **review, listener_before={"listen_port": 443}, listener_after=None, certificates=[]))
    shown["balancer review target"] = balancers.HetznerLoadBalancerConfirmation(PROJECT, _change(
        "add_target", **review, server={"id": 801}, network={"id": 31}, shared_networks=[31]))
    shown["balancer choices"] = HetznerLoadBalancerChoices(PROJECT, balancer=BALANCER)
    return shown


def _network_dialogs() -> dict[str, object]:
    zones = [{"network_zone": "eu-central", "locations": ["fsn1", "nbg1"]}]
    choices = {
        "add_subnet": zones, "delete_subnet": NETWORK["subnets"], "delete_route": NETWORK["routes"],
        "attach": [SERVER], "detach": NETWORK["members"],
    }
    arguments = {
        "ip_range": "10.0.0.0/24", "network_zone": "eu-central", "destination": "192.168.0.0/24",
        "gateway": "10.0.0.3", "ip": None,
    }
    shown: dict[str, object] = {
        f"network form {name}": networks.HetznerNetworkForm(PROJECT, name, NETWORK, choices.get(name, []))
        for name in networks.OPERATION_LABELS if name != "delete"
    }
    shown["network form without choices"] = networks.HetznerNetworkForm(PROJECT, "attach", NETWORK, [])
    shown.update({
        f"network review {name}": networks.HetznerNetworkConfirmation(PROJECT, _change(
            name, network=NETWORK, arguments=arguments, server=SERVER))
        for name in networks.OPERATION_LABELS
    })
    shown["network review delete empty"] = networks.HetznerNetworkConfirmation(PROJECT, _change(
        "delete", network={**NETWORK, "members": [], "subnets": []}))
    shown["network actions"] = networks.HetznerNetworkActionsModal(PROJECT, NETWORK)
    shown["network pending"] = networks.HetznerNetworkStatusModal(PROJECT, [{"operation": "attach", "network_id": 31}])
    return shown


def _volume_dialogs() -> dict[str, object]:
    server = {"type": "server", "id": 801}
    states = [
        VOLUME, {**VOLUME, "assignee": server, "delete_protected": True}, {**VOLUME, "status": "creating"},
        {**VOLUME, "attachment_known": False, "size": None, "delete_protected": None},
        {**VOLUME, "assignee": {"type": "other", "id": 5}},
    ]
    quote = {
        "currency": "EUR", "estimated_monthly_total_gross": "5.00", "estimated_monthly_increase_gross": "3.00",
        "monthly_price_per_gb_gross": "0.05",
    }
    shown: dict[str, object] = {
        f"volume actions {index}": volumes.HetznerVolumeActions(PROJECT, volume) for index, volume in enumerate(states)
    }
    shown.update({
        f"volume form {name}": volumes.HetznerVolumeForm(
            PROJECT, name, None if name == "create" else VOLUME, [{"name": "fsn1"}])
        for name in ("create", "rename", "grow", "attach")
    })
    for name in volumes.VOLUME_LABELS:
        for index, pricing in enumerate((quote, None)):
            shown[f"volume review {name} {index}"] = volumes.HetznerVolumeConfirmation(PROJECT, name, _change(
                name, arguments={"name": "vol-1", "size": 40, "location": "fsn1"}, pricing=pricing,
                volume=None if name == "create" else states[index], server=SERVER if name == "attach" else None))
    shown["volume pending"] = volumes.HetznerVolumePending(PROJECT, [_change("attach", status="unknown")])
    return shown


def _box_dialogs() -> dict[str, object]:
    types = [{"id": 11, "name": "bx11", "capacity_bytes": 10**12, "prices": [{"location": "fsn1"}]}]
    rate = {"gross": "4.00"}
    pricing = {
        "type": "bx21", "capacity_bytes": 5 * 10**12, "location": "fsn1", "currency": "EUR", "price_status": "known",
        "rates": {"price_monthly": rate, "price_hourly": {}, "setup_fee": rate}, "monthly_gross_change": "2.00",
    }
    impact = {
        "previous_schedule": BOX["snapshot_plan"], "newer_snapshots": [BOX_SNAPSHOT], "snapshots": [],
        "subaccounts": [SUBACCOUNT],
    }
    arguments = {
        "name": "box-1", "description": "", "home_directory": "/home-1", "schedule": None, "delete": True,
        "access_settings": {"samba_enabled": False, "ssh_enabled": True},
    }
    base = {"box": BOX, "snapshot": BOX_SNAPSHOT, "subaccount": SUBACCOUNT, "pricing": None, "impact": None}
    shown: dict[str, object] = {}
    for name in boxes.BOX_LABELS:
        subaccount = SUBACCOUNT if name.startswith("subaccount_") else None
        shown[f"box form {name}"] = boxes.BoxActionForm(name, {}, BOX, subaccount, types)
        shown[f"box review {name}"] = boxes.BoxReviewDialog(PROJECT, _change(
            name, **{**base, "arguments": arguments, "pricing": pricing, "impact": impact}))
    shown["box review without price"] = boxes.BoxReviewDialog(PROJECT, _change(
        "create", **{**base, "box": None, "snapshot": None, "subaccount": None, "arguments": arguments}))
    shown["box password"] = boxes.BoxPasswordDialog("password_reset")
    return shown


def _image_dialogs() -> dict[str, object]:
    def write(operation: str, status: str = "pending", **result: Any) -> image_write.ImageWrite:
        arguments = {"server_id": 801, "image_id": 81, "name": "web-1"}
        return image_write.ImageWrite(operation, arguments, {
            "operation": operation, "status": status, "marker": MARKER, **result,
        }, MagicMock())

    names = ("create", "clone", "rebuild", "update", "protect", "delete", "convert", "grouped_server_create")
    writes = [write(name) for name in names] + [write("clone", credential_verified=False, accepted=1, server_id=801)]
    return {
        "image actions": images.HetznerImageActionsModal(PROJECT, IMAGE),
        "image receipts": images.HetznerImageReceiptsModal(PROJECT, writes),
        "rebuild target": images.HetznerRebuildTargetModal(PROJECT, IMAGE, [{"id": "801", "name": "web-1"}]),
        "image details": images.HetznerImageMetadataModal(IMAGE),
        "take snapshot": images.HetznerSnapshotCreateModal(PROJECT, 801, "web-1", MagicMock(), lambda: True),
    }


def _other_dialogs() -> dict[str, object]:
    gone = [{"id": 801, "name": "web-1", "reason": reason} for reason in ("no_creation_receipt", "delete_protected")]
    plan = {"plan_id": MARKER, "expires_at": 1_800_000_000, "candidates": [SERVER], "skipped": gone,
            "confirmation": "plan-1"}
    result = {"plan_id": MARKER, "results": [{**gone[0], "status": "unknown", "action_id": 1}]}
    review = {"account": PROJECT, "operation": "create", "target": "web-1", "marker": MARKER,
              "provider_status": "unknown", "confirmation_target": "web-1"}
    reset = {"account": PROJECT, "server_number": 131, "server": ROBOT_ROW, "prior_reset_may_have_happened": True}
    return {
        **{f"robot {method} reset": HetznerRobotScreen._reset_confirmation({**reset, "method": method})
           for method in ("software", "hardware")},
        "cleanup review": cleanup.HetznerCleanupReview(PROJECT, plan),
        "cleanup result": cleanup.HetznerCleanupReview(PROJECT, {**plan, **result}),
        "cleanup open": cleanup.HetznerCleanupOpenPlan(),
        "receipt": HetznerReceiptAcknowledgement(review),
    }


async def _collect() -> dict[str, object]:
    app, dialogs, shown = Host(), {}, {}
    for area in (
        _dns_dialogs, _firewall_dialogs, _address_dialogs, _balancer_dialogs, _network_dialogs, _volume_dialogs,
        _box_dialogs, _image_dialogs, _other_dialogs,
    ):
        dialogs.update(area())
    async with app.run_test(size=(160, 50)) as pilot:
        for name, dialog in dialogs.items():
            await app.push_screen(dialog)
            await pilot.pause()
            shown[name] = {**page_texts(dialog), **screen_texts(dialog)}
            await app.pop_screen()
    return {
        "dialogs": shown, "values": VALUES, "service_words": SERVICE_WORDS, "warnings": warnings,
    }


if __name__ == "__main__":
    print(json.dumps(asyncio.run(_collect())))
