"""One small OVH and AWS account for the checks of the OVH, AWS and database screens.

``VALUES`` holds what comes from outside the app; it is shown as it is in every
language. The words of the providers' APIs and of the services stay English for now:
``SERVICE_WORDS``, allowed in tables and texts, never as a column title or on a
button.
"""

from __future__ import annotations

import json
from datetime import datetime
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, Mock, create_autospec

from textual import events
from textual.screen import Screen

from servonaut.app import ServonautApp
from servonaut.config.accounts import AccountRef
from servonaut.config.schema import AppConfig, DBProfile, IPBanConfig, OVHAccount, OVHConfig
from servonaut.screens import cloudtrail_browser
from servonaut.services.accounts.registry import AccountRegistry, AWSAccountServices, OVHAccountServices
from servonaut.services.aws_service import AWSService
from servonaut.services.cloudtrail_service import CloudTrailService, LookupPage
from servonaut.services.cloudwatch_service import CloudWatchService
from servonaut.services.connection_service import ConnectionService
from servonaut.services.ip_ban_service import IPBanService
from servonaut.services.ovh_billing_service import OVHBillingService
from servonaut.services.ovh_cloud_service import OVHCloudService
from servonaut.services.ovh_dedicated_service import OVHDedicatedService
from servonaut.services.ovh_dns_service import OVHDNSService
from servonaut.services.ovh_ip_service import OVHIPService
from servonaut.services.ovh_service import OVHService
from servonaut.services.ovh_snapshot_service import OVHSnapshotService
from servonaut.services.ovh_storage_service import OVHStorageService
from servonaut.services.ovh_vps_service import OVHVPSService
from servonaut.services.redaction_service import RedactionService
from servonaut.services.object_storage_regions import OVH_S3_REGIONS

FIRST, SECOND = "account-1", "account-2"
CLOUD_PROJECT = "0e0e0000000000000000000000000001"
KEY = "ssh-ed25519 AAAA... user@host"
VPS_ROW = {
    "id": "vps-1.example.net", "name": "mail-1", "type": "vps-value", "state": "stopped", "provider_type": "vps",
    "public_ip": "9.9.9.9", "private_ip": "", "region": "GRA", "key_name": "", "provider": "OVH", "is_ovh": True,
    "account": FIRST,
}
CLOUD_ROW = {
    **VPS_ROW, "id": f"{CLOUD_PROJECT}/inst-1", "name": "batch-1", "type": "b3-8", "state": "running",
    "provider_type": "cloud", "public_ip": "9.9.9.10", "region": "GRA7",
}
AWS_ROW = {
    "id": "i-0123456789abcdef0", "name": "web-1", "type": "t3.micro", "state": "running", "public_ip": "9.9.9.11",
    "private_ip": "10.0.0.2", "region": "us-east-1", "key_name": "key-1", "provider": "AWS", "account": FIRST,
}
VOLUME = {
    "id": "vol-1", "name": "volume-1", "size": 20, "region": "GRA7", "status": "available", "type": "classic",
}
CANDIDATE = {
    "token": "dbstg_1", "engine": "mysql", "user": "app-user", "host": "127.0.0.1", "port": 3306,
    "database": "app-db", "label": "site-1", "password_preview": "****xyz", "source": "/srv/app/.config",
}
EVENT = {
    "event_time": datetime(2026, 1, 2, 3, 4, 5), "event_name": "StopInstances", "username": "user-1",
    "source_ip": "9.9.9.12", "resource_type": "AWS::EC2::Instance", "resource_name": AWS_ROW["id"],
    "error_code": "", "raw_event": {"eventName": "StopInstances"}, "region": "us-east-1", "event_id": "event-1",
}
WAF_LINE = {"action": "BLOCK", "httpRequest": {"clientIp": "9.9.9.13", "uri": "/login", "httpMethod": "GET"}}
LOG_EVENT = {"timestamp": datetime(2026, 1, 2, 3, 4, 5), "log_stream": "stream-1", "message": json.dumps(WAF_LINE)}
# What the two public services answer about an address.
GEO = {
    "country": "country-1", "countryCode": "C1", "city": "city-1", "regionName": "region-1", "isp": "isp-1",
    "org": "org-1", "as": "AS1", "hosting": True, "proxy": True,
}
ABUSE = {"abuseConfidenceScore": 80, "totalReports": 3, "usageType": "usage-1", "domain": "example.net", "isp": "isp-1", "isTor": True}

VALUES = [
    FIRST, SECOND, CLOUD_PROJECT, KEY, "vps-1.example.net", "mail-1", "vps-value", "GRA7", "GRA", "inst-1", "batch-1",
    "b3-8", "web-1", "web-2", AWS_ROW["id"], "t3.micro", "us-east-1", "eu-west-1", "key-1", "vol-1", "volume-1",
    "app-user", "app-db", "site-1", "/srv/app/.config", "****xyz", "user-1", "event-1", "StopInstances",
    "AWS::EC2::Instance", "eventName", "stream-1", "/log/group-1", "/login", "www", "example.net", "mail.example.net",
    "server-1", "snap-1", "snapshot-1", "bill-1", "service-1", "model-1", "image-1", "ami-0123456789abcdef0",
    "subnet-1", "vpc-1", "us-east-1a", "sg-1", "group-1", "ban-1 (waf", "ban-2 (nacl", "ban-1", "ban-2", "set-1", "db/web-1", "aa:bb", "note-1",
    "country-1", "C1", "city-1", "region-1", "isp-1", "org-1", "AS1", "usage-1",
    # Products, units and protocols.
    "AWS", "OVH", "OVHcloud", "Hetzner", "CloudWatch", "CloudTrail", "EC2", "WAF", "NACL", "VPS", "AMI", "SSH", "DNS",
    "rDNS", "TTL", "IP", "IPv4", "IPv6", "CIDR", "GB", "EUR", "RAM", "vCPU", "ID", "MySQL", "PostgreSQL", "JSON",
    "x86_64", "linux", "tcp", "udp", "icmp",
    # Record types.
    "AAAA", "CNAME", "TXT", "MX", "SRV", "NS", "A, ",
    # Places of OVH, examples in empty fields and words to type before a change, the same in every language.
    *(label for label, _ in OVH_S3_REGIONS), "GRA7 — Gravelines, France", ", mail, @", "abc123, def456", "true",
    "confirm", "delete", "terminate", "classic",
    *(code for _, code in cloudtrail_browser._AWS_REGIONS if code),
]
# States and kinds that the services and the providers' APIs answer.
SERVICE_WORDS = [
    "running", "stopped", "available", "vps", "cloud", "dedicated", "failover", "permit", "deny", "enabled", "ok",
    "mysql", "classic", "PDF", "waf", "active", "nacl", "AccessDenied", "BLOCK", "ALLOW", "unknown", "any", "A",
    "2026-01-02T03:04:05Z", "An account label is required.", "Removed db_profile for web-1", "already vaulted (skipped)",
    json.dumps(WAF_LINE),
]


def _service(cls: type, **answers: Any) -> Any:
    """A stand-in with the real method signatures; async methods are awaited."""
    service = create_autospec(cls, instance=True)
    for name, answer in answers.items():
        getattr(service, name).return_value = answer
    return service


def _ovh(label: str) -> OVHAccountServices:
    rows = [VPS_ROW, CLOUD_ROW]
    ovh = _service(
        OVHService, fetch_instances_cached=[dict(row) for row in rows], get_cached_instances=rows,
        is_cache_fresh=True, check_credentials=None, start_instance=True, stop_instance=True, reboot_instance=True,
        test_connection={"success": True, "account": "user-1", "message": "Connected as user-1"},
        request_consumer_key={
            "consumer_key": "consumer-1", "validation_url": "https://example.net/validate", "state": "pending",
        },
    )
    ovh.last_fetch_error, ovh.last_fetch_errors = None, []
    snapshot = {"id": "snap-1", "name": "snapshot-1", "creationDate": "2026-01-02T03:04:05Z", "status": "active"}
    ssh_key = {"id": "key-1", "name": "key-1", "public_key": KEY, "fingerprint": "aa:bb"}
    price = {"value": 5.0, "currencyCode": "EUR"}
    return OVHAccountServices(
        ovh=ovh,
        billing=_service(
            OVHBillingService,
            get_current_usage={"provider": "ovh", "current_spend": {"price": price}, "forecast": {"price": price}},
            get_invoices=[
                *({"billId": "bill-1", "date": "2026-01-02", "priceWithTax": price, "status": ""} for _ in range(20)),
                {"billId": "bill-1", "date": "2026-01-03", "priceWithTax": {"value": "?"}},
            ],
            get_service_list=[{
                "name": "service-1", "type": "vps", "status": "active", "expiration": "2026-02-02", "auto_renew": True,
            }, {"name": "service-1", "type": "vps", "status": "active", "expiration": "", "auto_renew": False}],
        ),
        vps=_service(
            OVHVPSService, list_images=[{"id": "image-1", "name": "image-1", "os_type": "linux"}],
            list_upgrade_models=[{"name": "model-1", "vcpus": 2, "ram": 4, "disk": 40, "price": "5.00 EUR"}],
            reinstall=True, upgrade=True, get_reverse_dns="mail.example.net",
        ),
        dedicated=_service(OVHDedicatedService),
        cloud=_service(
            OVHCloudService, list_regions=["GRA7"], list_ssh_keys=[ssh_key], add_ssh_key=ssh_key, delete_ssh_key=True,
            list_flavors=[{
                "id": "model-1", "name": "model-1", "vcpus": 2, "ram": 4, "disk": 40, "region": "GRA7",
                "available": True, "hourly_price": "0.01", "monthly_price": "5.00", "currency": "EUR",
            }],
            list_images=[{"id": "image-1", "name": "image-1", "os_type": "linux", "min_disk": 10, "region": "GRA7"}],
            create_instance={"id": "inst-2", "name": "web-2", "status": "BUILD"}, delete_instance=True,
        ),
        ip=_service(
            OVHIPService,
            list_ips=[
                {"ip": "9.9.9.9/32", "type": "failover", "routedTo": {"serviceName": "server-1"}, "reverse": "mail.example.net"},
                {"ip": "9.9.9.10/32", "type": "failover", "routedTo": None, "reverse": ""},
            ],
            list_reverse_dns=[{"ipReverse": "9.9.9.9", "reverse": "mail.example.net"}, {"ipReverse": "9.9.9.10", "reverse": ""}],
            get_firewall={"enabled": label == FIRST}, toggle_firewall=True, move_failover_ip=True, set_reverse_dns=True,
            delete_reverse_dns=True, add_firewall_rule={}, delete_firewall_rule=True,
            list_firewall_rules=[{
                "sequence": 0, "action": "permit", "protocol": "tcp", "destinationPort": "443", "source": "10.0.0.0/8",
            }, {"sequence": 1, "action": "deny", "protocol": "tcp"}],
        ),
        snapshot=_service(
            OVHSnapshotService, list_vps_snapshots=[snapshot], list_cloud_snapshots=[snapshot],
            get_vps_backup_options={"state": "enabled", "schedule": "03:00"}, restore_vps_snapshot=True,
            delete_vps_snapshot=True, delete_cloud_snapshot=True, create_vps_snapshot={}, create_cloud_snapshot={},
            configure_vps_backup=True,
        ),
        storage=_service(
            OVHStorageService,
            list_volumes=[{**VOLUME, "attachedTo": ["inst-1"]}, {**VOLUME, "attachedTo": []}],
            create_volume=VOLUME, delete_volume=True, attach_volume={}, detach_volume={}, create_volume_snapshot={},
        ),
        dns=_service(
            OVHDNSService, list_domains=["example.net"], refresh_zone=True, delete_record=True,
            create_record={"id": 2}, update_record=True,
            list_records=[{"id": 1, "fieldType": "A", "subDomain": "www", "target": "9.9.9.9", "ttl": 600}],
        ),
    )


def _aws() -> AWSAccountServices:
    ec2 = _service(
        AWSService, fetch_instances_cached=[dict(AWS_ROW)], get_cached_instances=[AWS_ROW], is_cache_fresh=True,
        list_regions=["us-east-1", "eu-west-1"],
        list_amis=[{
            "image_id": "ami-0123456789abcdef0", "name": "image-1", "architecture": "x86_64",
            "virtualization_type": "hvm", "creation_date": "2026-01-02T03:04:05Z",
        }],
        list_instance_types=[{"instance_type": "t3.micro", "vcpus": 2, "memory_mib": 1024}],
        list_key_pairs=[{"key_name": "key-1", "key_pair_id": "key-1", "fingerprint": "aa:bb"}],
        list_subnets=[{
            "subnet_id": "subnet-1", "vpc_id": "vpc-1", "availability_zone": "us-east-1a", "cidr_block": "10.0.1.0/24",
            "available_ip_count": 251,
        }],
        list_security_groups=[{"group_id": "sg-1", "group_name": "group-1", "description": "note-1", "vpc_id": "vpc-1"}],
        run_instances=[{"id": AWS_ROW["id"], "state": "pending", "type": "t3.micro", "region": "us-east-1"}],
        terminate_instance=[{"id": AWS_ROW["id"]}],
    )
    ec2.last_fetch_error, ec2.last_fetch_errors = None, []
    page = LookupPage(events=[dict(EVENT), {**EVENT, "error_code": "AccessDenied"}], next_token={"us-east-1": "more"})
    parts = dict.fromkeys(("context", "client_factory", "ssm", "rds", "ingress", "waf"))
    return AWSAccountServices(
        **parts, ec2=ec2, cloudtrail=_service(CloudTrailService, lookup_page=page),
        cloudwatch=_service(
            CloudWatchService, list_log_groups=[{"name": "/log/group-1", "stored_bytes": 2048}],
            get_log_events=[dict(LOG_EVENT) for _ in range(120)],
        ),
    )


def _config() -> AppConfig:
    """Both accounts, two IP ban entries and one stored database."""
    config = AppConfig()
    config.ovh = OVHConfig(
        enabled=True, application_key="key-1", application_secret="$EXAMPLE_SECRET",
        consumer_key="$EXAMPLE_KEY", cloud_project_ids=[CLOUD_PROJECT], accounts=[
            OVHAccount(label=SECOND, client_id="id-1", client_secret="$EXAMPLE_SECRET"),
        ],
    )
    config.ip_ban_configs = [
        IPBanConfig(name="ban-1", method="waf", region="us-east-1", ip_set_id="set-1", ip_set_name="set-1"),
        IPBanConfig(name="ban-2", method="nacl", region="us-east-1", nacl_id="set-1"),
    ]
    config.db_profiles = [DBProfile(instance="web-1", label="site-1", password_secret="db/web-1")]
    config.cloudtrail_max_events = 2
    return config


class Host(ServonautApp):
    """The app's own styles and actions, with two OVH and two AWS accounts and no start-up work."""

    shared_ovh: Any = None  # what the setup page gets when it tries new credentials

    def __init__(self) -> None:
        super().__init__()
        self.config_manager = Mock()
        self.start_over()
        self.accounts = self._both_accounts()
        self.redaction_service = RedactionService()
        self.connection_service = ConnectionService(self.config_manager)
        self.ip_ban_service = _service(
            IPBanService, get_configs=_config().ip_ban_configs, list_banned=["9.9.9.14/32"],
            ban_ip={"success": True, "message": "ban-1: 9.9.9.14/32"}, unban_ip={"success": True, "message": "ban-1"},
        )
        self.ovh_audit = self.aws_audit = Mock()
        self.auth_service = self.entitlement_guard = Mock()
        self.servonaut_tools = SimpleNamespace(
            db_scan_stage=AsyncMock(return_value={"error": None, "instance": "web-2", "candidates": [CANDIDATE]}),
            db_setup_save=AsyncMock(return_value="Saved db_profile for web-2"),
            db_setup_remove=AsyncMock(return_value="Removed db_profile for web-1"),
            describe_secret_store=lambda: "db/web-1", open_db_staging_batch=lambda *_args, **_options: None,
        )
        self.cache_service = SimpleNamespace(is_fresh=lambda: True, get_age=lambda: None, load_any=lambda: [])
        self.instances = [dict(row) for row in (AWS_ROW, VPS_ROW, CLOUD_ROW)]

    def start_over(self) -> None:
        """Forget the notices and what a page has saved."""
        self.notices: list[str] = []
        self.config_manager.get.return_value = _config()

    def _both_accounts(self) -> Mock:
        refs = {
            provider: {FIRST: AccountRef(provider, FIRST, True), SECOND: AccountRef(provider, SECOND, False)}
            for provider in ("ovh", "aws")
        }
        ovh, aws = {label: _ovh(label) for label in (FIRST, SECOND)}, _aws()
        Host.shared_ovh = ovh[FIRST].ovh
        registry = Mock(spec=AccountRegistry)
        registry.accounts.side_effect = lambda provider: list(refs.get(provider, {}).values())
        registry.configured_accounts.side_effect = registry.accounts.side_effect
        registry.is_multi.side_effect = lambda provider: provider in refs
        registry.account.side_effect = lambda provider, label=None: refs[provider][label or FIRST]
        registry.service.side_effect = lambda provider, label=None: (
            ovh[label or FIRST].ovh if provider == "ovh" else aws.ec2
        )
        registry.ovh_services.side_effect = lambda label=None: ovh[label or FIRST]
        registry.aws_services.side_effect = lambda label=None: aws
        registry.settings.side_effect = lambda provider, label=None: getattr(self.config_manager.get(), provider)
        registry.config, registry.unavailable, registry.problems = self.config_manager.get(), {}, []
        return registry

    def on_mount(self, event: events.Mount) -> None:
        event.prevent_default()
        self.push_screen(Screen())

    async def on_unmount(self, event: events.Unmount) -> None:
        event.prevent_default()

    def notify(self, message: str, *, title: str = "", **options: Any) -> None:
        """Keep the notices, which disappear from the screen again."""
        self.notices += [text for text in (title, str(message)) if text]

    def copy_to_clipboard(self, text: str) -> None:
        """Nothing leaves the test."""

    def provider_inventory(self, provider: str) -> Any:
        return self.accounts.service(provider) if provider in ("ovh", "aws") else None

    def provider_available(self, provider: str) -> bool:
        return provider in ("ovh", "aws")
