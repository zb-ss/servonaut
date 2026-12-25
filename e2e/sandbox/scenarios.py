"""What a QA sandbox holds: one home, the fakes' inventory, and a fleet summary.

``single``
    The typical user: one account per provider. The AWS fleet (``app-1``,
    ``db-1``, ``bastion-1``, ``edge-1``) with a fresh instance cache, the
    Hetzner and OVH fleets, the custom server ``web-1``, WAF-style CloudWatch
    logs, a few CloudTrail events and one Robot account. The Hetzner project
    includes networks with cloud and legacy subnets, a route and pre-existing members.
``multi-account``
    Everything in ``single`` plus a second account per provider
    (``fleet.AWS_SECOND_ACCOUNT``, ``HETZNER_SECOND_ACCOUNT``,
    ``OVH_SECOND_ACCOUNT``), each holding a server named ``web-1``, with log
    groups and CloudTrail events of their own. Hetzner also has projects
    with empty or unavailable image inventory. A second Robot account shares
    a server name with the first, and the first shares a server number with Cloud.
``contract-provider``
    Everything in ``single`` plus ``examplecloud``, a fake provider added at run
    time through the provider contract, with two accounts that each hold a
    server named ``web-1``. The second one's is the loopback SSH target.
``gcp``
    Everything in ``single`` plus Google Cloud switched on with two accounts
    (``gcp``, signed in with the machine's Google login, and ``lab``, with a
    key file) holding four servers in three projects. Both ``gcp`` projects
    have a server named ``web-1``; the shop's is reached through the bastion.
``azure``
    Everything in ``single`` plus Azure switched on with two accounts in two
    directories (``azure``, signed in with the machine's login through a fake
    ``az``, and ``ops``, an app registration) holding five servers in three
    subscriptions. The shop's ``web-1`` is reached through the bastion.

In all of them, two servers accept SSH on the loopback SSH servers: ``web-1`` (a
custom server on the target) and ``app-1`` (reached through ``bastion-1``).
Every other address is refused by the SSH pass-through, as an unreachable
server would be.

Imported only after the hermetic environment is in place (it imports
``servonaut``).
"""

from __future__ import annotations

import os
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, Optional
from unittest.mock import patch

from servonaut.config.accounts import hetzner_robot_accounts
from servonaut.config.schema import AppConfig, HetznerRobotConfig
from servonaut.services.hetzner_robot_api import ROBOT_API_URL_ENV
from servonaut.services.hetzner_robot_service import HetznerRobotService
from servonaut.utils.instance_resolver import display_name, qualified_reference

from e2e.harness import aws, azure_fleet, fleet, gcp_fleet, hetzner_dns_fixtures, hetzner_firewalls, hetzner_floating_ips, hetzner_images, hetzner_storage_boxes, hetzner_volumes, load_balancer_fleet, network_fleet, placement_fleet, remote_fleet
from e2e.harness.aws import waf_log_record
from e2e.harness.cloudtrail_stub import cloudtrail_event
from e2e.harness.fake_contract_provider import FAMILY as CONTRACT_FAMILY
from e2e.harness.fake_providers import azure as fake_azure
from e2e.harness.fake_providers import contract as fake_contract
from e2e.harness.fake_providers import gcp as fake_gcp
from e2e.harness.fake_providers import hetzner as fake_hetzner
from e2e.harness.fake_cloud.routes_findings import block_ip_remediation, rate_limit_remediation
from e2e.harness.fake_providers import ovh as fake_ovh
from e2e.harness.hetzner_robot import PRIMARY as ROBOT_PRIMARY, SHARED_NUMBER, STAGING as ROBOT_SECOND
from e2e.harness.hetzner_robot import seed_robot_settings
from e2e.harness.seed import HomeSeeder
from e2e.sandbox.state import AZURE, CONTRACT_PROVIDER, GCP, MULTI_ACCOUNT, SCENARIOS

REGION = "us-east-1"
WAF_LOG_GROUP = "aws-waf-logs-qa"
SECOND_WAF_LOG_GROUP = "aws-waf-logs-qa-second"
APP_LOG_GROUP = "/qa/app"
# Profile holding the static keys the second AWS account's role is assumed with.
AWS_BASE_PROFILE = "base"
CLOUDTRAIL_USER = "qa-operator"
HETZNER_IMAGE_LIST_DELAY_SECONDS = 3.0
HETZNER_QA_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA qa"
HETZNER_PROJECT_LIST_DELAY_SECONDS = 3.0


@dataclass(frozen=True)
class FleetEntry:
    """One server as the sandbox's user meets it."""

    shown: str  # the name the fleet table shows
    reference: str  # a reference that always picks this server (CLI, MCP)
    provider: str
    account: str
    instance_id: str
    state: str  # as the provider's API reports it
    ssh: bool  # a real SSH session works (loopback SSH server)
    key_name: Optional[str] = None


@dataclass
class Seeded:
    fleet: list[FleetEntry]
    notes: list[str]


def _entry(
    provider: str,
    account: str,
    name: str,
    instance_id: str,
    state: str,
    *,
    qualified: bool,
    ssh: bool = False,
    key_name: Optional[str] = None,
) -> FleetEntry:
    """A fleet entry, named with the product's own display rules."""
    row = {
        "name": name,
        "id": instance_id,
        "account": account,
        "account_qualified": qualified,
        "is_custom": provider == "custom",
        "is_hetzner": provider == "hetzner",
        "is_ovh": provider == "ovh",
    }
    if provider == "custom":
        row["account"] = ""
    return FleetEntry(
        shown=display_name(row),
        reference=qualified_reference(row),
        provider=provider,
        account=row["account"] or "-",
        instance_id=instance_id,
        state=state,
        ssh=ssh,
        key_name=key_name,
    )


def _waf_traffic() -> list[dict]:
    """A small mix of allowed and blocked requests from public resolver addresses."""
    return (
        [waf_log_record("9.9.9.9", "ALLOW", uri=f"/page/{n}") for n in range(4)]
        + [waf_log_record("9.9.9.9", "BLOCK", uri="/wp-login.php", status=403) for _ in range(2)]
        + [waf_log_record("1.1.1.1", "BLOCK", uri="/xmlrpc.php", status=403) for _ in range(3)]
        + [waf_log_record("8.8.8.8", "ALLOW", uri="/") for _ in range(2)]
    )


def _trail(*names: str) -> list[dict]:
    """Management events a few minutes apart, newest last."""
    now = datetime.now(timezone.utc)
    return [
        cloudtrail_event(name, now - timedelta(minutes=5 * (len(names) - index)),
                         username=CLOUDTRAIL_USER, region=REGION)
        for index, name in enumerate(names)
    ]


class ScenarioSeeder:
    """Seeds the fakes and one home for a scenario."""

    def __init__(self, *, home: Any, moto: Any, cloudtrail: Any, providers: Any,
                 world: Any, api_url: str, fake_cloud: Any = None) -> None:
        self.fake_cloud = fake_cloud
        self.home = home
        self.moto = moto
        self.cloudtrail = cloudtrail
        self.providers = providers
        self.world = world
        self.seeder = HomeSeeder(home, api_url=api_url)

    def seed(self, scenario: str) -> Seeded:
        if scenario not in SCENARIOS:
            raise ValueError(f"unknown scenario {scenario!r}; choose one of {', '.join(SCENARIOS)}")
        multi = scenario == MULTI_ACCOUNT
        entries: list[FleetEntry] = []
        entries += self._aws(multi)
        entries += self._hetzner(multi)
        entries += self._ovh(multi)
        robot = seed_robot_settings(self.seeder, self.providers, multi=multi)
        entries += self._robot(robot)
        custom_web_1 = self._custom_web_1()
        entries.append(custom_web_1)
        self._seed_findings(custom_web_1)
        contract = scenario == CONTRACT_PROVIDER
        if contract:
            entries += self._contract()
        google = scenario == GCP
        if google:
            entries += self._gcp()
        azure = scenario == AZURE
        if azure:
            entries += self._azure()
        self._config(multi, robot, contract, google, azure)
        notes = [
            "SSH works for the servers marked ssh=yes; every other address is refused "
            "like an unreachable host. Both reach the same loopback SSH server (hostname "
            f"{self.world.target.name}); {remote_fleet.APP_1.name} only through "
            f"{fleet.BASTION_1.name}, by a connection rule.",
            f"CloudWatch: log groups {WAF_LOG_GROUP} (WAF records) and {APP_LOG_GROUP} in {REGION}.",
            f"CloudTrail: a few management events by {CLOUDTRAIL_USER} in {REGION}.",
            f"Hetzner Networks: {network_fleet.NETWORK_NAME} has cloud and legacy subnets, "
            f"a route and attached members. {network_fleet.ATTACH_SERVER.name} can be attached.",
            f"Hetzner Volumes: {hetzner_volumes.VOLUME_NAME} is detached, "
            f"one volume is protected, and another is attached to {hetzner_volumes.COMPATIBLE_SERVER.name}.",
            f"Hetzner Load Balancers include {load_balancer_fleet.BALANCER_NAME} and a project certificate.",
            f"Hetzner Floating IPs: {hetzner_floating_ips.TRANSFER_IP} is assigned to "
            f"{hetzner_floating_ips.SOURCE.name}; {hetzner_floating_ips.FREE_IPV6} is an unassigned IPv6 prefix, "
            f"and {hetzner_floating_ips.PROTECTED_IP} is protected from release.",
            f"Robot: open Hetzner → Robot servers and pick {ROBOT_PRIMARY}/{SHARED_NUMBER}. "
            "Use robot-reset-fault to script a missing reply or rate limit before confirming a reset.",
        ]
        notes.append("Hetzner DNS: example.net is primary with an apex TXT record; example.org is a read-only secondary.")
        if multi:
            notes.append("Staging also has example.net with a different ID and two apex TXT values. "
                         "Switch projects while the primary list loads, or use dns-empty and dns-unavailable for the other outcomes.")
            notes.append(
                f"Second accounts: AWS {fleet.AWS_SECOND_ACCOUNT} (profile, assumed role), "
                f"Hetzner {fleet.HETZNER_SECOND_ACCOUNT}, Robot {ROBOT_SECOND}, OVH {fleet.OVH_SECOND_ACCOUNT}; "
                f"each holds a server named {fleet.SHARED_NAME}. The AWS second account has "
                f"log group {SECOND_WAF_LOG_GROUP} and CloudTrail events of its own."
            )
            notes.append(
                f"Hetzner has {hetzner_firewalls.SHARED_FIREWALL_NAME} ({hetzner_firewalls.SHARED_FIREWALL_ID}) "
                f"in both projects with different rules. In {hetzner_firewalls.STAGING}, the firewall applies "
                f"directly to {fleet.HZ_SECOND_WEB_1.name} and through {hetzner_firewalls.FIREWALL_SELECTOR} "
                f"to {fleet.HZ_SECOND_WEB_1.name} and {fleet.HZ_SECOND_LB_1.name}. "
                f"Use {hetzner_firewalls.UNUSED_FIREWALL_NAME} for an unassigned firewall or "
                f"{hetzner_firewalls.STAGING_FREE_SERVER_NAME} for a new direct assignment. Other projects "
                "provide empty, unavailable and read-only firewall cases."
            )
            notes.append(
                f"Hetzner projects {fake_hetzner.PRIMARY_LABEL} and {fleet.HETZNER_SECOND_ACCOUNT} "
                "both have a 'Daily image' snapshot. "
                f"Choose {hetzner_images.EMPTY_PROJECT} for an empty list or "
                f"{hetzner_images.UNAVAILABLE_PROJECT} for an image inventory error. "
                "The primary image list is delayed so you can switch projects while it loads."
            )
            notes.append(
                f"In Hetzner, use Ready backup ({hetzner_images.AVAILABLE_BACKUP_ID}) for conversion "
                "and the protected Daily image to check deletion protection."
            )
            notes.append(
                f"Hetzner project {network_fleet.SECOND} also has a network named "
                f"{network_fleet.NETWORK_NAME}, with a different address range and member."
            )
            notes.append(
                f"Hetzner projects {load_balancer_fleet.EMPTY} and {load_balancer_fleet.UNAVAILABLE} "
                "exercise empty and failed Load Balancer inventory reads."
                f"Floating IPs: both projects have an address called {hetzner_floating_ips.SHARED_NAME}. "
                f"Choose {hetzner_images.EMPTY_PROJECT} for an empty inventory or "
                f"{hetzner_images.UNAVAILABLE_PROJECT} for an inventory error."
            )
        if contract:
            notes.append(
                f"ExampleCloud ({CONTRACT_FAMILY}): accounts {fake_contract.PRIMARY_ACCOUNT} and "
                f"{fake_contract.SECOND_ACCOUNT} each hold a web-1; "
                f"{fake_contract.SECOND_ACCOUNT}/web-1 accepts SSH, by host name."
            )
        if google:
            notes.append(
                f"{gcp_fleet.TITLE}: account {gcp_fleet.PRIMARY} (machine login) lists "
                f"{fake_gcp.SHOP_PROJECT} and {fake_gcp.LAB_PROJECT}, account {gcp_fleet.SECOND} "
                f"(key file {gcp_fleet.SECOND_KEY_FILE}) lists {fake_gcp.TOOLS_PROJECT}. "
                f"Two servers are named {gcp_fleet.WEB_1}: only {gcp_fleet.SHOP_WEB_1} "
                "accepts SSH. build-1 is suspended. The fake's switches (API off, expired "
                "login and so on) are not reachable from the command line."
            )
        if azure:
            notes.append(
                f"{azure_fleet.TITLE}: account {azure_fleet.PRIMARY} (machine login, fake az) "
                f"lists subscriptions shop and lab, account {azure_fleet.SECOND} (app "
                "registration in another directory) lists tools. Two servers are named "
                f"{azure_fleet.WEB_1}: only {azure_fleet.SHOP_WEB_1} accepts SSH. db-1 and "
                "build-1 are deallocated, batch-1 is stopped but still allocated. The "
                "fake's switches (expired secret, rate limit and so on) are not reachable "
                "from the command line."
            )
        return Seeded(fleet=entries, notes=notes)

    # -- AWS ------------------------------------------------------------

    def _aws(self, multi: bool) -> list[FleetEntry]:
        primary_hosts = list(fleet.AWS_FLEET) + ([fleet.AWS_WEB_1] if multi else [])
        ids = self.moto.seed_fleet(primary_hosts)
        # The cache holds what the endpoint returns: moto's ids, private addresses only.
        rows = [replace(h, instance_id=ids[h.name], public_ip=None).cache_row() for h in primary_hosts]
        self.seeder.cache(rows, fresh=True)
        self.moto.seed_log_events(WAF_LOG_GROUP, _waf_traffic(), region=REGION)
        self.moto.seed_log_events(
            APP_LOG_GROUP, ["GET /health 200", "GET /login 200", "POST /login 401"], region=REGION
        )
        self.cloudtrail.seed(
            _trail("RunInstances", "StopInstances", "StartInstances", "AuthorizeSecurityGroupIngress"),
            region=REGION,
        )
        label = "aws"
        entries = [
            _entry("aws", label, h.name, ids[h.name], h.state, qualified=multi,
                   ssh=h.name == remote_fleet.APP_1.name, key_name=h.key_name)
            for h in primary_hosts
        ]
        if not multi:
            return entries

        second = fleet.AWS_SECOND_ACCOUNT
        role = self.moto.seed_role(aws.ACCOUNT_ROLE, aws.SECOND_ACCOUNT)
        second_ids = self.moto.seed_fleet(fleet.AWS_SECOND_FLEET, role_arn=role)
        self.seeder.aws_profile(AWS_BASE_PROFILE)
        self.seeder.aws_profile(second, role_arn=role, source_profile=AWS_BASE_PROFILE)
        second_rows = [
            replace(h, instance_id=second_ids[h.name], public_ip=None).cache_row()
            for h in fleet.AWS_SECOND_FLEET
        ]
        self.seeder.cache(second_rows, fresh=True, account=second)
        self.moto.seed_log_events(SECOND_WAF_LOG_GROUP, _waf_traffic()[:5], region=REGION,
                                  role_arn=role)
        self.cloudtrail.seed(_trail("RebootInstances", "CreateBucket"), region=REGION,
                             account=aws.SECOND_ACCOUNT)
        entries += [
            _entry("aws", second, h.name, second_ids[h.name], h.state, qualified=True,
                   key_name=h.key_name)
            for h in fleet.AWS_SECOND_FLEET
        ]
        return entries

    # -- Hetzner and OVH ---------------------------------------------------

    def _hetzner(self, multi: bool) -> list[FleetEntry]:
        fleet.seed_provider_fleet(self.providers, ovh=False)
        network_fleet.seed_primary_networks(self.providers.hetzner)
        hetzner_volumes.seed_primary_volumes(self.providers.hetzner)
        primary = list(fleet.HETZNER_FLEET)
        entries = []
        if multi:
            project, _ = fleet.seed_second_accounts(self.providers, ovh=False)
            network_fleet.seed_second_network(project)
            hetzner_floating_ips.seed_staging_floating_ips(project)
            primary.append(fleet.HZ_WEB_1)
            entries += [
                _entry("hetzner", fleet.HETZNER_SECOND_ACCOUNT, h.name, str(h.server_id),
                       h.status, qualified=True)
                for h in (*fleet.HETZNER_SECOND_FLEET, *placement_fleet.STAGING_STOPPED)
            ]
            self.providers.hetzner.image_list_delay = HETZNER_IMAGE_LIST_DELAY_SECONDS
            self.providers.hetzner.dns.list_delay = HETZNER_PROJECT_LIST_DELAY_SECONDS
        hetzner_images.seed_images(self.providers, multi=multi)
        if multi:
            hetzner_images.seed_snapshot_mutation_cases(self.providers)
            self.providers.hetzner.seed_ssh_key("qa-operator", HETZNER_QA_KEY)
            second_project = self.providers.hetzner_projects.get(fleet.HETZNER_SECOND_ACCOUNT)
            second_project.seed_ssh_key("qa-operator", HETZNER_QA_KEY)
            hetzner_volumes.seed_staging_volumes(second_project)
            self.providers.hetzner_projects.get(hetzner_images.UNAVAILABLE_PROJECT).volume_fail_with = "forbidden"
        placement_fleet.seed_placement_fleet(self.providers, multi=multi)
        load_balancer_fleet.seed_load_balancer_rows(self.providers, multi=multi)
        if multi:
            self.providers.add_hetzner_project(load_balancer_fleet.EMPTY)
            self.providers.add_hetzner_project(load_balancer_fleet.UNAVAILABLE).load_balancers.fail_list = True
        hetzner_firewalls.seed_firewalls(self.providers, multi=multi)
        if multi:
            host = hetzner_firewalls.STAGING_FREE_SERVER
            entries.append(_entry("hetzner", hetzner_firewalls.STAGING, host.name, str(host.server_id), host.status, qualified=True))
        hetzner_floating_ips.seed_primary_floating_ips(self.providers.hetzner)
        if multi:
            unavailable = self.providers.hetzner_projects.get(hetzner_images.UNAVAILABLE_PROJECT)
            unavailable.floating_ips.fail_with = "forbidden"
        hetzner_dns_fixtures.seed_project_dns(self.providers, multi=multi)
        hetzner_storage_boxes.seed_box_fleet(self.providers, multi=multi)
        if multi:
            self.providers.storage_box_projects.get(hetzner_images.UNAVAILABLE_PROJECT).fail_with = "forbidden"
        return [
            _entry("hetzner", fake_hetzner.PRIMARY_LABEL, h.name, str(h.server_id), h.status,
                   qualified=multi)
            for h in primary
        ] + entries

    def _robot(self, robot: HetznerRobotConfig) -> list[FleetEntry]:
        entries = []
        accounts = hetzner_robot_accounts(AppConfig(hetzner_robot=robot))
        with patch.dict(os.environ, {ROBOT_API_URL_ENV: self.providers.robot_url}):
            for ref, settings in accounts:
                local_password = settings.password.replace("file:~/", f"file:{self.home}/", 1)
                service = HetznerRobotService(replace(settings, password=local_password))
                for server in self.providers.robot_accounts.get(ref.label).servers.values():
                    entries.append(_entry(
                        "hetzner-robot", ref.label, server.name,
                        service.fleet_instance_id(server.number), "unknown", qualified=bool(robot.accounts),
                    ))
        return entries

    def _seed_ovh_storage_and_ips(self) -> None:
        """Block-storage volumes and IPs routed to servers, so those screens have rows."""
        ovh = self.providers.ovh
        project = fleet.OVH_PROJECT_ID
        ovh.seed_volume(project, "data-1", 50)
        ovh.seed_volume(project, "logs-1", 20, attached_to=[fleet.OVH_BATCH_1.instance_id])
        ovh.seed_ip_block("1.2.3.4/32", routed_to=fleet.OVH_VPS_MAIL_1.service_name)
        ovh.seed_ip_block("2.3.4.5/32", routed_to=fleet.OVH_VPS_PROXY_1.service_name)
        ovh.seed_ip_block("3.4.5.6/32")

    def _seed_findings(self, server: FleetEntry) -> None:
        """Two open findings for the findings inbox (signed-in sandboxes).

        Failed SSH logins on *server*, with a ban, and a fleet-wide request
        flood whose rate limit asks for one of the rates it lists.
        """
        if self.fake_cloud is None:
            return
        self.fake_cloud.findings.add(
            instance_id=server.instance_id,
            detector="auth_bruteforce",
            rule="auth_bruteforce_ip",
            title="Repeated failed SSH logins from one address",
            description="One address failed to log in over SSH many times in a few minutes.",
            severity="medium",
            evidence={"source_ip": "9.9.9.9", "failed_logins_5m": "48"},
            remediations=[block_ip_remediation()],
        )
        self.fake_cloud.findings.add(
            detector="malicious_traffic",
            rule="ip_flood",
            title="Request flood from one address",
            description="One address sent most of the requests in the last five minutes.",
            severity="high",
            dimension="ip:1.1.1.1",
            evidence=["source ip: 1.1.1.1", "4,200 requests in 5 minutes, 0 blocked"],
            remediations=[rate_limit_remediation()],
        )

    def _ovh(self, multi: bool) -> list[FleetEntry]:
        fleet.seed_provider_fleet(self.providers, hetzner=False)
        self._seed_ovh_storage_and_ips()
        label = fake_ovh.PRIMARY_LABEL
        vps = list(fleet.OVH_VPS_FLEET)
        if multi:
            fleet.seed_second_accounts(self.providers, hetzner=False)
            vps.append(fleet.OVH_VPS_WEB_1)
        entries = [
            _entry("ovh", label, v.display_name, v.service_name, v.state, qualified=multi)
            for v in vps
        ]
        entries += [
            _entry("ovh", label, d.reverse, d.service_name, d.state, qualified=multi)
            for d in fleet.OVH_DEDICATED_FLEET
        ]
        entries += [
            _entry("ovh", label, c.name, fleet.ovh_cloud_id(c), c.status, qualified=multi)
            for c in fleet.OVH_CLOUD_FLEET
        ]
        if multi:
            second = fleet.OVH_SECOND_ACCOUNT
            entries += [
                _entry("ovh", second, v.display_name, v.service_name, v.state, qualified=True)
                for v in fleet.OVH_SECOND_VPS_FLEET
            ]
            entries += [
                _entry("ovh", second, c.name, fleet.ovh_cloud_id(c, fleet.OVH_SECOND_PROJECT_ID),
                       c.status, qualified=True)
                for c in fleet.OVH_SECOND_CLOUD_FLEET
            ]
        return entries

    def _contract(self) -> list[FleetEntry]:
        fake_contract.seed_fleet(self.providers.contract, self.world.target.port)
        return [
            _entry(
                CONTRACT_FAMILY, account.label, server["name"],
                f"{CONTRACT_FAMILY}-{server['id']}", server["state"], qualified=True,
                ssh=account.label == fake_contract.SECOND_ACCOUNT,
            )
            for account in self.providers.contract.all()
            for server in account.servers.values()
        ]

    # -- Google Cloud --------------------------------------------------------

    def _gcp(self) -> list[FleetEntry]:
        fake_gcp.seed_fleet(self.providers.gcp)
        gcp_fleet.install_sign_ins(self.home, self.providers)
        gcp_fleet.install_ssh(self.world, self.home)
        entries = []
        for project in self.providers.gcp.projects.values():
            for server in project.instances.values():
                entry = _entry(
                    "gcp", project.account, server.name, gcp_fleet.row_id(server.instance_id),
                    server.status, qualified=True,
                    ssh=server.instance_id == fake_gcp.SHOP_WEB_1_ID,
                )
                # Two servers share a name in one account: only the id picks one.
                entries.append(replace(entry, reference=entry.instance_id))
        return entries

    # -- Azure ---------------------------------------------------------------

    def _azure(self) -> list[FleetEntry]:
        fake_azure.seed_fleet(self.providers.azure)
        azure_fleet.install_ssh(self.world, self.home)
        entries = []
        for subscription in self.providers.azure.subscriptions.values():
            account = (
                azure_fleet.SECOND if subscription.tenant_id == fake_azure.SECOND_TENANT
                else azure_fleet.PRIMARY
            )
            for server in subscription.vms:
                entry = _entry(
                    "azure", account, server.name, azure_fleet.row_id(server.vm_id),
                    server.power, qualified=True,
                    ssh=server.vm_id == fake_azure.SHOP_WEB_1_ID,
                )
                # Two servers share a name in one account: only the id picks one.
                entries.append(replace(entry, reference=entry.instance_id))
        return entries

    # -- SSH and config ------------------------------------------------------

    def _custom_web_1(self) -> FleetEntry:
        self.world.install_client_key(self.home, remote_fleet.WEB_1_KEY)
        server = remote_fleet.web_1(self.world)
        return _entry("custom", "", server.name, f"custom-{server.name}", "-",
                      qualified=False, ssh=True)

    def _config(
        self, multi: bool, robot: HetznerRobotConfig, contract: bool, google: bool,
        azure: bool,
    ) -> None:
        # app-1 is reached through bastion-1 at its private address.
        assert remote_fleet.APP_1.private_ip is not None
        self.world.route(remote_fleet.APP_1.private_ip)
        self.world.install_client_key(self.home, f"{remote_fleet.APP_1.key_name}.pem")
        seed = self.seeder
        aws_accounts = [seed.aws_account(fleet.AWS_SECOND_ACCOUNT)] if multi else []
        hetzner_labels = (
            fleet.HETZNER_SECOND_ACCOUNT, *hetzner_images.EXTRA_PROJECTS, *hetzner_firewalls.EXTRA_PROJECTS,
            *hetzner_dns_fixtures.EXTRA_PROJECTS,
            load_balancer_fleet.EMPTY, load_balancer_fleet.UNAVAILABLE,
        ) if multi else ()
        hetzner_accounts = [seed.hetzner_account(label) for label in hetzner_labels]
        ovh_accounts = [seed.ovh_account(fleet.OVH_SECOND_ACCOUNT)] if multi else []
        instance_keys = {
            f"{CONTRACT_FAMILY}-{fake_contract.LAB_WEB_1_ID}": remote_fleet.WEB_1_KEY_PATH,
        } if contract else {}
        connections = remote_fleet.bastion_config()
        extra: dict[str, Any] = {}
        if google:
            instance_keys.update(gcp_fleet.instance_keys())
            connections["connection_rules"] += gcp_fleet.connection_rules()
            extra["gcp"] = gcp_fleet.gcp_config()
        if azure:
            instance_keys.update(azure_fleet.instance_keys())
            connections["connection_rules"] += azure_fleet.connection_rules()
            extra["azure"] = azure_fleet.azure_config()
        seed.config(
            instance_keys=instance_keys,
            aws=seed.aws_config(default_region=REGION, accounts=aws_accounts),
            hetzner=seed.hetzner_config(accounts=hetzner_accounts),
            hetzner_robot=robot,
            ovh=seed.ovh_config(accounts=ovh_accounts),
            custom_servers=[remote_fleet.web_1(self.world)],
            cloudwatch_default_region=REGION,
            cloudtrail_default_region=REGION,
            **connections,
            **extra,
        )


def fleet_summary(entries: Iterable[FleetEntry]) -> list[dict]:
    return [asdict(entry) for entry in entries]
