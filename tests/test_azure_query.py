"""The Resource Graph query text and how values are written into it."""

from __future__ import annotations

import pytest

from servonaut.services.azure.query import count_query, list_query, lookup_query, quoted

VM_ID = "55555555-aaaa-bbbb-cccc-555555555555"  # leak-guard:allow, a made-up ID

# The exact text: a change needs a new check against the real service, because
# no local fake can prove that Azure accepts a query.
GOLDEN = """\
Resources
| where type =~ 'microsoft.compute/virtualmachines'
| extend nicCount = array_length(properties.networkProfile.networkInterfaces)
| mv-expand nic = properties.networkProfile.networkInterfaces
| where nicCount == 1 or nic.properties.primary =~ 'true'
| project id, name, location, subscriptionId, resourceGroup, tags,
    vmId = tostring(properties.vmId),
    size = tostring(properties.hardwareProfile.vmSize),
    power = tostring(properties.extended.instanceView.powerState.code),
    adminUsername = tostring(properties.osProfile.adminUsername),
    priority = tostring(properties.priority),
    scaleSet = tostring(properties.virtualMachineScaleSet.id),
    nicId = tolower(tostring(nic.id))
| join kind=leftouter (
    Resources
    | where type =~ 'microsoft.network/networkinterfaces'
    | extend configCount = array_length(properties.ipConfigurations)
    | mv-expand ipconfig = properties.ipConfigurations
    | where configCount == 1 or ipconfig.properties.primary =~ 'true'
    | project nicId = tolower(id),
        privateIp = tostring(ipconfig.properties.privateIPAddress),
        publicIpId = tolower(tostring(ipconfig.properties.publicIPAddress.id))
  ) on nicId
| join kind=leftouter (
    Resources
    | where type =~ 'microsoft.network/publicipaddresses'
    | project publicIpId = tolower(id),
        publicIp = tostring(properties.ipAddress),
        fqdn = tostring(properties.dnsSettings.fqdn)
  ) on publicIpId
| project id, name, location, subscriptionId, resourceGroup, tags, vmId, size, power,
    adminUsername, priority, scaleSet, privateIp, publicIp, fqdn
| order by id asc"""


def test_the_list_query_text() -> None:
    assert list_query([]) == GOLDEN


def test_resource_groups_filter_the_machines_only() -> None:
    lines = GOLDEN.split("\n")
    lines.insert(2, "| where resourceGroup in~ ('web-rg', 'db_(eu).1')")
    assert list_query(["web-rg", "db_(eu).1"]) == "\n".join(lines)


@pytest.mark.parametrize("name", [
    "a'b", "a') | where 1==1 //", "a\\", "a\nb", "web\n", "a b", 'a"b', "web.", "", 5,
])
def test_a_name_outside_the_rule_never_reaches_the_query(name: object) -> None:
    with pytest.raises(ValueError):
        list_query(["web-rg", name])


def test_non_ascii_letters_of_a_name_are_kept() -> None:
    assert "in~ ('café-Ärger-组')" in list_query(["café-Ärger-组"])


def test_names_differing_in_case_are_written_as_given() -> None:
    assert "in~ ('Web', 'web')" in list_query(["Web", "web"])


@pytest.mark.parametrize("value, literal", [
    ("web", "'web'"),
    ("it's", r"'it\'s'"),
    ("a\\", "'a\\\\'"),
    ("\\'", "'\\\\\\''"),
    ("a\nb\r\tc", r"'a\nb\r\tc'"),
    ('say "x"', "'say \"x\"'"),
    ("Ärger", "'Ärger'"),
    ("", "''"),
])
def test_quoting(value: str, literal: str) -> None:
    assert quoted(value) == literal


@pytest.mark.parametrize("value", ["a\x00", "a\x0bb", "a\u2028b", "a\u202eb", "\ud800"])
def test_an_invisible_character_is_refused(value: str) -> None:
    with pytest.raises(ValueError):
        quoted(value)


def test_the_lookup_query() -> None:
    assert lookup_query(VM_ID) == (
        "Resources\n"
        "| where type =~ 'microsoft.compute/virtualmachines'\n"
        f"| where properties.vmId =~ '{VM_ID}'\n"
        "| project id, name, subscriptionId, resourceGroup, vmId = tostring(properties.vmId)\n"
        "| order by id asc"
    )


@pytest.mark.parametrize("vm_id", ["", "web-1", f"{VM_ID}'", f"{VM_ID}\n", None])
def test_only_a_machine_id_is_looked_up(vm_id: object) -> None:
    with pytest.raises(ValueError):
        lookup_query(vm_id)


def test_the_count_query() -> None:
    assert count_query() == (
        "Resources\n"
        "| where type =~ 'microsoft.compute/virtualmachines'\n"
        "| summarize servers = count()"
    )


def test_the_count_query_takes_the_group_filter() -> None:
    assert "resourceGroup in~ ('shop-rg')\n| summarize" in count_query(["shop-rg"])
