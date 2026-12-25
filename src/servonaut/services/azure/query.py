"""The Resource Graph queries, and the one way a value gets into their text.

Resource Graph takes no query parameters, so this module is the injection
boundary: every value written into a query passes its name rule first and is
then quoted by :func:`quoted`. Subscription ids are not part of the text; they
travel in the request body.
"""

from __future__ import annotations

from typing import Sequence

from servonaut.config.azure_accounts import resource_group_problem
from servonaut.services.azure.locations import VM_ID_RE

_VMS = """\
Resources
| where type =~ 'microsoft.compute/virtualmachines'
"""

# One row per machine: its primary network interface, that interface's primary
# address and the public address attached to it.
_LIST_COLUMNS = """\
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

_LOOKUP_COLUMNS = """\
| project id, name, subscriptionId, resourceGroup, vmId = tostring(properties.vmId)
| order by id asc"""

_COUNT_COLUMNS = "| summarize servers = count()"

# Backslash first: the other replacements add backslashes of their own.
_ESCAPES = (("\\", "\\\\"), ("'", "\\'"), ("\n", "\\n"), ("\r", "\\r"), ("\t", "\\t"))


def quoted(value: str) -> str:
    """*value* as a single-quoted string literal of the query language.

    Raises:
        ValueError: It holds a character that cannot be written visibly.
    """
    escaped = value
    for character, replacement in _ESCAPES:
        escaped = escaped.replace(character, replacement)
    if not escaped.isprintable():
        raise ValueError("A query value holds a character that cannot be used.")
    return f"'{escaped}'"


def list_query(resource_groups: Sequence[str]) -> str:
    """Every virtual machine, or only those in *resource_groups*.

    Raises:
        ValueError: A name is not a resource group name. Nothing is left out
            silently: without its filter the query would list every group.
    """
    return f"{_VMS}{_group_filter(resource_groups)}{_LIST_COLUMNS}"


def lookup_query(vm_id: str) -> str:
    """Where the machine with this ``vmId`` is.

    Raises:
        ValueError: *vm_id* is not a machine id.
    """
    if not (isinstance(vm_id, str) and VM_ID_RE.fullmatch(vm_id)):
        raise ValueError("Not a virtual machine ID.")
    return f"{_VMS}| where properties.vmId =~ {quoted(vm_id)}\n{_LOOKUP_COLUMNS}"


def count_query(resource_groups: Sequence[str] = ()) -> str:
    """One row whose ``servers`` counts the machines :func:`list_query` would list.

    Raises:
        ValueError: As :func:`list_query`.
    """
    return f"{_VMS}{_group_filter(resource_groups)}{_COUNT_COLUMNS}"


def _group_filter(resource_groups: Sequence[str]) -> str:
    if not resource_groups:
        return ""
    for name in resource_groups:
        problem = resource_group_problem(name)
        if problem is not None:
            raise ValueError(problem)
    names = ", ".join(quoted(name) for name in resource_groups)
    return f"| where resourceGroup in~ ({names})\n"
