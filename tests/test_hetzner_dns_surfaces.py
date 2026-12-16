"""Console DNS tools are available only on the explicitly guarded local surface."""
from servonaut.mcp.tool_schemas import TOOL_SCHEMAS, chat_tool_names
from servonaut.services.ai_tool_bridge import _LOCAL_TOOL_HANDLERS
from servonaut.services.relay_listener import probe_tool_allowed


def test_dns_tools_remain_local_and_no_probe_can_dispatch_them() -> None:
    names = {
        "hetzner_list_dns_zones", "hetzner_get_dns_zone", "hetzner_list_dns_rrsets", "hetzner_get_dns_rrset",
        "hetzner_list_pending_dns_actions", "hetzner_get_dns_action_status", "hetzner_apply_dns_action",
    }
    assert names <= TOOL_SCHEMAS.keys()
    assert names.isdisjoint(chat_tool_names())
    assert names.isdisjoint(_LOCAL_TOOL_HANDLERS)
    assert all(not probe_tool_allowed(name) for name in names)
