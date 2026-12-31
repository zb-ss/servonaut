"""The limits connectors run under, read from the config.

A hand-edited config can tune a limit but not switch it off: a value that is
not a usable number gives the default, and one outside its bounds is moved to
the nearer bound. The bounds are part of the app, not settings.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, fields
from typing import TYPE_CHECKING, Dict, Tuple, Union

from servonaut.config.schema import ConnectorsConfig
from servonaut.connectors.transport import TransportLimits

if TYPE_CHECKING:
    from servonaut.config.schema import AppConfig

Number = Union[int, float]
_MIB = 1024 * 1024
_DAY = 86_400

# (lowest, highest) for every number. Where the highest is the default, the
# connector contract names it: it can be lowered and not raised.
_BOUNDS: Dict[str, Tuple[Number, Number]] = {
    "start_timeout_seconds": (1, 300),
    "call_timeout_seconds": (1, 300),
    "listing_timeout_seconds": (1, 600),
    "power_timeout_seconds": (1, 300),
    "tool_call_timeout_seconds": (1, 600),
    "test_timeout_seconds": (1, 300),
    "write_timeout_seconds": (0.5, 60),
    "idle_stop_seconds": (1, _DAY),
    "stop_grace_seconds": (0.1, 30),
    "quit_grace_seconds": (0.1, 10),
    "kill_grace_seconds": (0.5, 30),
    "exit_drain_seconds": (0.1, 10),
    "shutdown_timeout_seconds": (1, 60),
    "restart_limit": (1, 20),
    "restart_window_seconds": (60, 3600),
    "restart_backoff_seconds": (0.5, 60),
    "restart_backoff_max_seconds": (1, 3600),
    "restart_suspend_seconds": (30, _DAY),
    "max_running_processes": (1, 64),
    "max_concurrent_calls": (1, 32),
    "slow_start_warning_seconds": (1, 300),
    "max_message_bytes": (65_536, 8 * _MIB),
    "max_junk_lines": (1, 1000),
    "max_unsolicited_messages_per_minute": (1, 60_000),
    "stderr_keep_bytes": (1024, _MIB),
    "max_stderr_bytes_per_minute": (65_536, 64 * _MIB),
    "stderr_tail_lines": (1, 200),
    "stderr_line_max_chars": (80, 4000),
    "max_page_servers": (1, 500),
    "max_listing_pages": (1, 1000),
    "max_listing_servers": (1, 100_000),
    "max_listing_bytes": (65_536, 256 * _MIB),
    "max_listing_problems": (1, 500),
    "max_cursor_chars": (16, 1024),
    "max_retry_after_seconds": (1, _DAY),
    "max_tools": (1, 64),
    "tool_arguments_max_bytes": (1024, _MIB),
    "tool_output_max_chars": (1000, 200_000),
    "tool_info_max_chars": (500, 100_000),
    "max_open_tool_confirmations": (1, 256),
    "setting_value_max_chars": (64, 65_536),
    "setting_list_max_items": (1, 1000),
}


@dataclass(frozen=True)
class HostLimits:
    """Every limit of the connector host, safe to use as it is."""

    transport: TransportLimits
    pass_proxy_settings: bool
    start_timeout_seconds: float
    call_timeout_seconds: float
    listing_timeout_seconds: float
    power_timeout_seconds: float
    tool_call_timeout_seconds: float
    test_timeout_seconds: float
    idle_stop_seconds: float
    shutdown_timeout_seconds: float
    restart_limit: int
    restart_window_seconds: float
    restart_backoff_seconds: float
    restart_backoff_max_seconds: float
    restart_suspend_seconds: float
    max_running_processes: int
    max_concurrent_calls: int
    slow_start_warning_seconds: float
    max_page_servers: int
    max_listing_pages: int
    max_listing_servers: int
    max_listing_bytes: int
    max_listing_problems: int
    max_cursor_chars: int
    max_retry_after_seconds: int
    max_tools: int
    tool_arguments_max_bytes: int
    tool_output_max_chars: int
    tool_info_max_chars: int
    max_open_tool_confirmations: int
    setting_value_max_chars: int
    setting_list_max_items: int


def _usable(value: object, default: Number, lowest: Number, highest: Number) -> Number:
    """*value* within its bounds, or *default* when it is no usable number."""
    # ``bool`` is an int in Python; a whole-number limit takes no fraction.
    accepted = (int,) if type(default) is int else (int, float)
    # NaN, zero, negative and endless all fail this comparison.
    if type(value) not in accepted or not 0 < value < math.inf:
        return default
    return type(default)(min(max(value, lowest), highest))


_GIB = 1024 * _MIB
_MARKET_BOUNDS: Dict[str, Tuple[Number, Number]] = {
    # A block has to arrive: not more than a week between two looks.
    "market_refresh_seconds": (300, 7 * _DAY),
    "market_retry_seconds": (60, 7 * _DAY),  # and never above the refresh time
    "market_fetch_timeout_seconds": (1, 300),
    "market_fetch_deadline_seconds": (1, 600),
    "package_download_seconds": (10, 3600),
    "tool_download_seconds": (10, 3600),
    "install_min_free_bytes": (_MIB, 100 * _GIB),
    "install_command_seconds": (60, 7200),
    "install_stall_seconds": (10, 3600),
    "install_total_seconds": (60, 14_400),
    "wheel_max_files": (10, 100_000),
    "wheel_max_unpacked_bytes": (_MIB, _GIB),
    "lock_max_pins": (1, 5000),
    "tool_max_archive_bytes": (_MIB, _GIB),
    "tool_max_binary_bytes": (_MIB, _GIB),
}


@dataclass(frozen=True)
class MarketLimits:
    """Every setting of the marketplace and of installing from it."""

    market_enabled: bool
    package_index_url: str  # whoever uses it checks it, and refuses a bad one
    market_refresh_seconds: int
    market_retry_seconds: int
    market_fetch_timeout_seconds: float
    market_fetch_deadline_seconds: float
    package_download_seconds: float
    tool_download_seconds: float
    install_min_free_bytes: int
    install_command_seconds: float
    install_stall_seconds: float
    install_total_seconds: float
    wheel_max_files: int
    wheel_max_unpacked_bytes: int
    lock_max_pins: int
    tool_max_archive_bytes: int
    tool_max_binary_bytes: int


def market_limits_from(config: "AppConfig") -> MarketLimits:
    """The configured marketplace settings."""
    block, defaults = config.connectors, ConnectorsConfig()
    address = block.package_index_url
    if not isinstance(address, str) or not address.strip():
        address = defaults.package_index_url
    values = {
        name: _usable(getattr(block, name), getattr(defaults, name), *bounds)
        for name, bounds in _MARKET_BOUNDS.items()
    }
    values["market_retry_seconds"] = min(
        values["market_retry_seconds"], values["market_refresh_seconds"],
    )
    return MarketLimits(
        market_enabled=block.market_enabled, package_index_url=address.strip(), **values,
    )


def limits_from(config: "AppConfig") -> HostLimits:
    """The configured limits."""
    block, defaults = config.connectors, ConnectorsConfig()
    values = {
        name: _usable(getattr(block, name), getattr(defaults, name), *bounds)
        for name, bounds in _BOUNDS.items()
    }
    transport = {item.name: values.pop(item.name) for item in fields(TransportLimits)}
    return HostLimits(
        transport=TransportLimits(**transport),
        pass_proxy_settings=block.pass_proxy_settings,
        **values,
    )
