"""One server, as the contract knows it."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field, fields

from servonaut_connector._errors import SetupError
from servonaut_connector._scrub import Scrubber

STATES = ("running", "stopped", "pending", "shutting-down", "terminated", "unknown")
_CUT = {"name": 255, "type": 128, "region": 128}
_MAX_TAGS = 100
_TAG_KEY_MAX = 512
_TAG_VALUE_MAX = 1024
_OPTIONAL_TEXT = ("type", "region", "public_ip", "private_ip", "hostname", "ssh_username")


@dataclass(frozen=True)
class Server:
    """One server of the account. ``id`` is the provider's permanent id.

    ``Server(id=str(item["id"]), name=item["name"], state="running")``
    """

    id: str
    name: str = ""
    state: str = "unknown"
    type: str | None = None
    region: str | None = None
    public_ip: str | None = None
    private_ip: str | None = None
    hostname: str | None = None
    ssh_username: str | None = None
    ssh_port: int | None = None
    tags: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self.id, str) or not self.id:
            raise SetupError("Server: id must be a text that is not empty. Write str(...).")
        if self.name is None:
            object.__setattr__(self, "name", "")
        self._check_texts()
        if self.state not in STATES:
            raise SetupError(
                f"Server: state must be one of {', '.join(STATES)}. "
                "Translate the provider's word with connector.states({...})."
            )
        if self.ssh_port is not None and type(self.ssh_port) is not int:
            raise SetupError("Server: ssh_port must be a whole number.")
        self._check_tags()

    def _check_texts(self) -> None:
        for key in ("name", *_OPTIONAL_TEXT):
            value = getattr(self, key)
            if value is not None and not isinstance(value, str):
                raise SetupError(f"Server: {key} must be text, not {type(value).__name__}.")

    def _check_tags(self) -> None:
        tags = {} if self.tags is None else self.tags
        if not isinstance(tags, Mapping):
            raise SetupError("Server: tags must be a table of text to text.")
        tags = {key: "" if value is None else value for key, value in tags.items()}
        if not all(isinstance(k, str) and isinstance(v, str) for k, v in tags.items()):
            raise SetupError("Server: tags must be a table of text to text.")
        object.__setattr__(self, "tags", tags)

    def record(self, secrets: Scrubber) -> dict:
        """The fields to send: within the contract's limits and without secrets."""
        values = {item.name: getattr(self, item.name) for item in fields(self)}
        values = {key: value for key, value in values.items() if value not in (None, {})}
        values = secrets.data(values)
        if values["id"] != self.id:
            raise SetupError(
                "Server: an id holds a secret value or a broken character. "
                "Use the provider's id.",
            )
        for key, limit in _CUT.items():
            if key in values:
                values[key] = values[key][:limit]
        if "tags" in values:
            fitting = [
                (key, value) for key, value in values["tags"].items()
                if len(key) <= _TAG_KEY_MAX and len(value) <= _TAG_VALUE_MAX
            ]
            values["tags"] = dict(fitting[:_MAX_TAGS])
        return values
