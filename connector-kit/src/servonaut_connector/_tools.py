"""Extra agent tools: their input schema comes from the function's signature."""

from __future__ import annotations

import inspect
import typing
from collections.abc import Callable
from typing import Any

from servonaut_connector._errors import ProviderError, SetupError

_TYPES = {str: "string", int: "integer", float: "number", bool: "boolean", list: "array"}


def input_schema(name: str, function: Callable[..., Any]) -> dict:
    """The JSON schema of the arguments ``function`` takes."""
    hints = typing.get_type_hints(function)
    properties: dict[str, dict] = {}
    required = []
    for parameter in inspect.signature(function).parameters.values():
        hint = hints.get(parameter.name, str)
        kind = _TYPES.get(typing.get_origin(hint) or hint)
        if kind is None or parameter.kind in (parameter.VAR_POSITIONAL, parameter.VAR_KEYWORD):
            raise SetupError(
                f"Tool {name!r}: give the argument {parameter.name!r} one of the types "
                "str, int, float, bool or list."
            )
        properties[parameter.name] = {"type": kind}
        if parameter.default is parameter.empty:
            required.append(parameter.name)
    return {"type": "object", "properties": properties, "required": required}


def check_arguments(schema: dict, arguments: dict) -> None:
    """Refuse arguments the function does not take."""
    accepted = {
        "string": (str,), "integer": (int,), "number": (int, float),
        "boolean": (bool,), "array": (list,),
    }
    known = schema["properties"]
    wrong = set(schema["required"]) - set(arguments) or set(arguments) - set(known)
    wrong = wrong or any(
        type(value) not in accepted[known[key]["type"]] for key, value in arguments.items()
    )
    if wrong:
        raise ProviderError("unsupported", "The tool does not take these arguments.")
