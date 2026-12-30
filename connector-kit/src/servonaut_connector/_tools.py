"""Extra agent tools: their input schema comes from the function's signature."""

from __future__ import annotations

import inspect
import re
import types
import typing
from collections.abc import Callable
from typing import Any

from servonaut_connector._errors import ProviderError, SetupError

_TYPES = {str: "string", int: "integer", float: "number", bool: "boolean", list: "array"}
# What could turn a value into another address once it is put into a path.
_PATH_CHARACTERS = re.compile(r"[/?#\\%\x00-\x1f\x7f-\x9f\ud800-\udfff]")


def input_schema(name: str, function: Callable[..., Any]) -> dict:
    """The JSON schema of the arguments ``function`` takes."""
    hints = typing.get_type_hints(function)
    properties: dict[str, dict] = {}
    required = []
    for parameter in inspect.signature(function).parameters.values():
        hint = _without_none(hints.get(parameter.name, str))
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


def _without_none(hint: Any) -> Any:
    """``str`` for ``str | None`` and ``Optional[str]``."""
    if typing.get_origin(hint) not in (typing.Union, types.UnionType):
        return hint
    others = [item for item in typing.get_args(hint) if item is not type(None)]
    return others[0] if len(others) == 1 else hint


def check_free_text(name: str, schema: dict, free_text: typing.Iterable[str]) -> frozenset[str]:
    """The arguments the author opened for any text, checked against the function."""
    texts = {
        key for key, value in schema["properties"].items()
        if value["type"] in ("string", "array")
    }
    opened = None if isinstance(free_text, str) else frozenset(free_text)
    if opened is None or not opened <= texts:
        raise SetupError(
            f"Tool {name!r}: free_text names str or list arguments of the function, "
            'for example free_text=("note",).'
        )
    return opened


def _texts(value: Any) -> typing.Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, (list, dict)):
        items = [*value, *value.values()] if isinstance(value, dict) else value
        for item in items:
            yield from _texts(item)


def _check_texts(arguments: dict, free_text: frozenset[str]) -> None:
    for key, value in arguments.items():
        if key in free_text:
            continue
        if any(text in (".", "..") or _PATH_CHARACTERS.search(text) for text in _texts(value)):
            raise ProviderError(
                "unsupported",
                f"'{key}' can't hold / ? # \\ % or a control character, and can't be '.' or '..'.",
            )


def check_arguments(schema: dict, arguments: dict, free_text: frozenset[str]) -> None:
    """Refuse arguments the function does not take, and text that changes a path."""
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
    _check_texts(arguments, free_text)
