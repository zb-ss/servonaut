"""Provider failures name what went wrong instead of showing "None"."""

from __future__ import annotations

from types import SimpleNamespace
import pytest

from servonaut.utils.provider_errors import describe_provider_error


class _StrIsLiteral(Exception):
    def __str__(self) -> str:
        return "None"


class _WithStatus(Exception):
    def __init__(self, status_code: int) -> None:
        super().__init__("")
        self.status_code = status_code


class _WithResponse(Exception):
    def __init__(self) -> None:
        super().__init__()
        self.response = SimpleNamespace(status_code=404)


def test_normal_message_is_kept() -> None:
    assert describe_provider_error(RuntimeError("quota exceeded")) == "quota exceeded"


@pytest.mark.parametrize("error", [_StrIsLiteral(), RuntimeError(""), RuntimeError("  \n"), RuntimeError()])
def test_empty_text_falls_back_to_class_name(error: Exception) -> None:
    text = describe_provider_error(error)
    assert text == f"the provider returned no details ({type(error).__name__})"
    assert not text.endswith(": None") and "None" not in text


def test_http_status_is_preferred_over_class_name() -> None:
    assert describe_provider_error(_WithStatus(403)) == "the provider returned no details (HTTP 403)"
    assert describe_provider_error(_WithResponse()) == "the provider returned no details (HTTP 404)"


def _ovh_error(*args: object) -> Exception:
    from ovh.exceptions import ResourceNotFoundError

    response = SimpleNamespace(status_code=404, headers={"X-OVH-QUERYID": "EU.ext-1.example"})
    return ResourceNotFoundError(*args, response=response)


def test_ovh_error_without_message_ignores_the_query_id_line() -> None:
    error = _ovh_error(None)
    assert "OVH-Query-ID" in str(error)
    assert describe_provider_error(error) == "the provider returned no details (HTTP 404)"


def test_ovh_error_with_message_is_kept_whole() -> None:
    assert describe_provider_error(_ovh_error("Volume not found")).startswith("Volume not found")


def test_raising_str_falls_back_to_class_name() -> None:
    class _Broken(Exception):
        def __str__(self) -> str:
            raise RuntimeError("boom")

    assert describe_provider_error(_Broken()) == "the provider returned no details (_Broken)"
