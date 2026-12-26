"""Tests for client-side wire-format validators."""

from __future__ import annotations

import pytest

from servonaut.utils.validation import (
    BUILTIN_PROVIDERS,
    ValidationError,
    validate_item_id,
    validate_provider,
    validate_server_id,
)


class TestValidateProvider:
    @pytest.mark.parametrize("provider", ["aws", "ovh", "hetzner", "hetzner-robot", "gcp", "azure"])
    def test_accepts_allowed(self, provider: str) -> None:
        assert validate_provider(provider) == provider

    @pytest.mark.parametrize(
        "raw,expected",
        [("AWS", "aws"), ("  ovh ", "ovh"), ("Hetzner", "hetzner")],
    )
    def test_normalizes_case_and_whitespace(self, raw: str, expected: str) -> None:
        assert validate_provider(raw) == expected

    @pytest.mark.parametrize("provider", ["digitalocean", "examplecloud", "custom", "team", "shared", "", " "])
    def test_rejects_unknown(self, provider: str) -> None:
        with pytest.raises(ValidationError, match="Unknown provider"):
            validate_provider(provider)

    def test_rejects_non_string(self) -> None:
        with pytest.raises(ValidationError, match="must be a string"):
            validate_provider(None)  # type: ignore[arg-type]

    def test_the_built_in_set(self) -> None:
        assert BUILTIN_PROVIDERS == frozenset(
            {"aws", "ovh", "hetzner", "hetzner-robot", "gcp", "azure"}
        )


class TestValidateItemId:
    @pytest.mark.parametrize(
        "item_id",
        [
            "i-0abc1234def567890",
            "hetzner-server-001",
            "my_instance",
            "X",
            "a" * 64,
            "_-_-",
            "ovh-srv_12-AB",
        ],
    )
    def test_accepts_valid(self, item_id: str) -> None:
        assert validate_item_id(item_id) == item_id

    @pytest.mark.parametrize(
        "item_id",
        [
            "",
            "a" * 65,
            "with space",
            "with/slash",
            "with.dot",
            "with:colon",
            "with$dollar",
            "with;semi",
            "naïve",
            "trailing\n",
            "--help",
            "-a",
        ],
    )
    def test_rejects_invalid(self, item_id: str) -> None:
        with pytest.raises(ValidationError, match="must match"):
            validate_item_id(item_id)

    def test_rejects_non_string(self) -> None:
        with pytest.raises(ValidationError, match="must be a string"):
            validate_item_id(12345)  # type: ignore[arg-type]


class TestValidateServerId:
    @pytest.mark.parametrize(
        "server_id", ["i-0abc1234def567890", "vultr-a.b_c", "X", "a" * 128],
    )
    def test_accepts_valid(self, server_id: str) -> None:
        assert validate_server_id(server_id) == server_id

    @pytest.mark.parametrize(
        "server_id",
        ["", "a" * 129, "..", "a..b", ".hidden", "-a", "_a", "with space", "a/b", "a:b", "web-1\n", "naïve"],
    )
    def test_rejects_invalid(self, server_id: str) -> None:
        with pytest.raises(ValidationError, match="must start"):
            validate_server_id(server_id)

    def test_rejects_non_string(self) -> None:
        with pytest.raises(ValidationError, match="must be a string"):
            validate_server_id(12345)  # type: ignore[arg-type]
