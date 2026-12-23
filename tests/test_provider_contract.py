"""The provider contract: field rules, server ids and plain-data records."""

from __future__ import annotations

import hashlib

import pytest

from servonaut.providers.contract import (
    ErrorCode,
    ListingProblem,
    PowerAction,
    ProviderBackend,
    ProviderError,
    RecordProblem,
    ServerListing,
    ServerRecord,
    server_id,
    validate_listing,
    validate_record,
)
from servonaut.providers.rows import native_id, record_to_row, ssh_hints

from .contract_fakes import record, registered_fake  # noqa: F401


def test_the_public_names_import() -> None:
    assert ProviderBackend and ServerListing and ListingProblem
    assert [a.value for a in PowerAction] == ["start", "stop", "reboot"]
    error = ProviderError(ErrorCode.RATE_LIMITED, "Slow down.", retry_after_seconds=3)
    assert (str(error), error.code, error.retry_after_seconds) == (
        "Slow down.", ErrorCode.RATE_LIMITED, 3,
    )


BAD_FIELDS = [
    ("id", ""),
    ("id", "x" * 513),
    ("id", "10\x001"),
    ("id", "bad\ud800"),
    ("id", 101),
    ("name", None),
    ("name", "n" * 256),
    ("state", "stopping"),
    ("state", ["running"]),
    ("type", 4),
    ("region", "r" * 129),
    ("public_ip", "not-an-ip"),
    ("public_ip", "10.0.0.1/24"),
    ("private_ip", "fe80::1%eth0"),
    ("private_ip", 167772161),
    ("hostname", "-oProxyCommand"),
    ("hostname", "web 1"),
    ("hostname", "a" * 254),
    ("ssh_username", "1root"),
    ("ssh_username", "a b"),
    ("ssh_username", "u" * 65),
    ("ssh_port", 0),
    ("ssh_port", 65536),
    ("ssh_port", True),
    ("ssh_port", "22"),
    ("tags", ["a"]),
    ("tags", {"a": 1}),
    ("tags", {1: "a"}),
]


@pytest.mark.parametrize("name,value", BAD_FIELDS)
def test_a_field_outside_the_contract_drops_the_record(name: str, value) -> None:
    fields = {"id": "101", "name": "web-1", "state": "running", name: value}
    with pytest.raises(RecordProblem):
        validate_record(ServerRecord(**fields))

    listing = validate_listing(
        "examplecloud",
        ServerListing((ServerRecord(**fields), record("102", "web-2")), True),
    )
    assert [r.id for r in listing.servers] == ["102"]
    assert len(listing.problems) == 1
    assert listing.complete is True


def test_text_fields_are_cleaned_of_control_characters() -> None:
    cleaned = validate_record(record(
        "101", "web\x1b[31m-1\u202e", type="small\n", region="eu\x00",
        hostname="web-1.example\x07", ssh_username="de\tploy",
        public_ip="1.1.1.1\n", tags={"ro\x1ble": "w\neb"},
    ))
    assert cleaned.name == "web[31m-1"
    assert (cleaned.type, cleaned.region) == ("small", "eu")
    assert (cleaned.hostname, cleaned.ssh_username) == ("web-1.example", "deploy")
    assert cleaned.public_ip == "1.1.1.1"
    assert cleaned.tags == {"role": "web"}


def test_empty_optional_values_mean_no_value() -> None:
    cleaned = validate_record(record(
        "101", "", public_ip="", private_ip="", hostname="", ssh_username="",
    ))
    assert cleaned.name == ""
    assert (cleaned.public_ip, cleaned.private_ip) == (None, None)
    assert (cleaned.hostname, cleaned.ssh_username, cleaned.ssh_port) == (None, None, None)


def test_server_id_is_family_and_native_id() -> None:
    assert server_id("examplecloud", "101") == "examplecloud-101"


@pytest.mark.parametrize("native", ["a..b", "project/42", "x" * 200, "has space"])
def test_server_id_hashes_a_native_id_that_does_not_fit(native: str) -> None:
    digest = hashlib.sha256(native.encode()).hexdigest()[:32]
    assert server_id("examplecloud", native) == f"examplecloud-x{digest}"


def test_ids_differing_only_in_case_are_kept_and_reported() -> None:
    listing = validate_listing(
        "examplecloud", ServerListing((record("Ab", "one"), record("aB", "two")), True),
    )
    assert [r.id for r in listing.servers] == ["Ab", "aB"]
    assert [p.scope for p in listing.problems] == ["aB"]


def test_an_id_listed_twice_keeps_the_first() -> None:
    listing = validate_listing(
        "examplecloud", ServerListing((record("1", "one"), record("1", "two")), True),
    )
    assert [r.name for r in listing.servers] == ["one"]
    assert [p.code for p in listing.problems] == [ErrorCode.CONFLICT]


@pytest.mark.parametrize("entry", [None, "web-1", {"id": "1"}])
def test_an_entry_that_is_no_record_is_dropped(entry) -> None:
    listing = validate_listing("examplecloud", ServerListing((entry,), True))
    assert listing.servers == () and len(listing.problems) == 1


def test_provider_problems_are_cleaned_and_malformed_ones_dropped() -> None:
    listing = validate_listing("examplecloud", ServerListing(
        (), False,
        (ListingProblem("eu\x1b", "no-such-code", "No\nanswer."), "nonsense"),
    ))
    assert listing.problems == (ListingProblem("eu", ErrorCode.INTERNAL, "Noanswer."),)


def test_anything_but_a_true_complete_flag_is_incomplete() -> None:
    assert validate_listing("examplecloud", ServerListing((), "yes")).complete is False


@pytest.mark.parametrize("listing", [None, [], ServerListing("abc", True)])
def test_something_that_is_no_listing_is_an_error(listing) -> None:
    with pytest.raises(ProviderError) as caught:
        validate_listing("examplecloud", listing)
    assert caught.value.code == ErrorCode.INTERNAL


def test_a_record_from_plain_data_ignores_unknown_fields() -> None:
    built = ServerRecord.from_mapping({
        "id": "101", "name": "web-1", "state": "running", "type": None, "tags": None,
        "ssh_port": 2222, "facts": {"plan": "small"}, "key_path": "/tmp/key",
    })
    assert built == ServerRecord("101", "web-1", "running", ssh_port=2222)
    listing = validate_listing("examplecloud", ServerListing((built,), True))
    assert listing.problems == ()


@pytest.mark.parametrize("data", [None, "web-1", [], {}, {"id": "1", "name": "n"}])
def test_bad_plain_data_is_reported_by_the_listing_not_raised(data) -> None:
    listing = validate_listing(
        "examplecloud", ServerListing((ServerRecord.from_mapping(data),), True),
    )
    assert listing.servers == () and len(listing.problems) == 1


def test_a_row_holds_only_the_known_keys(registered_fake) -> None:  # noqa: F811
    built = record(
        "a/b", "web-1", public_ip="9.9.9.9", hostname="web-1.example",
        ssh_username="deploy", ssh_port=2222, tags={"role": "web"},
    )
    row = record_to_row("examplecloud", validate_record(built))
    assert set(row) == {
        "id", "native_id", "name", "type", "state", "public_ip", "private_ip",
        "region", "key_name", "provider", "hostname", "username", "port", "tags",
    }
    assert row["id"] == server_id("examplecloud", "a/b")
    assert native_id(row) == "a/b"
    assert (row["provider"], row["key_name"]) == ("examplecloud", "")
    hints = ssh_hints(row)
    assert (hints.username, hints.port, hints.hostname) == ("deploy", 2222, "web-1.example")


def test_only_registered_contract_rows_have_hints(registered_fake) -> None:  # noqa: F811
    hinted = {"username": "deploy", "port": 2222, "hostname": "web-1.example"}
    for row in (
        {"id": "custom-web-1", "is_custom": True, "provider": "examplecloud", **hinted},
        {"id": "examplecloud-1", "is_shared": True, "provider": "examplecloud", **hinted},
        {"id": "i-0123456789abcdef0", **hinted},
        {"id": "vm-7", "provider": "othercloud", **hinted},
    ):
        hints = ssh_hints(row)
        assert (hints.username, hints.port, hints.hostname) == (None, None, None)


def test_a_row_without_a_native_id_is_refused() -> None:
    with pytest.raises(ValueError):
        native_id({"id": "examplecloud-1"})


def test_a_tag_beyond_a_limit_is_left_out_and_the_server_stays() -> None:
    tags = {"k" * 513: "long key", "long value": "v" * 1025, "k" * 512: "v" * 1024}
    tags.update({f"tag-{i}": "v" for i in range(120)})
    listing = validate_listing(
        "examplecloud", ServerListing((record("1", "web-1", tags=tags),), True),
    )
    assert listing.problems == ()
    kept = listing.servers[0].tags
    assert list(kept) == ["k" * 512, *(f"tag-{i}" for i in range(99))]
    assert kept["k" * 512] == "v" * 1024


def test_a_tag_that_is_no_text_drops_the_record_even_beyond_the_limit() -> None:
    tags = {f"tag-{i}": "v" for i in range(100)}
    tags["extra"] = 1
    with pytest.raises(RecordProblem):
        validate_record(record("1", "web-1", tags=tags))


@pytest.mark.parametrize("name", [
    "web-1\u200b", "web\u00ad-1\ufeff", "w\U000e0041eb-1", "web-1\u2028", "web\u2029-1",
    "\u115fweb\u1160-\u31641\uffa0", "web-1\ufe0f", "web\u034f-1", "w\u180beb-1",
    "web-1\U000e0100", "web-1\u2800", "web-1\u2065", "web-1\ufff0", "\u00a0web-1 ", "web-1\u3000",
])
def test_invisible_characters_cannot_tell_two_names_apart(name: str) -> None:
    listing = validate_listing("examplecloud", ServerListing((record("1", name),), True))
    assert [r.name for r in listing.servers] == ["web-1"]


def test_a_name_of_invisible_characters_is_an_empty_name() -> None:
    listing = validate_listing("examplecloud", ServerListing((record("1", "\u200b"),), True))
    assert [r.name for r in listing.servers] == [""]


def test_a_rejected_record_is_not_named_but_a_listed_one_is() -> None:
    listing = validate_listing("examplecloud", ServerListing((
        record("acme-db", "db", state="deallocating"), record("1", "a"), record("1", "a"),
    ), True))
    assert [p.scope for p in listing.problems] == ["", "1"]
    assert "acme-db" not in str(listing.problems)
