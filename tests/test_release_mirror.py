"""The release mirror: its script against an in-memory bucket, and its workflow's contract.

The bucket stand-in enforces the conditional writes the real store honours
(If-None-Match, If-Match, Content-MD5), so the "never replace a published
file" and "never move a channel backwards" rules are exercised, not mocked.
Update manifests are signed with a key generated for the test and checked
with a trust policy that pins it, the way the app pins its release keys.
The workflow's resolve step runs for real under bash.
"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import inspect
import io
import json
import os
import re
import subprocess
import sys
import textwrap
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import MappingProxyType
from typing import Any

import pytest
from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from servonaut.distribution import (
    ManifestDowngradeError,
    OperatingSystemTooOldError,
    ReleaseChannel,
    ReleaseManifest,
    TrustPolicy,
    canonicalize_json,
    channels_accepted_by,
    check_downgrade,
    normalize_arch,
    normalize_platform,
    parse_semver,
    release_trust_policy,
    resolve_target_artifact,
    trust_root,
    verify_manifest,
)
from servonaut.distribution.manifest import parse_timestamp
from servonaut.runtime import DistributionKind

from scripts.distribution import desktop_preview, package_macos

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / ".github/scripts/release-mirror.py"
WORKFLOWS = ROOT / ".github/workflows"
WORKFLOW = WORKFLOWS / "release-mirror.yml"
REQUIREMENTS = ROOT / ".github/requirements/release-mirror.txt"
REPO = "example-org/example-app"
BASE = "https://mirror.example.org"


def _load():
    spec = importlib.util.spec_from_file_location("release_mirror", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    # Dataclasses resolve their annotations through sys.modules.
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


mirror = _load()


# ---------------------------------------------------------------------------
# Fixtures: a release on disk and a bucket that enforces conditional writes
# ---------------------------------------------------------------------------


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _subdir(tmp_path: Path, name: str) -> Path:
    path = tmp_path / name
    path.mkdir()
    return path


def _release(
    tmp_path: Path, version: str = "1.2.3", extra: dict[str, bytes] | None = None, macos: bool = False
) -> tuple[Path, dict[str, int]]:
    """A downloaded release: desktop package, install scripts and their SUMS files.

    With macos, also the two macOS disk images and the SUMS file that lists them.
    """
    files = {
        f"servonaut-desktop-preview_{version}_amd64.deb": b"deb payload " * 100,
        "install.sh": b"#!/bin/sh\necho install\n",
        "install.ps1": b"Write-Output install\n",
    }
    deb = f"servonaut-desktop-preview_{version}_amd64.deb"
    files[f"servonaut-desktop-preview_{version}_SHA256SUMS"] = f"{_sha256(files[deb])}  {deb}\n".encode()
    files["install-scripts_SHA256SUMS"] = (
        f"{_sha256(files['install.sh'])}  install.sh\n{_sha256(files['install.ps1'])}  install.ps1\n".encode()
    )
    if macos:
        dmgs = {
            f"servonaut-desktop-preview_{version}_{target}.dmg": f"{target} image ".encode() * 50
            for target in ("macos-arm64", "macos-x64")
        }
        files.update(dmgs)
        files[f"servonaut-desktop-preview_{version}_macos_SHA256SUMS"] = "".join(
            f"{_sha256(data)}  {name}\n" for name, data in dmgs.items()
        ).encode()
    files.update(extra or {})
    directory = tmp_path / "files"
    directory.mkdir(exist_ok=True)
    for name, data in files.items():
        (directory / name).write_bytes(data)
    return directory, {name: len(data) for name, data in files.items()}


def _plan(tmp_path: Path, tag: str = "v1.2.3", prerelease: bool = False, macos: bool = False) -> tuple[Path, dict[str, Any]]:
    directory, sizes = _release(tmp_path, tag[1:], macos=macos)
    assets, _ = mirror.verify(directory, tag, sizes)
    plan = {
        "tag": tag,
        "prerelease": prerelease,
        "published_at": "2026-01-02T03:04:05Z",
        "release_url": f"https://github.com/{REPO}/releases/tag/{tag}",
        "assets": [mirror.asdict(asset) for asset in assets],
    }
    return directory, plan


def _error(status: int, code: str) -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": "refused"}, "ResponseMetadata": {"HTTPStatusCode": status}}, "Op")


class FakeBucket:
    """An object store with the conditional writes R2 honours."""

    def __init__(self) -> None:
        self.objects: dict[str, dict[str, Any]] = {}
        self.puts: list[dict[str, Any]] = []
        self.fail_puts: list[ClientError] = []
        self.immutable_prefix: str | None = None

    def put_object(self, *, Bucket: str, Key: str, Body: Any, ContentType: str, CacheControl: str,
                   Metadata: dict[str, str] | None = None, ContentMD5: str | None = None,
                   IfNoneMatch: str | None = None, IfMatch: str | None = None) -> dict[str, str]:
        data = Body.read() if hasattr(Body, "read") else Body
        self.puts.append({"Key": Key, "IfNoneMatch": IfNoneMatch, "IfMatch": IfMatch, "ContentMD5": ContentMD5})
        if self.fail_puts:
            raise self.fail_puts.pop(0)
        if ContentMD5 is not None and ContentMD5 != base64.b64encode(hashlib.md5(data).digest()).decode():
            raise _error(400, "BadDigest")
        existing = self.objects.get(Key)
        if existing is not None and self.immutable_prefix and Key.startswith(self.immutable_prefix):
            raise _error(409, "ObjectLockedByBucketPolicy")
        if IfNoneMatch == "*" and existing is not None:
            raise _error(412, "PreconditionFailed")
        if IfMatch is not None and (existing is None or existing["etag"] != IfMatch):
            raise _error(412, "PreconditionFailed")
        etag = f'"{hashlib.md5(data).hexdigest()}"'
        self.objects[Key] = {"data": data, "etag": etag, "type": ContentType, "cache": CacheControl, "meta": Metadata or {}}
        return {"ETag": etag}

    def head_object(self, *, Bucket: str, Key: str) -> dict[str, Any]:
        if Key not in self.objects:
            raise _error(404, "404")
        stored = self.objects[Key]
        return {"Metadata": stored["meta"], "ContentLength": len(stored["data"]), "ETag": stored["etag"]}

    def get_object(self, *, Bucket: str, Key: str) -> dict[str, Any]:
        if Key not in self.objects:
            raise _error(404, "NoSuchKey")
        stored = self.objects[Key]
        return {"Body": io.BytesIO(stored["data"]), "ETag": stored["etag"]}

    def delete_object(self, *, Bucket: str, Key: str) -> None:
        if self.immutable_prefix and Key.startswith(self.immutable_prefix):
            raise _error(409, "ObjectLockedByBucketPolicy")
        self.objects.pop(Key, None)

    def list_objects_v2(self, *, Bucket: str, Prefix: str) -> dict[str, Any]:
        return {"Contents": [{"Key": key} for key in sorted(self.objects) if key.startswith(Prefix)]}


# ---------------------------------------------------------------------------
# Tags and SUMS files
# ---------------------------------------------------------------------------


def test_a_final_release_sorts_after_its_candidates() -> None:
    assert mirror.parse_tag("v2.30.0rc7") < mirror.parse_tag("v2.30.0")
    assert mirror.parse_tag("v2.30.0rc2") < mirror.parse_tag("v2.30.0rc10")
    assert mirror.parse_tag("v2.29.9") < mirror.parse_tag("v2.30.0rc1")


@pytest.mark.parametrize("tag", ["2.30.0", "v2.30", "v2.30.0-rc1", "v02.30.0", "v2.30.0rc0", "master"])
def test_only_release_tags_are_accepted(tag: str) -> None:
    with pytest.raises(mirror.MirrorError):
        mirror.parse_tag(tag)


def test_sums_files_in_text_and_binary_mode_parse() -> None:
    digest = "a" * 64
    assert mirror.parse_sums(f"{digest}  one.deb\n\n{digest} *two.sh\n", "SUMS") == {"one.deb": digest, "two.sh": digest}


@pytest.mark.parametrize(
    "text",
    [
        "",
        "not a digest  file\n",
        f"{'A' * 64}  upper.deb\n",
        f"{'a' * 64}  ../escape.deb\n",
        f"{'a' * 64}  dir/file.deb\n",
        f"{'a' * 64}  same.deb\n{'b' * 64}  same.deb\n",
    ],
)
def test_malformed_sums_files_are_refused(text: str) -> None:
    with pytest.raises(mirror.MirrorError):
        mirror.parse_sums(text, "SUMS")


# ---------------------------------------------------------------------------
# Verification
# ---------------------------------------------------------------------------


def test_verified_files_carry_their_kind_type_and_checksums(tmp_path: Path) -> None:
    directory, sizes = _release(tmp_path)
    assets, notices = mirror.verify(directory, "v1.2.3", sizes)

    assert notices == []
    assert [(asset.name, asset.kind, asset.checksums_name) for asset in assets] == [
        ("servonaut-desktop-preview_1.2.3_amd64.deb", "desktop-deb", "servonaut-desktop-preview_1.2.3_SHA256SUMS"),
        ("install.ps1", "install-script", "install-scripts_SHA256SUMS"),
        ("install.sh", "install-script", "install-scripts_SHA256SUMS"),
        ("install-scripts_SHA256SUMS", "checksums", None),
        ("servonaut-desktop-preview_1.2.3_SHA256SUMS", "checksums", None),
    ]
    deb = assets[0]
    assert (deb.content_type, deb.platform, deb.arch) == ("application/vnd.debian.binary-package", "linux", "x86_64")
    assert {asset.content_type for asset in assets[1:]} == {"text/plain; charset=utf-8"}
    assert deb.sha256 == _sha256((directory / deb.name).read_bytes())


def test_a_file_that_differs_from_its_sums_entry_stops_everything(tmp_path: Path) -> None:
    directory, sizes = _release(tmp_path)
    (directory / "install.sh").write_bytes(b"#!/bin/sh\necho evil\n")
    sizes["install.sh"] = (directory / "install.sh").stat().st_size

    with pytest.raises(mirror.MirrorError, match="install.sh does not match"):
        mirror.verify(directory, "v1.2.3", sizes)


def test_files_no_sums_lists_and_unknown_files_are_skipped_with_a_notice(tmp_path: Path) -> None:
    directory, sizes = _release(tmp_path, extra={"notes.txt": b"hello\n"})
    unknown = b"other\n"
    (directory / "other.bin").write_bytes(unknown)
    sizes["other.bin"] = len(unknown)
    sums = directory / "install-scripts_SHA256SUMS"
    sums.write_bytes(sums.read_bytes() + f"{_sha256(unknown)}  other.bin\n".encode())
    sizes[sums.name] = sums.stat().st_size

    assets, notices = mirror.verify(directory, "v1.2.3", sizes)

    assert "notes.txt" not in {asset.name for asset in assets}
    assert "other.bin" not in {asset.name for asset in assets}
    assert notices == [
        "notes.txt: skipped, no SHA256SUMS asset lists it",
        "other.bin: skipped, not a file the mirror serves",
    ]


def test_an_incomplete_download_is_refused(tmp_path: Path) -> None:
    directory, sizes = _release(tmp_path)
    sizes["install.sh"] += 1

    with pytest.raises(mirror.MirrorError, match="did not download completely"):
        mirror.verify(directory, "v1.2.3", sizes)


def test_a_sums_file_listing_a_missing_file_is_refused(tmp_path: Path) -> None:
    directory, sizes = _release(tmp_path)
    (directory / "install.ps1").unlink()
    del sizes["install.ps1"]

    with pytest.raises(mirror.MirrorError, match="lists install.ps1, which the release lacks"):
        mirror.verify(directory, "v1.2.3", sizes)


def test_a_file_that_is_no_release_asset_is_refused(tmp_path: Path) -> None:
    directory, sizes = _release(tmp_path)
    (directory / "stray").write_bytes(b"x")

    with pytest.raises(mirror.MirrorError, match="not an asset of the release"):
        mirror.verify(directory, "v1.2.3", sizes)


def test_a_symlink_is_never_followed(tmp_path: Path) -> None:
    directory, sizes = _release(tmp_path)
    (directory / "link.sh").symlink_to(directory / "install.sh")
    sizes["link.sh"] = 1

    with pytest.raises(mirror.MirrorError, match="not a regular file"):
        mirror.verify(directory, "v1.2.3", sizes)


MAC_SUMS = "servonaut-desktop-preview_1.2.3_macos_SHA256SUMS"
ARM_DMG = "servonaut-desktop-preview_1.2.3_macos-arm64.dmg"
X64_DMG = "servonaut-desktop-preview_1.2.3_macos-x64.dmg"


def test_macos_disk_images_are_mirrored_against_their_own_sums(tmp_path: Path) -> None:
    directory, sizes = _release(tmp_path, macos=True)

    assets, notices = mirror.verify(directory, "v1.2.3", sizes)

    assert notices == []
    desktop = [(a.name, a.kind, a.platform, a.arch, a.checksums_name) for a in assets if a.kind.startswith("desktop-")]
    assert desktop == [
        ("servonaut-desktop-preview_1.2.3_amd64.deb", "desktop-deb", "linux", "x86_64", "servonaut-desktop-preview_1.2.3_SHA256SUMS"),
        (ARM_DMG, "desktop-dmg", "darwin", "arm64", MAC_SUMS),
        (X64_DMG, "desktop-dmg", "darwin", "x86_64", MAC_SUMS),
    ]
    assert {a.content_type for a in assets if a.kind == "desktop-dmg"} == {"application/x-apple-diskimage"}
    # The macOS SUMS never collides with the Linux one, and is mirrored as well.
    assert [a.name for a in assets if a.kind == "checksums"] == [
        "install-scripts_SHA256SUMS",
        "servonaut-desktop-preview_1.2.3_SHA256SUMS",
        MAC_SUMS,
    ]


def test_a_disk_image_that_differs_from_the_macos_sums_stops_everything(tmp_path: Path) -> None:
    directory, sizes = _release(tmp_path, macos=True)
    (directory / X64_DMG).write_bytes(b"tampered image " * 50)
    sizes[X64_DMG] = (directory / X64_DMG).stat().st_size

    with pytest.raises(mirror.MirrorError, match=f"{X64_DMG} does not match its digest in {MAC_SUMS}"):
        mirror.verify(directory, "v1.2.3", sizes)


def test_mirrored_disk_images_are_downloaded_again_and_compared(tmp_path: Path) -> None:
    directory, plan = _plan(tmp_path, macos=True)

    report = mirror.check_public(plan, BASE, "", _fetcher(_served(directory, plan)))

    assert len(report) == 8
    assert any(line.startswith(f"{BASE}/v1.2.3/{ARM_DMG} ") for line in report)


# ---------------------------------------------------------------------------
# Uploads
# ---------------------------------------------------------------------------


def test_files_are_uploaded_once_with_their_digest_and_headers(tmp_path: Path) -> None:
    directory, plan = _plan(tmp_path)
    assets = [mirror.Asset(**raw) for raw in plan["assets"]]
    bucket = FakeBucket()

    outcomes = mirror.upload(bucket, "b", directory, "v1.2.3", assets, "")

    assert [outcome for _, outcome in outcomes] == ["uploaded"] * 5
    deb = bucket.objects["v1.2.3/servonaut-desktop-preview_1.2.3_amd64.deb"]
    assert deb["type"] == "application/vnd.debian.binary-package"
    assert deb["cache"] == "public, max-age=31536000, immutable"
    assert deb["meta"] == {"sha256": assets[0].sha256}
    assert all(put["IfNoneMatch"] == "*" and put["ContentMD5"] for put in bucket.puts)


def test_a_re_run_keeps_the_files_already_mirrored(tmp_path: Path) -> None:
    directory, plan = _plan(tmp_path)
    assets = [mirror.Asset(**raw) for raw in plan["assets"]]
    bucket = FakeBucket()
    mirror.upload(bucket, "b", directory, "v1.2.3", assets, "")
    before = {key: stored["data"] for key, stored in bucket.objects.items()}

    outcomes = mirror.upload(bucket, "b", directory, "v1.2.3", assets, "")

    assert [outcome for _, outcome in outcomes] == ["already mirrored"] * 5
    assert {key: stored["data"] for key, stored in bucket.objects.items()} == before


def test_a_different_file_under_a_published_key_is_refused(tmp_path: Path) -> None:
    directory, plan = _plan(tmp_path)
    assets = [mirror.Asset(**raw) for raw in plan["assets"]]
    bucket = FakeBucket()
    bucket.objects["v1.2.3/install.sh"] = {"data": b"other", "etag": '"x"', "type": "t", "cache": "c", "meta": {"sha256": "0" * 64}}

    with pytest.raises(mirror.MirrorError, match="already holds a different file"):
        mirror.upload(bucket, "b", directory, "v1.2.3", assets, "")
    assert bucket.objects["v1.2.3/install.sh"]["data"] == b"other"


def test_a_concurrent_upload_of_the_same_key_is_retried(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(mirror.time, "sleep", lambda _: None)
    directory, plan = _plan(tmp_path)
    deb = mirror.Asset(**plan["assets"][0])
    bucket = FakeBucket()
    bucket.fail_puts.append(_error(409, "ConditionalRequestConflict"))

    assert mirror.upload(bucket, "b", directory, "v1.2.3", [deb], "") == [(f"v1.2.3/{deb.name}", "uploaded")]


def test_other_storage_errors_are_not_mistaken_for_an_existing_file(tmp_path: Path) -> None:
    directory, plan = _plan(tmp_path)
    deb = mirror.Asset(**plan["assets"][0])
    bucket = FakeBucket()
    bucket.fail_puts.append(_error(403, "AccessDenied"))

    with pytest.raises(ClientError):
        mirror.upload(bucket, "b", directory, "v1.2.3", [deb], "")


@pytest.mark.parametrize("prefix", ["v1/", "latest.json", "../x/", "_Upper/", "_rehearsal"])
def test_a_rehearsal_prefix_can_never_reach_released_files(prefix: str) -> None:
    with pytest.raises(mirror.MirrorError):
        mirror.check_prefix(prefix)
    assert mirror.check_prefix("_rehearsal/") == "_rehearsal/"


# ---------------------------------------------------------------------------
# Channel files
# ---------------------------------------------------------------------------


def test_the_manifest_follows_schema_1(tmp_path: Path) -> None:
    _, plan = _plan(tmp_path)

    manifest = mirror.manifest_for(plan, BASE, REPO, "")

    assert list(manifest) == ["schema", "version", "tag", "published_at", "release_url", "assets"]
    assert manifest["schema"] == 1 and manifest["version"] == "1.2.3"
    deb = manifest["assets"][0]
    assert list(deb) == ["name", "kind", "platform", "arch", "size", "sha256", "url", "github_url", "checksums_name"]
    assert deb["url"] == f"{BASE}/v1.2.3/servonaut-desktop-preview_1.2.3_amd64.deb"
    assert deb["github_url"] == f"https://github.com/{REPO}/releases/download/v1.2.3/servonaut-desktop-preview_1.2.3_amd64.deb"
    assert isinstance(deb["size"], int)
    script = manifest["assets"][1]
    assert "platform" not in script and script["checksums_name"] == "install-scripts_SHA256SUMS"
    assert "checksums_name" not in manifest["assets"][-1]
    assert "md5" not in json.dumps(manifest)


@pytest.mark.parametrize(
    "tag,prerelease,latest,expected",
    [
        ("v1.2.3", False, "v1.2.3", ["latest.json", "channels/pre.json"]),
        ("v1.2.2", False, "v1.2.3", ["channels/pre.json"]),
        ("v1.3.0rc1", True, "v1.2.3", ["channels/pre.json"]),
    ],
)
def test_only_githubs_latest_stable_release_may_become_latest_json(tag: str, prerelease: bool, latest: str, expected: list[str]) -> None:
    plan = {"tag": tag, "prerelease": prerelease}

    assert mirror.channel_keys(plan, latest, "") == expected
    assert mirror.channel_keys(plan, latest, "_rehearsal/") == [f"_rehearsal/{key}" for key in expected]


def _manifest(tag: str) -> dict[str, Any]:
    return {"schema": 1, "version": tag[1:], "tag": tag, "published_at": "", "release_url": "", "assets": []}


def test_a_channel_file_is_created_and_then_left_alone() -> None:
    bucket = FakeBucket()

    assert mirror.write_channel(bucket, "b", "latest.json", _manifest("v1.2.3")) == "written"
    assert bucket.puts[-1]["IfNoneMatch"] == "*"
    assert mirror.write_channel(bucket, "b", "latest.json", _manifest("v1.2.3")) == "unchanged"
    stored = bucket.objects["latest.json"]
    assert (stored["type"], stored["cache"]) == ("application/json", "public, max-age=300")
    assert json.loads(stored["data"]) == _manifest("v1.2.3")


@pytest.mark.parametrize(
    "current,new,outcome",
    [
        ("v1.2.3", "v1.2.4", "written"),
        ("v1.3.0rc2", "v1.3.0", "written"),
        ("v1.2.4", "v1.2.3", "kept, it names the newer v1.2.4"),
        ("v1.3.0", "v1.3.0rc2", "kept, it names the newer v1.3.0"),
    ],
)
def test_a_channel_file_never_moves_to_an_older_release(current: str, new: str, outcome: str) -> None:
    bucket = FakeBucket()
    mirror.write_channel(bucket, "b", "channels/pre.json", _manifest(current))

    etag_before = bucket.objects["channels/pre.json"]["etag"]

    assert mirror.write_channel(bucket, "b", "channels/pre.json", _manifest(new)) == outcome
    if outcome == "written":
        # Conditional on the version this run read.
        assert bucket.puts[-1]["IfMatch"] == etag_before
    assert json.loads(bucket.objects["channels/pre.json"]["data"])["tag"] == max(current, new, key=mirror.parse_tag)


def test_a_newer_release_with_more_files_replaces_the_same_releases_manifest() -> None:
    bucket = FakeBucket()
    mirror.write_channel(bucket, "b", "latest.json", _manifest("v1.2.3"))
    fuller = {**_manifest("v1.2.3"), "assets": [{"name": "install.sh"}]}

    assert mirror.write_channel(bucket, "b", "latest.json", fuller) == "written"


def test_a_channel_write_that_loses_a_race_re_reads_and_decides_again() -> None:
    bucket = FakeBucket()
    mirror.write_channel(bucket, "b", "latest.json", _manifest("v1.2.3"))
    # Another run writes a newer release between this run's read and write.
    real_put = bucket.put_object

    def racing_put(**kwargs: Any) -> dict[str, str]:
        if kwargs.get("IfMatch") and not getattr(racing_put, "raced", False):
            racing_put.raced = True
            real_put(Bucket="b", Key="latest.json", Body=json.dumps(_manifest("v1.2.5")).encode(),
                     ContentType="application/json", CacheControl="c")
        return real_put(**kwargs)

    bucket.put_object = racing_put  # type: ignore[method-assign]

    assert mirror.write_channel(bucket, "b", "latest.json", _manifest("v1.2.4")) == "kept, it names the newer v1.2.5"


def test_an_unreadable_channel_file_is_repaired() -> None:
    bucket = FakeBucket()
    bucket.objects["latest.json"] = {"data": b"not json", "etag": '"e"', "type": "t", "cache": "c", "meta": {}}

    assert mirror.write_channel(bucket, "b", "latest.json", _manifest("v1.2.3")) == "written"


# ---------------------------------------------------------------------------
# Update manifests
# ---------------------------------------------------------------------------

KEY = Ed25519PrivateKey.generate()
KEY_ID = "test-release-key"
SIGNER = (KEY, KEY_ID)
SIGNED_AT = datetime(2026, 1, 3, tzinfo=timezone.utc)
STABLE_JSON = "manifest/stable.json"
PREVIEW_JSON = "manifest/preview.json"


def _policy_for(key: Ed25519PrivateKey = KEY, origin: str = BASE + "/"):
    """Trust policies built like the app's, pinning only the test key."""
    def policy(build_channel: str) -> TrustPolicy:
        return TrustPolicy(
            trusted_public_keys={KEY_ID: key.public_key()},
            allowed_origin_prefixes=(origin,),
            allowed_channels=channels_accepted_by(ReleaseChannel(build_channel)),
        )
    return policy


POLICY_FOR = _policy_for()


def _pem(key: Any, encryption: Any = None) -> str:
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, encryption or serialization.NoEncryption()
    ).decode()


def _raw_public(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _update_manifest(
    tmp_path: Path, tag: str = "v1.2.3", signed_at: datetime = SIGNED_AT, signer: tuple[Any, str] = SIGNER,
    base: str = BASE, prefix: str = "",
) -> tuple[Path, dict[str, Any], Any]:
    """A release with Linux and macOS desktop files, and its signed update manifest."""
    root = tmp_path / tag
    root.mkdir(exist_ok=True)
    directory, plan = _plan(root, tag, prerelease="rc" in tag, macos=True)
    return directory, plan, mirror.update_manifest(plan, base, prefix, signer, signed_at, 14)


def _body(manifest: Any) -> bytes:
    """A manifest's bytes as stored, without the publish-time check."""
    return canonicalize_json(manifest.to_dict()) + b"\n"


def test_the_update_manifest_lists_each_desktop_file_of_the_release(tmp_path: Path) -> None:
    _, plan, manifest = _update_manifest(tmp_path)

    assert (manifest.product_version, manifest.channel, manifest.packaging_revision) == ("1.2.3", ReleaseChannel.STABLE, 1)
    assert (manifest.published_at, manifest.expires_at) == ("2026-01-03T00:00:00Z", "2026-01-17T00:00:00Z")
    assert [
        (a.artifact_id, a.kind.value, a.distribution, a.platform, a.arch, a.min_os, a.filename) for a in manifest.artifacts
    ] == [
        ("ubuntu_deb-linux-x86_64", "ubuntu_deb", DistributionKind.PACKAGED_DESKTOP, "linux", "x86_64", None,
         "servonaut-desktop-preview_1.2.3_amd64.deb"),
        ("macos_dmg-darwin-arm64", "macos_dmg", DistributionKind.PACKAGED_DESKTOP, "darwin", "arm64", "13.0", ARM_DMG),
        ("macos_dmg-darwin-x86_64", "macos_dmg", DistributionKind.PACKAGED_DESKTOP, "darwin", "x86_64", "13.0", X64_DMG),
    ]
    planned = {raw["name"]: raw for raw in plan["assets"]}
    for artifact in manifest.artifacts:
        assert artifact.download_url == f"{BASE}/v1.2.3/{artifact.filename}"
        assert (artifact.sha256, artifact.byte_size) == (planned[artifact.filename]["sha256"], planned[artifact.filename]["size"])
    assert [signature.key_id for signature in manifest.signatures] == [KEY_ID]
    verify_manifest(manifest, POLICY_FOR("stable"), now=SIGNED_AT)


@pytest.mark.parametrize(
    "host,machine,os_version,expected",
    [
        ("linux", "x86_64", None, "servonaut-desktop-preview_1.2.3_amd64.deb"),
        ("darwin", "arm64", "14.2", ARM_DMG),
        ("darwin", "x86_64", "13.0", X64_DMG),
    ],
)
def test_an_app_on_each_host_finds_exactly_its_own_file(
    tmp_path: Path, host: str, machine: str, os_version: str | None, expected: str
) -> None:
    _, _, manifest = _update_manifest(tmp_path)

    found = resolve_target_artifact(
        manifest, DistributionKind.PACKAGED_DESKTOP, platform_name=host, machine_arch=machine, os_version=os_version
    )

    assert found.filename == expected


def test_the_disk_images_need_macos_13(tmp_path: Path) -> None:
    _, _, manifest = _update_manifest(tmp_path)

    with pytest.raises(OperatingSystemTooOldError):
        resolve_target_artifact(
            manifest, DistributionKind.PACKAGED_DESKTOP, platform_name="darwin", machine_arch="arm64", os_version="12.7"
        )


def test_a_candidate_gets_a_preview_manifest_that_sorts_between_its_neighbours(tmp_path: Path) -> None:
    _, _, manifest = _update_manifest(tmp_path, "v1.3.0rc2")

    assert (manifest.product_version, manifest.channel) == ("1.3.0-rc.2", ReleaseChannel.PREVIEW)
    versions = ["1.2.9"] + [mirror.manifest_version(tag) for tag in ("v1.3.0rc2", "v1.3.0rc10", "v1.3.0")]
    precedence = [parse_semver(version).precedence for version in versions]
    assert precedence == sorted(precedence) and len(set(map(str, precedence))) == 4
    for tag in ("v1.3.0rc2", "v1.3.0", "v0.0.1rc1"):
        assert mirror.manifest_tag(mirror.manifest_version(tag)) == tag


@pytest.mark.parametrize("version", ["1.3.0rc2", "1.3.0-rc2", "1.3.0-rc.0", "v1.3.0", "1.3", "1.3.0-beta.1", 7, None])
def test_only_release_versions_name_a_release(version: object) -> None:
    with pytest.raises(mirror.MirrorError, match="is not the version of a release"):
        mirror.manifest_tag(version)


def test_a_release_without_desktop_files_gets_no_update_manifest(tmp_path: Path) -> None:
    _, plan = _plan(tmp_path)
    plan["assets"] = [raw for raw in plan["assets"] if raw["kind"] != "desktop-deb"]

    assert mirror.update_manifest(plan, BASE, "", SIGNER, SIGNED_AT, 14) is None


def test_the_manifest_is_checked_with_the_apps_own_pinned_trust_policy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(trust_root, "PINNED_RELEASE_KEYS", MappingProxyType({KEY_ID: _raw_public(KEY).hex()}))
    mirror_origin = next(o for o in trust_root.ALLOWED_ARTIFACT_ORIGINS if not o.startswith("https://github.com/"))
    _, _, manifest = _update_manifest(tmp_path, base=mirror_origin)

    body = mirror.published_manifest(manifest, "stable", SIGNED_AT)

    verify_manifest(ReleaseManifest.from_json(body), release_trust_policy(ReleaseChannel.STABLE), now=SIGNED_AT)
    assert mirror.app_trust_policy("preview").allowed_channels == channels_accepted_by(ReleaseChannel.PREVIEW)
    # Files anywhere but an origin the app pins are refused.
    _, _, elsewhere = _update_manifest(tmp_path, base="https://downloads.example.net")
    with pytest.raises(mirror.MirrorError, match="stable channel would refuse .* not in allowed origins"):
        mirror.published_manifest(elsewhere, "stable", SIGNED_AT)


def test_while_the_app_pins_no_key_no_manifest_is_published(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(trust_root, "PINNED_RELEASE_KEYS", MappingProxyType({}))
    _, _, manifest = _update_manifest(tmp_path)

    with pytest.raises(mirror.MirrorError, match="pins no release key"):
        mirror.published_manifest(manifest, "stable", SIGNED_AT)


@pytest.mark.parametrize("signer", [(Ed25519PrivateKey.generate(), KEY_ID), (KEY, "another-key")], ids=["other-key", "other-id"])
def test_a_manifest_the_app_does_not_trust_is_never_published(tmp_path: Path, signer: tuple[Any, str]) -> None:
    _, _, manifest = _update_manifest(tmp_path, signer=signer)

    with pytest.raises(mirror.MirrorError, match="stable channel would refuse"):
        mirror.published_manifest(manifest, "stable", SIGNED_AT, POLICY_FOR)


def test_stable_builds_are_never_offered_a_candidate(tmp_path: Path) -> None:
    _, _, candidate = _update_manifest(tmp_path, "v1.3.0rc1")
    _, _, stable = _update_manifest(tmp_path, "v1.2.3")

    with pytest.raises(mirror.MirrorError, match="stable channel would refuse .* not permitted"):
        mirror.published_manifest(candidate, "stable", SIGNED_AT, POLICY_FOR)
    # Preview builds take candidates, and move on to a stable release.
    assert mirror.published_manifest(candidate, "preview", SIGNED_AT, POLICY_FOR)
    assert mirror.published_manifest(stable, "preview", SIGNED_AT, POLICY_FOR)


def test_the_published_bytes_are_the_signed_manifest(tmp_path: Path) -> None:
    _, _, manifest = _update_manifest(tmp_path)

    body = mirror.published_manifest(manifest, "stable", SIGNED_AT, POLICY_FOR)

    assert ReleaseManifest.from_json(body) == manifest
    assert body.endswith(b"\n") and b"\n" not in body[:-1]


# ---------------------------------------------------------------------------
# The manifests agree with the release builds and with the app that reads them
# ---------------------------------------------------------------------------


def test_the_mirror_checks_its_manifests_with_the_keys_the_app_ships(tmp_path: Path) -> None:
    for channel in ("stable", "preview"):
        assert set(mirror.app_trust_policy(channel).trusted_public_keys) == set(trust_root.PINNED_RELEASE_KEYS)
    mirror_origin = next(o for o in trust_root.ALLOWED_ARTIFACT_ORIGINS if not o.startswith("https://github.com/"))
    pinned_id = next(iter(trust_root.PINNED_RELEASE_KEYS))
    # Neither another key under a pinned id, nor an id the app does not pin, gets through.
    for signer, refusal in (
        ((Ed25519PrivateKey.generate(), pinned_id), "verification failed"),
        ((KEY, "not-a-pinned-key"), "found 0"),
    ):
        _, _, manifest = _update_manifest(tmp_path, base=mirror_origin, signer=signer)
        with pytest.raises(mirror.MirrorError, match=f"stable channel would refuse .*{refusal}"):
            mirror.published_manifest(manifest, "stable", SIGNED_AT)


def test_the_manifests_are_written_where_the_app_reads_them() -> None:
    mirror_origin = next(o for o in trust_root.ALLOWED_ARTIFACT_ORIGINS if not o.startswith("https://github.com/"))
    written = {channel: mirror_origin + key for key, channel in mirror.UPDATE_MANIFESTS.values()}

    assert written == dict(trust_root.DEFAULT_MANIFEST_URLS)


@pytest.mark.parametrize("tag", ["v2.31.0", "v2.31.0rc2"])
def test_every_file_the_desktop_previews_attach_is_mirrored_as_the_app_spells_its_host(tag: str) -> None:
    preview = desktop_preview.preview_for_tag(tag)
    version = preview.product_version
    builds = {preview.deb_asset: ("linux", desktop_preview.ARCHITECTURE)} | {
        preview.macos_dmg_asset(target): tuple(target.split("-")) for target in desktop_preview.MACOS_TARGETS
    }

    for name, (system, machine) in builds.items():
        described = mirror.describe(name, version)
        assert described is not None and described["kind"] in mirror.DESKTOP_KINDS
        assert (described["platform"], described["arch"]) == (normalize_platform(system), normalize_arch(machine))
    for sums in (preview.sums_asset, preview.macos_sums_asset):
        assert mirror.describe(sums, version) == {"kind": "checksums", "content_type": mirror.TEXT}
    assert mirror.desktop_checksums_names(version) == (preview.sums_asset, preview.macos_sums_asset)
    assert mirror.DESKTOP_PREFIX == desktop_preview.ASSET_PREFIX


def test_the_disk_images_need_the_macos_version_the_app_bundle_declares() -> None:
    declared = inspect.signature(package_macos.assemble_app_bundle).parameters["min_os_version"].default

    assert mirror.DESKTOP_KINDS["desktop-dmg"][1] == declared


@pytest.mark.parametrize("tag,channel", [("v2.31.0", "stable"), ("v2.31.0rc2", "preview")])
def test_a_release_build_is_never_offered_its_own_release(tmp_path: Path, tag: str, channel: str) -> None:
    # The release identity the preview workflows stamp into the build's marker.
    build = desktop_preview.preview_for_tag(tag)
    _, _, manifest = _update_manifest(tmp_path, tag)

    assert manifest.channel.value == build.identity.channel == channel
    assert manifest.packaging_revision == build.identity.packaging_revision == mirror.PACKAGING_REVISION
    with pytest.raises(ManifestDowngradeError, match="No update available"):
        check_downgrade(manifest, build.product_version, build.identity.packaging_revision)


def test_builds_of_earlier_releases_are_offered_the_newer_one(tmp_path: Path) -> None:
    _, _, candidate = _update_manifest(tmp_path, "v2.31.0rc2")
    _, _, final = _update_manifest(tmp_path, "v2.31.0")

    for older in ("v2.30.4", "v2.31.0rc1"):
        build = desktop_preview.preview_for_tag(older)
        check_downgrade(candidate, build.product_version, build.identity.packaging_revision)
    build = desktop_preview.preview_for_tag("v2.31.0rc2")
    check_downgrade(final, build.product_version, build.identity.packaging_revision)


@pytest.mark.parametrize(
    "tag,prerelease,latest,expected",
    [
        ("v1.2.3", False, "v1.2.3", [(STABLE_JSON, "stable"), (PREVIEW_JSON, "preview")]),
        ("v1.2.2", False, "v1.2.3", [(PREVIEW_JSON, "preview")]),
        ("v1.3.0rc1", True, "v1.2.3", [(PREVIEW_JSON, "preview")]),
    ],
)
def test_stable_json_follows_latest_json_and_preview_json_follows_pre_json(
    tag: str, prerelease: bool, latest: str, expected: list[tuple[str, str]]
) -> None:
    plan = {"tag": tag, "prerelease": prerelease}

    assert mirror.manifest_keys(plan, latest, "") == expected
    assert mirror.manifest_keys(plan, latest, "_rehearsal/") == [(f"_rehearsal/{key}", channel) for key, channel in expected]


def test_an_update_manifest_is_written_short_lived(tmp_path: Path) -> None:
    _, _, manifest = _update_manifest(tmp_path)
    body = mirror.published_manifest(manifest, "preview", SIGNED_AT, POLICY_FOR)
    bucket = FakeBucket()

    assert mirror.write_manifest(bucket, "b", PREVIEW_JSON, body, (mirror.parse_tag("v1.2.3"), 1), "preview", POLICY_FOR) == "written"

    stored = bucket.objects[PREVIEW_JSON]
    assert (stored["type"], stored["cache"], stored["data"]) == ("application/json", "public, max-age=300", body)
    assert bucket.puts[-1]["IfNoneMatch"] == "*"


@pytest.mark.parametrize(
    "current,new,outcome",
    [
        ("v1.2.3", "v1.2.4", "written"),
        ("v1.3.0rc2", "v1.3.0", "written"),
        ("v1.3.0rc9", "v1.3.0rc10", "written"),
        # The same release again renews its expiry.
        ("v1.2.3", "v1.2.3", "written"),
        ("v1.2.4", "v1.2.3", "kept, it names the newer v1.2.4"),
        ("v1.3.0", "v1.3.0rc2", "kept, it names the newer v1.3.0"),
        ("v1.3.0rc10", "v1.3.0rc9", "kept, it names the newer v1.3.0rc10"),
    ],
)
def test_an_update_manifest_never_moves_to_an_older_release(tmp_path: Path, current: str, new: str, outcome: str) -> None:
    bodies = {tag: _body(_update_manifest(tmp_path, tag)[2]) for tag in (current, new)}
    bucket = FakeBucket()
    mirror.write_manifest(bucket, "b", PREVIEW_JSON, bodies[current], (mirror.parse_tag(current), 1), "preview", POLICY_FOR)
    etag_before = bucket.objects[PREVIEW_JSON]["etag"]

    assert mirror.write_manifest(bucket, "b", PREVIEW_JSON, bodies[new], (mirror.parse_tag(new), 1), "preview", POLICY_FOR) == outcome
    if outcome == "written":
        assert bucket.puts[-1]["IfMatch"] == etag_before
    stored = ReleaseManifest.from_json(bucket.objects[PREVIEW_JSON]["data"])
    assert stored.product_version == mirror.manifest_version(max(current, new, key=mirror.parse_tag))


def _repackaged(tmp_path: Path, revision: int) -> bytes:
    """v1.2.3's update manifest for another packaging revision, signed."""
    _, _, manifest = _update_manifest(tmp_path)
    return _body(mirror.signed_manifest(
        manifest.product_version, channel=manifest.channel, packaging_revision=revision,
        artifacts=manifest.artifacts, signer=SIGNER, now=SIGNED_AT, validity_days=14,
    ))


def test_a_newer_packaging_of_the_same_release_is_kept(tmp_path: Path) -> None:
    bucket = FakeBucket()
    bucket.objects[STABLE_JSON] = {"data": _repackaged(tmp_path, 2), "etag": '"e"', "type": "t", "cache": "c", "meta": {}}

    assert mirror.write_manifest(bucket, "b", STABLE_JSON, b"{}", (mirror.parse_tag("v1.2.3"), 1), "stable", POLICY_FOR) == "kept, it names the newer v1.2.3"


@pytest.mark.parametrize(
    "stored",
    [
        # Claims a far newer release, but no key signed it.
        {"product_version": "99.0.0", "packaging_revision": 1},
        {"product_version": "1.2.3", "packaging_revision": 99},
    ],
)
def test_an_unsigned_manifest_naming_a_newer_release_is_replaced(tmp_path: Path, stored: dict[str, Any]) -> None:
    """The bucket is never trusted: only a pinned key's signature holds a newer release in place."""
    _, _, manifest = _update_manifest(tmp_path)
    body = mirror.published_manifest(manifest, "stable", SIGNED_AT, POLICY_FOR)
    bucket = FakeBucket()
    bucket.objects[STABLE_JSON] = {"data": json.dumps(stored).encode(), "etag": '"e"', "type": "t", "cache": "c", "meta": {}}

    assert mirror.write_manifest(bucket, "b", STABLE_JSON, body, (mirror.parse_tag("v1.2.3"), 1), "stable", POLICY_FOR) == "written"
    assert bucket.puts[-1]["IfMatch"] == '"e"'
    assert bucket.objects[STABLE_JSON]["data"] == body


def test_a_newer_manifest_a_key_the_app_does_not_pin_signed_is_replaced(tmp_path: Path) -> None:
    _, _, manifest = _update_manifest(tmp_path)
    body = mirror.published_manifest(manifest, "stable", SIGNED_AT, POLICY_FOR)
    foreign = _body(_update_manifest(tmp_path, "v9.0.0", signer=(Ed25519PrivateKey.generate(), KEY_ID))[2])
    bucket = FakeBucket()
    bucket.objects[STABLE_JSON] = {"data": foreign, "etag": '"e"', "type": "t", "cache": "c", "meta": {}}

    assert mirror.write_manifest(bucket, "b", STABLE_JSON, body, (mirror.parse_tag("v1.2.3"), 1), "stable", POLICY_FOR) == "written"
    assert bucket.objects[STABLE_JSON]["data"] == body


def test_mirroring_a_release_again_replaces_a_junk_manifest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The recovery the refresh names for a manifest it cannot renew works."""
    _with_signing(monkeypatch)
    bucket = FakeBucket()
    _seed_desktop_controls(bucket)
    junk = json.dumps({"product_version": "99.0.0"}).encode()
    for key in (STABLE_JSON, PREVIEW_JSON):
        bucket.objects[key] = {"data": junk, "etag": f'"{key}"', "type": "t", "cache": "c", "meta": {}}
    monkeypatch.setattr(mirror, "bucket_client", lambda: (bucket, "b"))
    _, plan = _plan(tmp_path, macos=True)

    assert mirror.main(_manifests_args(tmp_path, plan)) == 0

    out = capsys.readouterr().out
    assert f"- `{STABLE_JSON}`: written" in out and f"- `{PREVIEW_JSON}`: written" in out
    for key, channel in ((STABLE_JSON, "stable"), (PREVIEW_JSON, "preview")):
        verify_manifest(ReleaseManifest.from_json(bucket.objects[key]["data"]), POLICY_FOR(channel))


def test_an_unreadable_update_manifest_is_repaired() -> None:
    bucket = FakeBucket()
    bucket.objects[STABLE_JSON] = {"data": b"not json", "etag": '"e"', "type": "t", "cache": "c", "meta": {}}

    assert mirror.write_manifest(bucket, "b", STABLE_JSON, b"{}", (mirror.parse_tag("v1.2.3"), 1), "stable", POLICY_FOR) == "written"
    assert bucket.puts[-1]["IfMatch"] == '"e"'


def test_a_manifest_write_that_loses_a_race_re_reads_and_decides_again(tmp_path: Path) -> None:
    bodies = {tag: _body(_update_manifest(tmp_path, tag)[2]) for tag in ("v1.2.3", "v1.2.4", "v1.2.5")}
    bucket = FakeBucket()
    mirror.write_manifest(bucket, "b", STABLE_JSON, bodies["v1.2.3"], (mirror.parse_tag("v1.2.3"), 1), "stable", POLICY_FOR)
    real_put = bucket.put_object

    def racing_put(**kwargs: Any) -> dict[str, str]:
        if kwargs.get("IfMatch") and not getattr(racing_put, "raced", False):
            racing_put.raced = True
            real_put(Bucket="b", Key=STABLE_JSON, Body=bodies["v1.2.5"], ContentType="application/json", CacheControl="c")
        return real_put(**kwargs)

    bucket.put_object = racing_put  # type: ignore[method-assign]

    outcome = mirror.write_manifest(bucket, "b", STABLE_JSON, bodies["v1.2.4"], (mirror.parse_tag("v1.2.4"), 1), "stable", POLICY_FOR)

    assert outcome == "kept, it names the newer v1.2.5"


def test_the_manifest_periods_default_to_two_weeks_and_one_week() -> None:
    assert mirror.manifest_days("", "") == (14, 7)
    assert mirror.manifest_days("30", " 10 ") == (30, 10)


@pytest.mark.parametrize(
    "validity,refresh",
    [("0", ""), ("14.5", ""), ("-3", ""), ("two", ""), ("91", ""), ("", "14"), ("7", "10"), ("", "0")],
)
def test_unusable_manifest_periods_are_refused(validity: str, refresh: str) -> None:
    with pytest.raises(mirror.MirrorError, match="RELEASE_MANIFEST_"):
        mirror.manifest_days(validity, refresh)


@pytest.mark.parametrize("key,key_id", [("", ""), ("key", ""), ("", KEY_ID), ("  ", KEY_ID)])
def test_without_both_signing_settings_there_is_no_signer(monkeypatch: pytest.MonkeyPatch, key: str, key_id: str) -> None:
    monkeypatch.setenv("RELEASE_MANIFEST_SIGNING_KEY", key)
    monkeypatch.setenv("RELEASE_MANIFEST_KEY_ID", key_id)

    assert mirror.manifest_signer() is None


def test_the_signer_comes_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RELEASE_MANIFEST_SIGNING_KEY", _pem(KEY))
    monkeypatch.setenv("RELEASE_MANIFEST_KEY_ID", f" {KEY_ID}\n")

    key, key_id = mirror.manifest_signer()

    assert key_id == KEY_ID
    assert _raw_public(key) == _raw_public(KEY)


@pytest.mark.parametrize(
    "secret",
    [
        "not a key at all",
        _pem(ec.generate_private_key(ec.SECP256R1())),
        _pem(KEY, serialization.BestAvailableEncryption(b"passphrase")),
    ],
    ids=["garbage", "not-ed25519", "encrypted"],
)
def test_an_unusable_signing_key_is_refused_without_being_echoed(monkeypatch: pytest.MonkeyPatch, secret: str) -> None:
    monkeypatch.setenv("RELEASE_MANIFEST_SIGNING_KEY", secret)
    monkeypatch.setenv("RELEASE_MANIFEST_KEY_ID", KEY_ID)

    with pytest.raises(mirror.MirrorError, match="not an unencrypted Ed25519 private key") as raised:
        mirror.manifest_signer()

    assert not any(line in str(raised.value) for line in secret.splitlines() if len(line) > 8)


def test_a_key_id_that_is_not_a_short_id_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RELEASE_MANIFEST_SIGNING_KEY", _pem(KEY))
    monkeypatch.setenv("RELEASE_MANIFEST_KEY_ID", "two words")

    with pytest.raises(mirror.MirrorError, match="RELEASE_MANIFEST_KEY_ID"):
        mirror.manifest_signer()


# ---------------------------------------------------------------------------
# Refreshing the update manifests
# ---------------------------------------------------------------------------


def _github_sums(directory: Path, plan: dict[str, Any]) -> dict[str, tuple[int, str, bytes]]:
    """GitHub's copies of a release's SHA256SUMS assets, by download URL."""
    return {
        mirror.github_url(REPO, plan["tag"], raw["name"]): (200, "application/octet-stream", (directory / raw["name"]).read_bytes())
        for raw in plan["assets"]
        if raw["kind"] == "checksums"
    }


def _stored(tmp_path: Path, signed_at: datetime = SIGNED_AT, signer: tuple[Any, str] = SIGNER, key: str = PREVIEW_JSON):
    """A bucket holding one release's update manifest, and GitHub's SUMS for it."""
    directory, plan, manifest = _update_manifest(tmp_path, signed_at=signed_at, signer=signer)
    bucket = FakeBucket()
    bucket.put_object(Bucket="b", Key=key, Body=_body(manifest), ContentType="application/json", CacheControl=mirror.SHORT_LIVED)
    return bucket, _fetcher(_github_sums(directory, plan)), manifest


def _refresh(
    bucket: FakeBucket, now: datetime, fetcher: Any, key: str = PREVIEW_JSON, channel: str = "preview",
    newest: str | None = "v1.2.3",
) -> str:
    return mirror.refresh_manifest(bucket, "b", key, channel, SIGNER, now, (14, 7), REPO, fetcher, POLICY_FOR, newest=newest)


def _github_release(
    tag: str, desktop: bool = True, *, prerelease: bool | None = None, draft: bool = False,
    published_at: str = "2026-01-02T03:04:05Z", macos_only: bool = False,
    builds: tuple[str, ...] | None = None,
) -> dict[str, Any]:
    """A release as GitHub's REST API lists it, with the assets that matter here.

    builds names the desktop builds ('linux', 'macos') a release carries, files and checksums.
    """
    version = tag[1:]
    names = ["install.sh", "install.ps1", "install-scripts_SHA256SUMS"]
    linux_sums, macos_sums = mirror.desktop_checksums_names(version)
    if builds is not None:
        if "linux" in builds:
            names += [f"{mirror.DESKTOP_PREFIX}_{version}_amd64.deb", linux_sums]
        if "macos" in builds:
            names += [f"{mirror.DESKTOP_PREFIX}_{version}_{target}.dmg" for target, _ in mirror.MACOS_TARGETS]
            names.append(macos_sums)
    elif desktop:
        linux, macos = mirror.desktop_checksums_names(version)
        names += [macos] if macos_only else [linux, macos]
    return {
        "tag_name": tag,
        "draft": draft,
        "prerelease": "rc" in tag if prerelease is None else prerelease,
        "published_at": None if draft else published_at,
        "assets": [{"name": name} for name in names],
    }


def test_a_release_with_only_the_deb_does_not_become_the_release_a_manifest_must_name() -> None:
    full = _github_release("v1.2.3", builds=("linux", "macos"))
    deb_only = _github_release("v1.2.4rc1", builds=("linux",))
    stamp = "2026-01-02T03:04:05Z"

    assert mirror.newest_desktop_release([deb_only, full], "preview") == ("v1.2.3", stamp)
    complete = _github_release("v1.2.4rc1", builds=("linux", "macos"))
    assert mirror.newest_desktop_release([complete, full], "preview") == ("v1.2.4rc1", stamp)
    stable_only_deb = _github_release("v1.2.4", builds=("linux",))
    assert mirror.newest_desktop_release([stable_only_deb, full], "stable") == ("v1.2.3", stamp)
    # Completeness is relative to the release before: a deb-only line still moves.
    older = _github_release("v1.2.2", builds=("linux",))
    assert mirror.newest_desktop_release([deb_only, _github_release("v1.2.3", builds=("linux",)), older], "preview") == (
        "v1.2.4rc1", stamp,
    )
    # A later complete release is accepted past an incomplete one.
    releases = [_github_release("v1.2.5", builds=("linux", "macos")), _github_release("v1.2.4", builds=("linux",)), full]
    assert mirror.newest_desktop_release(releases, "stable") == ("v1.2.5", stamp)


def test_a_manifest_held_back_for_a_missing_build_is_also_held_on_the_withdrawal_path() -> None:
    full = _github_release("v1.2.3", builds=("linux", "macos"))
    deb_only = _github_release("v1.2.4rc1", builds=("linux",))
    for release in (full, deb_only):
        for asset in release["assets"]:
            if asset["name"].startswith(mirror.DESKTOP_PREFIX) and not asset["name"].endswith("SHA256SUMS"):
                asset["size"] = 10
    digest = "a" * 64

    def fetcher(url: str, *args: Any, **kwargs: Any) -> tuple[int, dict[str, str], list[bytes]]:
        tag, name = url.rsplit("/", 2)[-2:]
        names = [a["name"] for r in (full, deb_only) if r["tag_name"] == tag for a in r["assets"]]
        if name not in names:
            return 404, {}, []
        lines = "".join(
            f"{digest}  {n}\n" for n in names if n.startswith(mirror.DESKTOP_PREFIX) and not n.endswith("SUMS")
        )
        return 200, {}, [lines.encode()]

    unrelated = frozenset({object()})
    plans = mirror.eligible_desktop_plans([deb_only, full], "preview", "owner/repo", unrelated, fetcher)

    assert next(iter(plans))["tag"] == "v1.2.3"


# Shortly before NOW, inside the audit's grace period.
RECENT = "2026-01-02T23:00:00Z"


def _held_back(
    tmp_path: Path, published_at: str = RECENT,
) -> tuple[dict[str, tuple[int, str, bytes]], Any, list[dict[str, Any]]]:
    """Everything names full v1.2.3, while channels/pre.json names a candidate with only the deb."""
    served, _ = _with_manifests(tmp_path)
    directory, candidate = _plan(_subdir(tmp_path, "deb"), "v1.2.4rc1", prerelease=True)
    served.update(_served(directory, candidate))
    served.update(_github_sums(directory, candidate))
    served[f"{BASE}/channels/pre.json"] = (
        200, "application/json", json.dumps(mirror.manifest_for(candidate, BASE, REPO, "")).encode(),
    )
    releases = [
        _github_release("v1.2.4rc1", builds=("linux",), published_at=published_at),
        _github_release("v1.2.3", builds=("linux", "macos")),
    ]
    return served, candidate, releases


def test_a_manifest_held_back_for_a_deb_only_candidate_passes_the_audit(tmp_path: Path) -> None:
    served, _, releases = _held_back(tmp_path)

    assert _audit(served, latest="v1.2.3", releases=releases) == []


def test_a_manifest_held_back_past_the_grace_period_fails_the_audit(tmp_path: Path) -> None:
    served, _, releases = _held_back(tmp_path, published_at="2026-01-02T03:04:05Z")

    assert _audit(served, latest="v1.2.3", releases=releases) == [
        "manifest/preview.json: is held at v1.2.3 because v1.2.4rc1 has no darwin arm64, darwin x86_64 build; "
        "publish the missing build and mirror v1.2.4rc1 again, or withdraw the retired platform's artifacts "
        "so v1.2.4rc1 no longer needs them"
    ]


def test_a_fully_withdrawn_candidate_raises_no_hold_problem_and_the_next_newer_one_is_checked() -> None:
    old = "2026-01-02T03:04:05Z"
    full = _github_release("v1.2.3", builds=("linux", "macos"))
    abandoned = _github_release("v1.2.5rc1", builds=("linux",), published_at=old)
    withdrawn = _withdrawn_builds("v1.2.5rc1", ("linux", "x86_64"))

    def problems(releases: list[dict[str, Any]]) -> list[str]:
        return mirror.held_back_problems(None, "v1.2.3", releases, "preview", NOW, timedelta(hours=6), withdrawn)

    assert problems([abandoned, full]) == []
    # An older candidate that still offers a build is judged once the newest offers none.
    incomplete = _github_release("v1.2.4rc1", builds=("linux",), published_at=old)
    assert len(problems([abandoned, incomplete, full])) == 1
    assert "v1.2.4rc1 has no" in problems([abandoned, incomplete, full])[0]


def test_a_complete_newer_release_raises_no_hold_problem(tmp_path: Path) -> None:
    served, _, _ = _held_back(tmp_path)
    releases = [
        _github_release("v1.2.4rc1", builds=("linux", "macos"), published_at="2026-01-02T03:04:05Z"),
        _github_release("v1.2.3", builds=("linux", "macos")),
    ]

    problems = _audit(served, latest="v1.2.3", releases=releases)

    assert not [problem for problem in problems if "is held at" in problem]


def test_a_manifest_that_dropped_a_platform_fails_the_audit(tmp_path: Path) -> None:
    served, candidate, releases = _held_back(tmp_path)
    manifest = mirror.update_manifest(candidate, BASE, "", SIGNER, NOW - timedelta(days=1), 14)
    served[f"{BASE}/{PREVIEW_JSON}"] = (
        200, "application/json", mirror.published_manifest(manifest, "preview", NOW - timedelta(days=1), POLICY_FOR),
    )

    assert _audit(served, latest="v1.2.3", releases=releases) == [
        "manifest/preview.json: lists no darwin arm64, darwin x86_64 build, which v1.2.3 before it had"
    ]


def test_github_says_which_release_each_update_manifest_must_name() -> None:
    releases = [
        _github_release("v1.4.0", draft=True),
        # Not a release tag of this project.
        {**_github_release("v1.5.0"), "tag_name": "v1.5.0-preview.1"},
        _github_release("v1.3.0rc3", desktop=False),
        _github_release("v1.3.0rc2"),
        # A final version marked as a pre-release is never a stable release.
        _github_release("v1.2.9", prerelease=True),
        _github_release("v1.2.4", desktop=False),
        _github_release("v1.2.3", macos_only=True),
        _github_release("v1.2.2"),
    ]

    assert mirror.newest_desktop_release(releases, "stable") == ("v1.2.3", "2026-01-02T03:04:05Z")
    assert mirror.newest_desktop_release(releases, "preview") == ("v1.3.0rc2", "2026-01-02T03:04:05Z")
    # channels/pre.json follows every release, with desktop files or not.
    assert mirror.newest_release(releases) == ("v1.3.0rc3", "2026-01-02T03:04:05Z")
    assert mirror.newest_desktop_release([_github_release("v1.3.0rc1")], "stable") is None
    assert mirror.newest_release([]) is None


@pytest.mark.parametrize("text", ['{"tag_name": "v1.2.3"}', '["v1.2.3"]', "not json"])
def test_a_release_list_that_is_not_githubs_is_refused(tmp_path: Path, text: str) -> None:
    (tmp_path / "releases.json").write_text(text)

    with pytest.raises(mirror.MirrorError, match="GitHub's release list"):
        mirror.github_releases(str(tmp_path / "releases.json"))


def test_a_manifest_with_enough_time_left_is_not_re_signed(tmp_path: Path) -> None:
    bucket, github, _ = _stored(tmp_path)
    before = bucket.objects[PREVIEW_JSON]["data"]

    assert _refresh(bucket, SIGNED_AT + timedelta(days=7), github) == "valid until 2026-01-17T00:00:00Z, not due"
    assert bucket.objects[PREVIEW_JSON]["data"] == before


def test_a_manifest_close_to_its_expiry_is_re_signed_and_otherwise_unchanged(tmp_path: Path) -> None:
    bucket, github, manifest = _stored(tmp_path)
    etag = bucket.objects[PREVIEW_JSON]["etag"]
    now = SIGNED_AT + timedelta(days=8)

    assert _refresh(bucket, now, github) == "re-signed, valid until 2026-01-25T00:00:00Z"

    assert bucket.puts[-1]["IfMatch"] == etag
    stored = bucket.objects[PREVIEW_JSON]
    assert (stored["type"], stored["cache"]) == ("application/json", "public, max-age=300")
    renewed = ReleaseManifest.from_json(stored["data"])
    verify_manifest(renewed, POLICY_FOR("preview"), now=now)
    assert renewed.published_at == "2026-01-11T00:00:00Z"
    same = ("product_version", "channel", "packaging_revision", "artifacts")
    assert [getattr(renewed, field) for field in same] == [getattr(manifest, field) for field in same]


def test_an_expired_manifest_of_ours_is_still_renewed(tmp_path: Path) -> None:
    bucket, github, _ = _stored(tmp_path)

    assert _refresh(bucket, SIGNED_AT + timedelta(days=40), github) == "re-signed, valid until 2026-02-26T00:00:00Z"


def test_a_manifest_whose_files_github_no_longer_lists_is_not_renewed(tmp_path: Path) -> None:
    bucket, _, _ = _stored(tmp_path)
    before = bucket.objects[PREVIEW_JSON]["data"]

    with pytest.raises(mirror.MirrorError, match="GitHub's SHA256SUMS do not list its digest, so it is not re-signed"):
        _refresh(bucket, SIGNED_AT + timedelta(days=8), _fetcher({}))
    assert bucket.objects[PREVIEW_JSON]["data"] == before


@pytest.mark.parametrize("key,channel,kind", [
    (PREVIEW_JSON, "preview", "release or candidate"),
    (STABLE_JSON, "stable", "stable release"),
])
def test_an_older_signed_manifest_put_back_is_never_renewed(tmp_path: Path, key: str, channel: str, kind: str) -> None:
    """Its expiry is what stops it holding apps back, so the refresh must not lift it."""
    bucket, github, _ = _stored(tmp_path, key=key)
    before = bucket.objects[key]["data"]

    with pytest.raises(mirror.MirrorError) as refused:
        _refresh(bucket, SIGNED_AT + timedelta(days=40), github, key, channel, newest="v1.2.4")

    assert str(refused.value) == (
        f"it names v1.2.3, but GitHub's newest {kind} with desktop files is v1.2.4, so it is not re-signed; "
        "mirror v1.2.4 to replace it"
    )
    assert bucket.objects[key]["data"] == before
    # One that is not due is left as it is; the audit reports it.
    assert _refresh(bucket, SIGNED_AT + timedelta(days=1), github, key, channel, newest="v1.2.4").endswith("not due")


def test_without_a_github_release_with_desktop_files_nothing_is_renewed(tmp_path: Path) -> None:
    bucket, github, _ = _stored(tmp_path)

    with pytest.raises(mirror.MirrorError, match="GitHub lists no release or candidate with desktop files"):
        _refresh(bucket, SIGNED_AT + timedelta(days=8), github, newest=None)


def test_a_manifest_no_pinned_key_signed_is_not_renewed(tmp_path: Path) -> None:
    bucket, github, _ = _stored(tmp_path, signer=(Ed25519PrivateKey.generate(), KEY_ID))

    with pytest.raises(mirror.MirrorError, match="not an update manifest a pinned key signed"):
        _refresh(bucket, SIGNED_AT + timedelta(days=8), github)


def test_a_missing_manifest_is_left_to_the_next_mirror_run() -> None:
    assert _refresh(FakeBucket(), SIGNED_AT, _fetcher({})) == "missing; mirroring the newest release again writes it"


def test_a_refresh_that_loses_to_a_newer_release_leaves_it_alone(tmp_path: Path) -> None:
    bucket, github, _ = _stored(tmp_path)
    now = SIGNED_AT + timedelta(days=8)
    newer = _body(_update_manifest(tmp_path, "v1.2.4", signed_at=now)[2])
    real_put = bucket.put_object

    def racing_put(**kwargs: Any) -> dict[str, str]:
        if kwargs.get("IfMatch") and not getattr(racing_put, "raced", False):
            racing_put.raced = True
            real_put(Bucket="b", Key=PREVIEW_JSON, Body=newer, ContentType="application/json", CacheControl="c")
        return real_put(**kwargs)

    bucket.put_object = racing_put  # type: ignore[method-assign]

    assert _refresh(bucket, now, github) == "valid until 2026-01-25T00:00:00Z, not due"
    assert bucket.objects[PREVIEW_JSON]["data"] == newer


# ---------------------------------------------------------------------------
# Public downloads
# ---------------------------------------------------------------------------


def _fetcher(files: dict[str, tuple[int, str, bytes]], cache_control: dict[str, str] | None = None):
    """A CDN stand-in: channel JSON is short-lived, every other file immutable."""
    def fetch(url: str):
        status, content_type, data = files.get(url, (404, "", b""))
        default = mirror.SHORT_LIVED if content_type == "application/json" else mirror.IMMUTABLE
        headers = {
            "content-type": content_type,
            "cache-control": (cache_control or {}).get(url, default),
            "cf-cache-status": "MISS",
        }
        return status, headers, iter([data])
    return fetch


def _served(directory: Path, plan: dict[str, Any], prefix: str = "") -> dict[str, tuple[int, str, bytes]]:
    return {
        mirror.public_url(BASE, prefix, plan["tag"], raw["name"]): (200, raw["content_type"], (directory / raw["name"]).read_bytes())
        for raw in plan["assets"]
    }


def test_every_mirrored_file_is_downloaded_again_and_compared(tmp_path: Path) -> None:
    directory, plan = _plan(tmp_path)

    report = mirror.check_public(plan, BASE, "", _fetcher(_served(directory, plan)))

    assert len(report) == 5 and all(line.endswith("(MISS)") for line in report)


def test_a_public_copy_that_differs_fails_the_check(tmp_path: Path) -> None:
    directory, plan = _plan(tmp_path)
    served = _served(directory, plan)
    url = mirror.public_url(BASE, "", "v1.2.3", "install.sh")
    served[url] = (200, "text/plain; charset=utf-8", b"tampered")

    with pytest.raises(mirror.MirrorError, match="does not serve the verified file"):
        mirror.check_public(plan, BASE, "", _fetcher(served))


def test_a_file_served_with_the_wrong_type_fails_the_check(tmp_path: Path) -> None:
    directory, plan = _plan(tmp_path)
    served = _served(directory, plan)
    url = mirror.public_url(BASE, "", "v1.2.3", "servonaut-desktop-preview_1.2.3_amd64.deb")
    served[url] = (200, "application/octet-stream", served[url][2])

    with pytest.raises(mirror.MirrorError, match="is served as application/octet-stream"):
        mirror.check_public(plan, BASE, "", _fetcher(served))


def test_a_file_whose_cache_header_the_cdn_rewrote_fails_the_check(tmp_path: Path) -> None:
    directory, plan = _plan(tmp_path)
    url = mirror.public_url(BASE, "", "v1.2.3", "install.sh")

    with pytest.raises(mirror.MirrorError, match="Cache-Control 'public, max-age=14400'"):
        mirror.check_public(plan, BASE, "", _fetcher(_served(directory, plan), {url: "public, max-age=14400"}))


def test_a_missing_public_copy_fails_the_check(tmp_path: Path) -> None:
    _, plan = _plan(tmp_path)

    with pytest.raises(mirror.MirrorError, match="answered 404"):
        mirror.check_public(plan, BASE, "", _fetcher({}))


# ---------------------------------------------------------------------------
# Release notes
# ---------------------------------------------------------------------------


def test_the_notes_block_is_added_once_and_replaced_in_place(tmp_path: Path) -> None:
    _, plan = _plan(tmp_path)
    block = mirror.notes_block(plan, BASE, "", "https://example.org/download")
    body = "## What's Changed\n* a fix\n"

    once = mirror.with_notes_block(body, block)
    twice = mirror.with_notes_block(once, block)

    assert once == twice
    assert once.startswith(body.rstrip()) and once.count(mirror.NOTES_START) == 1
    assert f"{BASE}/v1.2.3/servonaut-desktop-preview_1.2.3_amd64.deb" in block
    assert "servonaut-desktop-preview_1.2.3_SHA256SUMS" in block
    assert "https://example.org/download" in block
    updated = mirror.with_notes_block(once, block.replace("Faster download", "Quicker download"))
    assert "Quicker download" in updated and "Faster download" not in updated
    assert updated.startswith(body.rstrip())


def test_a_candidate_links_its_own_package_but_not_the_stable_download_page(tmp_path: Path) -> None:
    _, plan = _plan(tmp_path, "v1.3.0rc1", prerelease=True)

    block = mirror.notes_block(plan, BASE, "", "https://example.org/download")

    assert "/v1.3.0rc1/servonaut-desktop-preview_1.3.0rc1_amd64.deb" in block
    assert "https://example.org/download" not in block


def test_a_release_without_a_desktop_package_gets_no_block(tmp_path: Path) -> None:
    _, plan = _plan(tmp_path)
    plan["assets"] = [raw for raw in plan["assets"] if raw["kind"] != "desktop-deb"]

    assert mirror.notes_block(plan, BASE, "", "") is None


@pytest.mark.parametrize("body", [f"text\n{mirror.NOTES_START}\nhalf", f"text\n{mirror.NOTES_END}\n"])
def test_half_a_block_is_left_for_a_person_to_fix(body: str) -> None:
    with pytest.raises(mirror.MirrorError):
        mirror.with_notes_block(body, f"{mirror.NOTES_START}\nnew\n{mirror.NOTES_END}")
    with pytest.raises(mirror.MirrorError):
        mirror.without_notes_block(body)


def test_a_withdrawn_package_loses_its_link_and_the_notes_are_restored(tmp_path: Path) -> None:
    _, plan = _plan(tmp_path)
    block = mirror.notes_block(plan, BASE, "", "")
    body = "## What's Changed\n* a fix"

    assert mirror.without_notes_block(mirror.with_notes_block(body, block)) == body + "\n"
    assert mirror.without_notes_block(body) == body
    assert mirror.without_notes_block(mirror.with_notes_block("", block)) == ""
    # Text a person added after the block is kept.
    edited = mirror.with_notes_block(body, block) + "\nThanks to everyone who tested.\n"
    assert mirror.without_notes_block(edited) == body + "\n\nThanks to everyone who tested.\n"


def test_the_notes_command_removes_the_link_when_the_package_is_gone(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    _, plan = _plan(tmp_path)
    block = mirror.notes_block(plan, BASE, "", "")
    plan["assets"] = [raw for raw in plan["assets"] if raw["kind"] != "desktop-deb"]
    (tmp_path / "plan.json").write_text(json.dumps(plan))
    (tmp_path / "body.md").write_text(mirror.with_notes_block("notes", block))
    monkeypatch.delenv("GITHUB_OUTPUT", raising=False)

    code = mirror.main(["notes", "--plan", str(tmp_path / "plan.json"), "--base", BASE, "--body-file", str(tmp_path / "body.md"), "--out", str(tmp_path / "new.md")])

    assert code == 0
    assert capsys.readouterr().out == "release notes changed\n"
    assert (tmp_path / "new.md").read_text() == "notes\n"


def test_empty_notes_get_just_the_block() -> None:
    block = f"{mirror.NOTES_START}\nnew\n{mirror.NOTES_END}"

    assert mirror.with_notes_block("", block) == block + "\n"
    assert mirror.with_notes_block(None, block) == block + "\n"


def test_the_notes_block_links_every_mirrored_desktop_file(tmp_path: Path) -> None:
    _, plan = _plan(tmp_path, macos=True)

    block = mirror.notes_block(plan, BASE, "", "")

    deb = "servonaut-desktop-preview_1.2.3_amd64.deb"
    assert [line for line in block.splitlines() if line.startswith("- ")] == [
        f"- Linux (.deb): [{deb}]({BASE}/v1.2.3/{deb}), listed in `servonaut-desktop-preview_1.2.3_SHA256SUMS`",
        f"- macOS on Apple silicon: [{ARM_DMG}]({BASE}/v1.2.3/{ARM_DMG}), listed in `{MAC_SUMS}`",
        f"- macOS on Intel: [{X64_DMG}]({BASE}/v1.2.3/{X64_DMG}), listed in `{MAC_SUMS}`",
    ]


def test_a_release_with_only_disk_images_still_links_them(tmp_path: Path) -> None:
    _, plan = _plan(tmp_path, macos=True)
    plan["assets"] = [raw for raw in plan["assets"] if raw["kind"] != "desktop-deb"]

    block = mirror.notes_block(plan, BASE, "", "")

    assert f"{BASE}/v1.2.3/{ARM_DMG}" in block and f"{BASE}/v1.2.3/{X64_DMG}" in block
    assert ".deb" not in block


# ---------------------------------------------------------------------------
# Audit
# ---------------------------------------------------------------------------


def _published(tmp_path: Path, macos: bool = False) -> tuple[dict[str, tuple[int, str, bytes]], dict[str, Any]]:
    """A mirror and GitHub that agree: channel files, mirrored files and GitHub's SUMS."""
    directory, plan = _plan(tmp_path, macos=macos)
    manifest = mirror.manifest_for(plan, BASE, REPO, "")
    served = _served(directory, plan)
    for key in ("latest.json", "channels/pre.json"):
        served[f"{BASE}/{key}"] = (200, "application/json", json.dumps(manifest).encode())
    for entry in manifest["assets"]:
        if entry["kind"] == "checksums":
            served[entry["github_url"]] = (200, "application/octet-stream", (directory / entry["name"]).read_bytes())
    return served, manifest


NOW = datetime(2026, 1, 3, tzinfo=timezone.utc)


def test_an_agreeing_mirror_passes_the_audit(tmp_path: Path) -> None:
    served, _ = _published(tmp_path)

    assert mirror.audit(BASE, REPO, "v1.2.3", "2026-01-02T03:04:05Z", NOW, _fetcher(served)) == []


def test_a_channel_file_pointing_elsewhere_fails_the_audit(tmp_path: Path) -> None:
    served, manifest = _published(tmp_path)
    manifest["assets"][0]["url"] = "https://elsewhere.example.net/evil.deb"
    served[f"{BASE}/latest.json"] = (200, "application/json", json.dumps(manifest).encode())

    problems = mirror.audit(BASE, REPO, "v1.2.3", "2026-01-02T03:04:05Z", NOW, _fetcher(served))

    assert problems == ["latest.json: servonaut-desktop-preview_1.2.3_amd64.deb: url is not the mirror's address for it"]


def test_a_mirrored_file_github_disagrees_with_fails_the_audit(tmp_path: Path) -> None:
    served, manifest = _published(tmp_path)
    evil = b"evil payload"
    deb = manifest["assets"][0]
    deb.update(sha256=_sha256(evil), size=len(evil))
    served[deb["url"]] = (200, "application/vnd.debian.binary-package", evil)
    served[f"{BASE}/latest.json"] = (200, "application/json", json.dumps(manifest).encode())

    problems = mirror.audit(BASE, REPO, "v1.2.3", "2026-01-02T03:04:05Z", NOW, _fetcher(served))

    assert any("GitHub's servonaut-desktop-preview_1.2.3_SHA256SUMS lists a different digest" in p for p in problems)


def test_a_missing_channel_file_fails_the_audit(tmp_path: Path) -> None:
    served, _ = _published(tmp_path)
    del served[f"{BASE}/channels/pre.json"]

    assert mirror.audit(BASE, REPO, "v1.2.3", "2026-01-02T03:04:05Z", NOW, _fetcher(served)) == [
        f"channels/pre.json: {BASE}/channels/pre.json answered 404"
    ]


def test_a_channel_file_cached_longer_than_five_minutes_fails_the_audit(tmp_path: Path) -> None:
    served, _ = _published(tmp_path)
    slow = {f"{BASE}/latest.json": "public, max-age=14400"}

    problems = mirror.audit(BASE, REPO, "v1.2.3", "2026-01-02T03:04:05Z", NOW, _fetcher(served, slow))

    assert problems == [
        f"latest.json: {BASE}/latest.json is served with Cache-Control 'public, max-age=14400', not 'public, max-age=300'"
    ]


def test_latest_json_behind_github_fails_only_after_the_grace_period(tmp_path: Path) -> None:
    served, _ = _published(tmp_path)

    fresh = mirror.audit(BASE, REPO, "v1.2.4", (NOW - timedelta(hours=1)).isoformat(), NOW, _fetcher(served))
    stale = mirror.audit(BASE, REPO, "v1.2.4", (NOW - timedelta(days=1)).isoformat(), NOW, _fetcher(served))

    assert fresh == []
    assert stale == ["latest.json: names v1.2.3, but GitHub's latest release is v1.2.4"]


def _with_manifests(
    tmp_path: Path, signed_at: datetime = NOW - timedelta(days=1)
) -> tuple[dict[str, tuple[int, str, bytes]], dict[str, Any]]:
    """An agreeing mirror and GitHub, with both update manifests signed at signed_at."""
    _, plan, manifest = _update_manifest(tmp_path, signed_at=signed_at)
    served, _ = _published(tmp_path / plan["tag"], macos=True)
    for key, channel in ((STABLE_JSON, "stable"), (PREVIEW_JSON, "preview")):
        served[f"{BASE}/{key}"] = (200, "application/json", mirror.published_manifest(manifest, channel, signed_at, POLICY_FOR))
    return served, plan


def _audit(
    served: dict[str, tuple[int, str, bytes]], latest: str = "v1.2.3", releases: list[dict[str, Any]] | None = None
) -> list[str]:
    return mirror.audit(
        BASE, REPO, latest, "2026-01-02T03:04:05Z", NOW, _fetcher(served), manifests=True, policy_for=POLICY_FOR,
        releases=releases,
    )


def test_agreeing_update_manifests_pass_the_audit(tmp_path: Path) -> None:
    served, _ = _with_manifests(tmp_path)

    assert _audit(served) == []


def test_the_update_manifests_are_audited_only_once_they_are_signed(tmp_path: Path) -> None:
    served, _ = _published(tmp_path)

    assert mirror.audit(BASE, REPO, "v1.2.3", "2026-01-02T03:04:05Z", NOW, _fetcher(served)) == []
    assert _audit(served) == [
        f"manifest/stable.json: {BASE}/manifest/stable.json answered 404",
        f"manifest/preview.json: {BASE}/manifest/preview.json answered 404",
    ]


def test_an_update_manifest_no_pinned_key_signed_fails_the_audit(tmp_path: Path) -> None:
    served, plan = _with_manifests(tmp_path)
    forged = mirror.update_manifest(plan, BASE, "", (Ed25519PrivateKey.generate(), KEY_ID), NOW, 14)
    served[f"{BASE}/{STABLE_JSON}"] = (200, "application/json", _body(forged))

    problems = _audit(served)

    assert len(problems) == 1
    assert problems[0].startswith("manifest/stable.json: app builds on the stable channel refuse it: Cryptographic signature")


def test_an_update_manifest_cached_longer_than_five_minutes_fails_the_audit(tmp_path: Path) -> None:
    served, _ = _with_manifests(tmp_path)

    problems = mirror.audit(
        BASE, REPO, "v1.2.3", "2026-01-02T03:04:05Z", NOW,
        _fetcher(served, {f"{BASE}/{PREVIEW_JSON}": "public, max-age=14400"}), manifests=True, policy_for=POLICY_FOR,
    )

    assert problems == [
        f"manifest/preview.json: {BASE}/manifest/preview.json is served with Cache-Control 'public, max-age=14400', "
        "not 'public, max-age=300' or 'no-store, max-age=0'"
    ]


def test_an_update_manifest_the_refresh_left_behind_fails_the_audit(tmp_path: Path) -> None:
    # 7 days left: the refresh, at 7 days, is not yet due.
    fine, _ = _with_manifests(_subdir(tmp_path, "fine"), NOW - timedelta(days=7))
    # 5 days left: the refresh should have re-signed it.
    late, _ = _with_manifests(_subdir(tmp_path, "late"), NOW - timedelta(days=9))

    assert _audit(fine) == []
    assert _audit(late) == [
        "manifest/stable.json: expires at 2026-01-08T00:00:00Z and was not re-signed in time",
        "manifest/preview.json: expires at 2026-01-08T00:00:00Z and was not re-signed in time",
    ]


def test_an_expired_update_manifest_fails_the_audit(tmp_path: Path) -> None:
    served, _ = _with_manifests(tmp_path, NOW - timedelta(days=15))

    problems = _audit(served)

    assert [problem.split(": ", 2)[:2] for problem in problems] == [
        ["manifest/stable.json", "app builds on the stable channel refuse it"],
        ["manifest/preview.json", "app builds on the preview channel refuse it"],
    ]
    assert all("expired" in problem for problem in problems)


def test_an_update_manifest_naming_another_release_fails_the_audit(tmp_path: Path) -> None:
    served, _ = _with_manifests(tmp_path)
    directory, plan, older = _update_manifest(tmp_path, "v1.2.2", signed_at=NOW)
    served.update(_github_sums(directory, plan))
    served[f"{BASE}/{STABLE_JSON}"] = (200, "application/json", _body(older))

    assert _audit(served) == ["manifest/stable.json: names v1.2.2, but latest.json names v1.2.3"]


def test_an_update_manifest_listing_other_files_than_its_channel_fails_the_audit(tmp_path: Path) -> None:
    served, plan = _with_manifests(tmp_path)
    fewer = {**plan, "assets": [raw for raw in plan["assets"] if raw["name"] != X64_DMG]}
    manifest = mirror.update_manifest(fewer, BASE, "", SIGNER, NOW, 14)
    served[f"{BASE}/{PREVIEW_JSON}"] = (200, "application/json", _body(manifest))

    assert _audit(served) == ["manifest/preview.json: lists other desktop files than channels/pre.json"]


def test_an_update_manifest_pointing_away_from_the_mirror_fails_the_audit(tmp_path: Path) -> None:
    served, plan = _with_manifests(tmp_path)
    rehearsal = mirror.update_manifest(plan, BASE, "_rehearsal/", SIGNER, NOW, 14)
    served[f"{BASE}/{STABLE_JSON}"] = (200, "application/json", _body(rehearsal))

    assert _audit(served) == [
        f"manifest/stable.json: {name}: download_url is not the mirror's address for it"
        for name in ("servonaut-desktop-preview_1.2.3_amd64.deb", ARM_DMG, X64_DMG)
    ]


def test_an_update_manifest_file_github_does_not_list_fails_the_audit(tmp_path: Path) -> None:
    served, _ = _with_manifests(tmp_path)
    del served[mirror.github_url(REPO, "v1.2.3", MAC_SUMS)]

    problems = _audit(served)

    for key in ("manifest/stable.json", "manifest/preview.json"):
        for name in (ARM_DMG, X64_DMG):
            assert f"{key}: {name}: GitHub's SHA256SUMS do not list its digest" in problems


def test_a_release_without_desktop_files_leaves_the_last_manifest_in_place(tmp_path: Path) -> None:
    # latest.json moved on to a release that has only the install scripts.
    directory, plan = _plan(_subdir(tmp_path, "scripts"), "v1.2.4")
    plan["assets"] = [raw for raw in plan["assets"] if not raw["name"].startswith("servonaut-desktop-preview")]
    channel = mirror.manifest_for(plan, BASE, REPO, "")
    served = _served(directory, plan)
    served.update(_github_sums(directory, plan))
    for key in ("latest.json", "channels/pre.json"):
        served[f"{BASE}/{key}"] = (200, "application/json", json.dumps(channel).encode())
    manifests = {}
    for tag in ("v1.2.3", "v1.2.5"):
        desktop_dir, desktop_plan, manifest = _update_manifest(tmp_path, tag, signed_at=NOW)
        served.update(_github_sums(desktop_dir, desktop_plan))
        manifests[tag] = (200, "application/json", _body(manifest))

    served[f"{BASE}/{STABLE_JSON}"] = served[f"{BASE}/{PREVIEW_JSON}"] = manifests["v1.2.3"]
    assert _audit(served, latest="v1.2.4") == []
    served[f"{BASE}/{PREVIEW_JSON}"] = manifests["v1.2.5"]
    assert _audit(served, latest="v1.2.4") == [
        "manifest/preview.json: names v1.2.5, which is newer than v1.2.4 in channels/pre.json"
    ]


def test_pre_json_behind_githubs_newest_release_fails_only_after_the_grace_period(tmp_path: Path) -> None:
    served, _ = _published(tmp_path)
    late = [_github_release("v1.2.4rc1", published_at="2026-01-02T03:04:05Z"), _github_release("v1.2.3")]
    fresh = [_github_release("v1.2.4rc1", published_at="2026-01-02T23:00:00Z"), _github_release("v1.2.3")]

    def audit(releases: list[dict[str, Any]]) -> list[str]:
        return mirror.audit(BASE, REPO, "v1.2.3", "2026-01-02T03:04:05Z", NOW, _fetcher(served), releases=releases)

    assert audit(fresh) == []
    assert audit(late) == ["channels/pre.json: names v1.2.3, but GitHub's newest release is v1.2.4rc1"]
    assert audit([_github_release("v1.2.3")]) == []


def test_an_older_signed_manifest_put_back_fails_the_audit(tmp_path: Path) -> None:
    """With no desktop files in the newest release, only GitHub tells an older manifest apart."""
    directory, plan = _plan(_subdir(tmp_path, "scripts"), "v1.2.5")
    plan["assets"] = [raw for raw in plan["assets"] if not raw["name"].startswith("servonaut-desktop-preview")]
    channel = mirror.manifest_for(plan, BASE, REPO, "")
    served = _served(directory, plan)
    served.update(_github_sums(directory, plan))
    for key in ("latest.json", "channels/pre.json"):
        served[f"{BASE}/{key}"] = (200, "application/json", json.dumps(channel).encode())
    desktop_dir, desktop_plan, manifest = _update_manifest(tmp_path, "v1.2.3", signed_at=NOW)
    served.update(_github_sums(desktop_dir, desktop_plan))
    served[f"{BASE}/{STABLE_JSON}"] = served[f"{BASE}/{PREVIEW_JSON}"] = (200, "application/json", _body(manifest))
    releases = [
        _github_release("v1.2.5", desktop=False),
        _github_release("v1.2.4rc1"),
        _github_release("v1.2.3"),
    ]

    # Without GitHub's releases the older manifest passes; with them it does not.
    assert _audit(served, latest="v1.2.5") == []
    assert _audit(served, latest="v1.2.5", releases=releases) == [
        "manifest/preview.json: names v1.2.3, but GitHub's newest release or candidate with desktop files is v1.2.4rc1"
    ]


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------


def test_verify_writes_the_plan_and_the_step_outputs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    directory, sizes = _release(tmp_path)
    release = {
        "tag_name": "v1.2.3",
        "draft": False,
        "prerelease": False,
        "published_at": "2026-01-02T03:04:05Z",
        "html_url": "https://github.com/example/releases/tag/v1.2.3",
        "assets": [{"name": name, "size": size} for name, size in sizes.items()],
    }
    (tmp_path / "release.json").write_text(json.dumps(release))
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "output"))
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)

    code = mirror.main(["verify", "--dir", str(directory), "--release-json", str(tmp_path / "release.json"), "--out", str(tmp_path / "plan.json")])

    assert code == 0
    plan = json.loads((tmp_path / "plan.json").read_text())
    assert plan["tag"] == "v1.2.3" and len(plan["assets"]) == 5
    assert (tmp_path / "output").read_text() == (
        "desktop-deb=servonaut-desktop-preview_1.2.3_amd64.deb\ndesktop-dmgs=\nasset-count=5\n"
    )


def test_a_draft_is_never_mirrored(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    directory, _ = _release(tmp_path)
    (tmp_path / "release.json").write_text(json.dumps({"tag_name": "v1.2.3", "draft": True, "assets": []}))

    code = mirror.main(["verify", "--dir", str(directory), "--release-json", str(tmp_path / "release.json"), "--out", str(tmp_path / "plan.json")])

    assert code == 1
    assert "is a draft" in capsys.readouterr().err


def test_storage_errors_report_their_code_but_never_the_endpoint(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    _, plan = _plan(tmp_path)
    (tmp_path / "plan.json").write_text(json.dumps(plan))
    endpoint = "https://0123456789abcdef.storage.example.net"

    class Refusing(FakeBucket):
        def put_object(self, **kwargs: Any) -> dict[str, str]:
            raise ClientError({"Error": {"Code": "AccessDenied", "Message": f"no access at {endpoint}"}}, "PutObject")

    monkeypatch.setattr(mirror, "bucket_client", lambda: (Refusing(), "secret-bucket-name"))

    code = mirror.main(["upload", "--dir", str(tmp_path / "files"), "--plan", str(tmp_path / "plan.json")])

    output = capsys.readouterr()
    assert code == 1
    assert "AccessDenied" in output.err
    assert endpoint not in output.err + output.out and "secret-bucket-name" not in output.err + output.out


def test_the_notes_command_reports_whether_the_body_changed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    _, plan = _plan(tmp_path)
    (tmp_path / "plan.json").write_text(json.dumps(plan))
    (tmp_path / "body.md").write_text("notes\n")
    monkeypatch.delenv("GITHUB_OUTPUT", raising=False)
    args = ["notes", "--plan", str(tmp_path / "plan.json"), "--base", BASE, "--body-file", str(tmp_path / "body.md"), "--out", str(tmp_path / "new.md")]

    assert mirror.main(args) == 0
    assert capsys.readouterr().out == "release notes changed\n"
    (tmp_path / "body.md").write_text((tmp_path / "new.md").read_text())
    assert mirror.main(args) == 0
    assert capsys.readouterr().out == "release notes unchanged\n"


def test_verify_names_the_disk_images_for_their_provenance_check(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    directory, sizes = _release(tmp_path, macos=True)
    release = {"tag_name": "v1.2.3", "draft": False, "assets": [{"name": name, "size": size} for name, size in sizes.items()]}
    (tmp_path / "release.json").write_text(json.dumps(release))
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "output"))
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)

    code = mirror.main(["verify", "--dir", str(directory), "--release-json", str(tmp_path / "release.json"), "--out", str(tmp_path / "plan.json")])

    assert code == 0
    assert f"desktop-dmgs={ARM_DMG} {X64_DMG}\n" in (tmp_path / "output").read_text()


def _no_bucket() -> tuple[Any, str]:
    raise AssertionError("the bucket must not be touched")


def _without_signing(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("RELEASE_MANIFEST_SIGNING_KEY", "RELEASE_MANIFEST_KEY_ID", "GITHUB_STEP_SUMMARY"):
        monkeypatch.delenv(name, raising=False)


def _with_signing(monkeypatch: pytest.MonkeyPatch, policy_for: Any = POLICY_FOR) -> None:
    _without_signing(monkeypatch)
    monkeypatch.setenv("RELEASE_MANIFEST_SIGNING_KEY", _pem(KEY))
    monkeypatch.setenv("RELEASE_MANIFEST_KEY_ID", KEY_ID)
    monkeypatch.setattr(mirror, "app_trust_policy", policy_for)
    monkeypatch.setattr(mirror, "require_desktop_retention", lambda *_: None)


def _seed_desktop_controls(bucket: FakeBucket) -> None:
    bucket.immutable_prefix = mirror.DESKTOP_CHECKPOINT_ROOT
    mirror.recover_desktop_controls(bucket, "b", "", "initialize-controls", SIGNER, NOW)


def _stored_checkpoint_key(bucket: FakeBucket, sequence: int) -> str:
    keys = [key for key in bucket.objects if key.startswith(f"{mirror.DESKTOP_CHECKPOINT_ROOT}{sequence:016d}-")]
    assert len(keys) == 1
    return keys[0]


def _manifests_args(tmp_path: Path, plan: dict[str, Any], latest: str = "v1.2.3", *extra: str) -> list[str]:
    (tmp_path / "plan.json").write_text(json.dumps(plan))
    return ["manifests", "--plan", str(tmp_path / "plan.json"), "--base", BASE, "--github-latest-tag", latest, *extra]


def test_without_a_signing_key_the_manifests_are_skipped_with_a_notice(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _without_signing(monkeypatch)
    monkeypatch.setattr(mirror, "bucket_client", _no_bucket)
    _, plan = _plan(tmp_path, macos=True)

    # Not even a broken period setting fails the run while signing is off.
    code = mirror.main(_manifests_args(tmp_path, plan, "v1.2.3", "--validity-days", "soon"))

    assert code == 0
    assert "::notice::RELEASE_MANIFEST_SIGNING_KEY or RELEASE_MANIFEST_KEY_ID is not set" in capsys.readouterr().out


def test_the_manifests_command_signs_checks_and_writes_both_manifests(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _with_signing(monkeypatch)
    bucket = FakeBucket()
    _seed_desktop_controls(bucket)
    monkeypatch.setattr(mirror, "bucket_client", lambda: (bucket, "b"))
    _, plan = _plan(tmp_path, macos=True)

    code = mirror.main(_manifests_args(tmp_path, plan, "v1.2.3", "--validity-days", "10", "--refresh-days", "3"))

    assert code == 0
    assert sorted(set(bucket.objects) - {mirror.DESKTOP_CONTROLS_KEY, _stored_checkpoint_key(bucket, 1)}) == [
        PREVIEW_JSON, STABLE_JSON,
    ]
    for key, channel in ((STABLE_JSON, "stable"), (PREVIEW_JSON, "preview")):
        stored = ReleaseManifest.from_json(bucket.objects[key]["data"])
        verify_manifest(stored, POLICY_FOR(channel))
        assert parse_timestamp(stored.expires_at) - parse_timestamp(stored.published_at) == timedelta(days=10)
    out = capsys.readouterr().out
    assert f"- `{STABLE_JSON}`: written" in out and f"- `{PREVIEW_JSON}`: written" in out
    assert not any(line in out for line in _pem(KEY).splitlines()[1:-1])


def test_a_candidate_updates_only_the_preview_manifest(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _with_signing(monkeypatch)
    bucket = FakeBucket()
    _seed_desktop_controls(bucket)
    monkeypatch.setattr(mirror, "bucket_client", lambda: (bucket, "b"))
    _, plan = _plan(tmp_path, "v1.3.0rc1", prerelease=True, macos=True)

    assert mirror.main(_manifests_args(tmp_path, plan, "v1.2.3")) == 0

    assert set(bucket.objects) == {mirror.DESKTOP_CONTROLS_KEY, _stored_checkpoint_key(bucket, 1), PREVIEW_JSON}
    assert ReleaseManifest.from_json(bucket.objects[PREVIEW_JSON]["data"]).channel == ReleaseChannel.PREVIEW


def _manifests_setup(monkeypatch: pytest.MonkeyPatch) -> Any:
    _with_signing(monkeypatch)
    bucket = FakeBucket()
    _seed_desktop_controls(bucket)
    monkeypatch.setattr(mirror, "bucket_client", lambda: (bucket, "b"))
    return bucket


def _stored_manifest(bucket: Any, key: str) -> ReleaseManifest:
    return ReleaseManifest.from_json(bucket.objects[key]["data"])


def test_a_release_with_only_the_deb_does_not_move_the_preview_manifest_until_the_macos_builds_exist(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    bucket = _manifests_setup(monkeypatch)
    _, full = _plan(_subdir(tmp_path, "full"), macos=True)
    assert mirror.main(_manifests_args(tmp_path, full, "v1.2.3")) == 0
    capsys.readouterr()

    _, candidate = _plan(_subdir(tmp_path, "deb"), "v1.2.4rc1", prerelease=True, macos=False)
    assert mirror.main(_manifests_args(tmp_path, candidate, "v1.2.3")) == 0

    stored = _stored_manifest(bucket, PREVIEW_JSON)
    assert stored.product_version == "1.2.3" and len(stored.artifacts) == 3
    assert (
        f"- `{PREVIEW_JSON}`: kept at v1.2.3, the new release has no darwin arm64, darwin x86_64 build yet"
        in capsys.readouterr().out
    )

    _, complete = _plan(_subdir(tmp_path, "mac"), "v1.2.4rc1", prerelease=True, macos=True)
    assert mirror.main(_manifests_args(tmp_path, complete, "v1.2.3")) == 0

    stored = _stored_manifest(bucket, PREVIEW_JSON)
    assert stored.product_version == mirror.manifest_version("v1.2.4rc1") and len(stored.artifacts) == 3
    assert f"- `{PREVIEW_JSON}`: written" in capsys.readouterr().out


def test_a_final_release_with_only_the_deb_leaves_both_manifests_at_the_previous_release(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bucket = _manifests_setup(monkeypatch)
    _, full = _plan(_subdir(tmp_path, "full"), macos=True)
    assert mirror.main(_manifests_args(tmp_path, full, "v1.2.3")) == 0

    _, deb_only = _plan(_subdir(tmp_path, "deb"), "v1.2.4", macos=False)
    assert mirror.main(_manifests_args(tmp_path, deb_only, "v1.2.4")) == 0

    for key in (STABLE_JSON, PREVIEW_JSON):
        assert _stored_manifest(bucket, key).product_version == "1.2.3"


def test_a_deb_only_release_after_a_deb_only_release_still_moves_the_manifest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bucket = _manifests_setup(monkeypatch)
    _, first = _plan(_subdir(tmp_path, "first"), macos=False)
    assert mirror.main(_manifests_args(tmp_path, first, "v1.2.3")) == 0
    _, second = _plan(_subdir(tmp_path, "second"), "v1.2.4", macos=False)
    assert mirror.main(_manifests_args(tmp_path, second, "v1.2.4")) == 0

    assert _stored_manifest(bucket, PREVIEW_JSON).product_version == "1.2.4"


def _deb_only_manifest(tmp_path: Path, tag: str) -> Any:
    _, plan = _plan(_subdir(tmp_path, tag), tag, prerelease="rc" in tag, macos=False)
    return mirror.update_manifest(plan, BASE, "", SIGNER, SIGNED_AT, 14)


def test_the_same_release_is_never_held_back_when_a_fuller_manifest_replaces_a_deb_only_one(tmp_path: Path) -> None:
    bucket = FakeBucket()
    order = (mirror.parse_tag("v1.2.4rc1"), 1)
    deb_only = _deb_only_manifest(tmp_path, "v1.2.4rc1")
    full = _update_manifest(tmp_path, "v1.2.4rc1")[2]
    mirror.write_manifest(bucket, "b", PREVIEW_JSON, _body(deb_only), order, "preview", POLICY_FOR)

    outcome = mirror.write_manifest(
        bucket, "b", PREVIEW_JSON, _body(full), order, "preview", POLICY_FOR, platforms=mirror.manifest_platforms(full)
    )

    assert outcome == "written" and len(_stored_manifest(bucket, PREVIEW_JSON).artifacts) == 3


def test_a_different_release_without_a_stored_platform_is_held_back_and_the_stored_bytes_stay(tmp_path: Path) -> None:
    bucket = FakeBucket()
    stored_body = _body(_update_manifest(tmp_path, "v1.2.3")[2])
    mirror.write_manifest(bucket, "b", PREVIEW_JSON, stored_body, (mirror.parse_tag("v1.2.3"), 1), "preview", POLICY_FOR)
    new_body = _body(_deb_only_manifest(tmp_path, "v1.2.4rc1"))
    order = (mirror.parse_tag("v1.2.4rc1"), 1)

    outcome = mirror.write_manifest(
        bucket, "b", PREVIEW_JSON, new_body, order, "preview", POLICY_FOR, platforms=frozenset({("linux", "x86_64")})
    )

    assert outcome.startswith("kept at v1.2.3, the new release has no ")
    assert bucket.objects[PREVIEW_JSON]["data"] == stored_body
    assert mirror.write_manifest(bucket, "b", PREVIEW_JSON, new_body, order, "preview", POLICY_FOR) == "written"


def test_a_build_removed_only_by_a_withdrawal_does_not_hold_the_manifest_back(tmp_path: Path) -> None:
    bucket = FakeBucket()
    mirror.write_manifest(
        bucket, "b", PREVIEW_JSON, _body(_update_manifest(tmp_path, "v1.2.3")[2]), (mirror.parse_tag("v1.2.3"), 1),
        "preview", POLICY_FOR,
    )
    _, plan = _plan(_subdir(tmp_path, "new"), "v1.2.4rc1", prerelease=True, macos=True)
    unfiltered = mirror.update_manifest(plan, BASE, "", SIGNER, SIGNED_AT, 14)
    withdrawn = frozenset({mirror.desktop_identities(unfiltered)[-1]})
    filtered = mirror.update_manifest(plan, BASE, "", SIGNER, SIGNED_AT, 14, withdrawn=withdrawn)

    outcome = mirror.write_manifest(
        bucket, "b", PREVIEW_JSON, _body(filtered), (mirror.parse_tag("v1.2.4rc1"), 1), "preview", POLICY_FOR,
        platforms=mirror.manifest_platforms(unfiltered),
    )

    assert outcome == "written" and len(_stored_manifest(bucket, PREVIEW_JSON).artifacts) == 2


def _sums_fetcher(*releases: dict[str, Any], digest: str = "a" * 64) -> Any:
    """GitHub's SHA256SUMS downloads for the given releases, listing every build file that has a size."""

    def fetcher(url: str, *args: Any, **kwargs: Any) -> tuple[int, dict[str, str], list[bytes]]:
        tag, name = url.rsplit("/", 2)[-2:]
        for release in releases:
            if release["tag_name"] == tag and name in {a["name"] for a in release["assets"]}:
                lines = "".join(
                    f"{digest}  {a['name']}\n" for a in release["assets"]
                    if a["name"].startswith(mirror.DESKTOP_PREFIX) and not a["name"].endswith("SUMS")
                )
                return 200, {}, [lines.encode()]
        return 404, {}, []

    return fetcher


def _sized(release: dict[str, Any]) -> dict[str, Any]:
    for asset in release["assets"]:
        asset["size"] = 10
    return release


def _withdrawn_builds(tag: str, *builds: tuple[str, str]) -> frozenset:
    from servonaut.distribution import ArtifactKind
    from servonaut.distribution.apply_policy import DesktopArtifactIdentity

    kinds = {"linux": ArtifactKind("ubuntu_deb"), "darwin": ArtifactKind("macos_dmg")}
    return frozenset(
        DesktopArtifactIdentity(mirror.manifest_version(tag), 1, kinds[platform], platform, arch, "a" * 64)
        for platform, arch in builds
    )


def _without_asset(release: dict[str, Any], fragment: str) -> dict[str, Any]:
    release["assets"] = [asset for asset in release["assets"] if fragment not in asset["name"]]
    return release


DARWIN_BUILDS = (("darwin", "arm64"), ("darwin", "x86_64"))
ALL_BUILDS = (("linux", "x86_64"), *DARWIN_BUILDS)


def test_a_fully_withdrawn_release_requires_nothing_of_the_next_and_the_fix_is_the_reference() -> None:
    stamp = "2026-01-02T03:04:05Z"
    older = _sized(_github_release("v1.2.2", builds=("linux", "macos")))
    withdrawn_release = _sized(_github_release("v1.2.3", builds=("linux", "macos")))
    fix = _without_asset(_sized(_github_release("v1.2.4", builds=("linux", "macos"))), "macos-arm64")
    releases = [fix, withdrawn_release, older]
    withdrawn = _withdrawn_builds("v1.2.3", *ALL_BUILDS)

    assert mirror.required_platforms(releases, "v1.2.4", "stable", withdrawn) == frozenset()
    assert mirror.required_platforms(releases, "v1.2.4", "stable") == frozenset(ALL_BUILDS)
    assert mirror.newest_desktop_release(releases, "stable", withdrawn) == ("v1.2.4", stamp)
    assert mirror.newest_desktop_release(releases, "stable") == ("v1.2.3", stamp)
    plans = mirror.eligible_desktop_plans(releases, "stable", "owner/repo", withdrawn, _sums_fetcher(*releases))
    first = next(iter(plans))
    assert first["tag"] == "v1.2.4" and len(first["assets"]) == 2


def test_a_release_missing_only_withdrawn_builds_is_still_the_reference() -> None:
    full = _sized(_github_release("v1.2.3", builds=("linux", "macos")))
    deb_only = _sized(_github_release("v1.2.4rc1", builds=("linux",)))
    withdrawn = _withdrawn_builds("v1.2.3", *DARWIN_BUILDS)

    assert mirror.newest_desktop_release([deb_only, full], "preview", withdrawn)[0] == "v1.2.4rc1"
    assert mirror.newest_desktop_release([deb_only, full], "preview")[0] == "v1.2.3"
    plan = next(iter(mirror.eligible_desktop_plans(
        [deb_only, full], "preview", "owner/repo", withdrawn, _sums_fetcher(deb_only, full)
    )))
    assert plan["tag"] == "v1.2.4rc1"


def test_disk_images_without_their_checksum_asset_do_not_count_as_builds() -> None:
    full = _github_release("v1.2.3", builds=("linux", "macos"))
    unsummed = _without_asset(_github_release("v1.2.4rc1", builds=("linux", "macos")), "_macos_SHA256SUMS")

    assert mirror.release_platforms(unsummed) == frozenset({("linux", "x86_64")})
    assert mirror.newest_desktop_release([unsummed, full], "preview")[0] == "v1.2.3"
    complete = _github_release("v1.2.4rc1", builds=("linux", "macos"))
    assert mirror.newest_desktop_release([complete, full], "preview")[0] == "v1.2.4rc1"


def test_the_write_path_uses_the_requirement_of_the_release_before_it(tmp_path: Path) -> None:
    bucket = FakeBucket()
    stored = _update_manifest(tmp_path, "v1.2.2")[2]
    mirror.write_manifest(bucket, "b", PREVIEW_JSON, _body(stored), (mirror.parse_tag("v1.2.2"), 1), "preview", POLICY_FOR)
    _, plan = _plan(_subdir(tmp_path, "fix"), "v1.2.4", macos=False)
    body = _body(mirror.update_manifest(plan, BASE, "", SIGNER, SIGNED_AT, 14))
    order = (mirror.parse_tag("v1.2.4"), 1)
    platforms = frozenset({("linux", "x86_64")})
    releases = [
        _github_release("v1.2.4", builds=("linux",)),
        _github_release("v1.2.3", builds=("linux", "macos")),
        _github_release("v1.2.2", builds=("linux", "macos")),
    ]
    withdrawn = _withdrawn_builds("v1.2.3", *ALL_BUILDS)

    held = mirror.write_manifest(
        bucket, "b", PREVIEW_JSON, body, order, "preview", POLICY_FOR, platforms=platforms,
        required=mirror.required_platforms(releases, "v1.2.4", "preview"),
    )
    moved = mirror.write_manifest(
        bucket, "b", PREVIEW_JSON, body, order, "preview", POLICY_FOR, platforms=platforms,
        required=mirror.required_platforms(releases, "v1.2.4", "preview", withdrawn),
    )

    assert held.startswith("kept at v1.2.2, the new release has no ")
    assert moved == "written" and _stored_manifest(bucket, PREVIEW_JSON).product_version == "1.2.4"


def test_a_deb_only_candidate_after_withdrawn_macos_builds_is_written_and_passes_the_audit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _with_signing(monkeypatch)
    full_dir, full, full_manifest = _update_manifest(tmp_path)
    deb_dir, candidate = _plan(_subdir(tmp_path, "deb"), "v1.2.4rc1", prerelease=True, macos=False)
    store = FakeBucket()
    _seed_desktop_controls(store)
    monkeypatch.setattr(mirror, "bucket_client", lambda: (store, "b"))
    files = {**_served(full_dir, full), **_github_sums(full_dir, full), **_served(deb_dir, candidate), **_github_sums(deb_dir, candidate)}
    for tag, plan in (("v1.2.3", full), ("v1.2.4rc1", candidate)):
        files[f"{BASE}/{mirror.LATEST_KEY if tag == 'v1.2.3' else mirror.PRE_KEY}"] = (
            200, "application/json", json.dumps(mirror.manifest_for(plan, BASE, REPO, "")).encode(),
        )
    fetcher = _policy_fixture_fetcher(store, files)
    monkeypatch.setattr(mirror, "fetch", fetcher)
    releases = [_release_metadata(full)]
    assert mirror.main(_manifests_args(tmp_path, full, "v1.2.3", "--apply-policies")) == 0
    for identity in mirror.desktop_identities(full_manifest):
        if identity.platform == "darwin":
            assert mirror.main(_desktop_policy_args(tmp_path, releases, "withdraw", identity)) == 0
    releases = [_release_metadata(candidate), _release_metadata(full)]
    (tmp_path / "all-releases.json").write_text(json.dumps(releases))

    args = _manifests_args(tmp_path, candidate, "v1.2.3", "--apply-policies", "--github-releases", str(tmp_path / "all-releases.json"))
    assert mirror.main(args) == 0

    stored = _stored_manifest(store, PREVIEW_JSON)
    assert stored.product_version == "1.2.4-rc.1" and [a.platform for a in stored.artifacts] == ["linux"]
    assert mirror.audit(
        BASE, REPO, "v1.2.3", candidate["published_at"], datetime.now(timezone.utc), fetcher,
        manifests=True, policy_for=POLICY_FOR, releases=releases, apply_policies=True,
    ) == []


def test_a_hold_past_the_grace_period_is_reported_while_an_unrelated_withdrawal_is_in_force(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from dataclasses import replace as replace_policy

    _with_signing(monkeypatch)
    full_dir, full, full_manifest = _update_manifest(tmp_path)
    deb_dir, candidate = _plan(_subdir(tmp_path, "deb"), "v1.2.4rc1", prerelease=True, macos=False)
    store = FakeBucket()
    _seed_desktop_controls(store)
    monkeypatch.setattr(mirror, "bucket_client", lambda: (store, "b"))
    files = {**_served(full_dir, full), **_github_sums(full_dir, full), **_served(deb_dir, candidate), **_github_sums(deb_dir, candidate)}
    files[f"{BASE}/{mirror.LATEST_KEY}"] = (200, "application/json", json.dumps(mirror.manifest_for(full, BASE, REPO, "")).encode())
    files[f"{BASE}/{mirror.PRE_KEY}"] = (200, "application/json", json.dumps(mirror.manifest_for(candidate, BASE, REPO, "")).encode())
    fetcher = _policy_fixture_fetcher(store, files)
    monkeypatch.setattr(mirror, "fetch", fetcher)
    assert mirror.main(_manifests_args(tmp_path, full, "v1.2.3", "--apply-policies")) == 0
    releases = [_release_metadata(candidate), _release_metadata(full)]
    real = mirror.public_apply_policy

    def with_unrelated_withdrawal(*args: Any, **kwargs: Any) -> Any:
        policy = real(*args, **kwargs)
        unrelated = replace_policy(next(iter(policy.permitted)), product_version="1.0.0", sha256="0" * 64)
        return replace_policy(policy, withdrawn=(unrelated,))

    monkeypatch.setattr(mirror, "public_apply_policy", with_unrelated_withdrawal)

    problems = mirror.audit(
        BASE, REPO, "v1.2.3", candidate["published_at"], datetime.now(timezone.utc), fetcher,
        manifests=True, policy_for=POLICY_FOR, releases=releases, apply_policies=True,
    )

    assert any("is held at v1.2.3 because v1.2.4rc1" in problem for problem in problems), problems


def test_a_dry_run_signs_and_checks_but_writes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _with_signing(monkeypatch)
    monkeypatch.setattr(mirror, "bucket_client", _no_bucket)
    _, plan = _plan(tmp_path, macos=True)

    assert mirror.main(_manifests_args(tmp_path, plan, "v1.2.3", "--dry-run")) == 0

    out = capsys.readouterr().out
    assert "### Update manifests (dry run)" in out and f"- `{STABLE_JSON}` would name v1.2.3, valid until " in out


def test_a_manifest_the_app_would_refuse_leaves_both_untouched(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # The app pins some other key than the one the mirror signs with.
    _with_signing(monkeypatch, _policy_for(Ed25519PrivateKey.generate()))
    monkeypatch.setattr(mirror, "bucket_client", _no_bucket)
    _, plan = _plan(tmp_path, macos=True)

    assert mirror.main(_manifests_args(tmp_path, plan)) == 1
    assert "stable channel would refuse the update manifest of 1.2.3" in capsys.readouterr().err


def test_without_desktop_files_the_manifests_stay_as_they_are(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _with_signing(monkeypatch)
    monkeypatch.setattr(mirror, "bucket_client", _no_bucket)
    _, plan = _plan(tmp_path)
    plan["assets"] = [raw for raw in plan["assets"] if raw["kind"] != "desktop-deb"]

    assert mirror.main(_manifests_args(tmp_path, plan)) == 0
    assert "no desktop files were mirrored" in capsys.readouterr().out


def test_the_refresh_tells_the_audit_whether_manifests_are_signed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _without_signing(monkeypatch)
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "output"))
    monkeypatch.setattr(mirror, "bucket_client", _no_bucket)

    assert mirror.main(["refresh", "--repo", REPO, "--github-releases", str(tmp_path / "unread.json")]) == 0

    assert (tmp_path / "output").read_text() == "signing=false\n"
    assert "::notice::" in capsys.readouterr().out


def test_the_refresh_command_renews_each_manifest_and_reports_the_one_it_cannot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _with_signing(monkeypatch)
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "output"))
    # Signed long ago, so both are due today.
    bucket, github, _ = _stored(tmp_path, key=PREVIEW_JSON)
    forged = _update_manifest(tmp_path, signer=(Ed25519PrivateKey.generate(), KEY_ID))[2]
    bucket.objects[STABLE_JSON] = {"data": _body(forged), "etag": '"s"', "type": "application/json", "cache": "c", "meta": {}}
    _seed_desktop_controls(bucket)
    monkeypatch.setattr(mirror, "bucket_client", lambda: (bucket, "b"))
    monkeypatch.setattr(mirror, "fetch", github)
    (tmp_path / "releases.json").write_text(json.dumps([_github_release("v1.2.3")]))

    code = mirror.main(["refresh", "--repo", REPO, "--github-releases", str(tmp_path / "releases.json")])

    output = capsys.readouterr()
    assert code == 1
    assert (tmp_path / "output").read_text() == "signing=true\n"
    assert f"- `{PREVIEW_JSON}`: re-signed, valid until " in output.out
    assert f"{STABLE_JSON}: it is not an update manifest a pinned key signed" in output.err
    verify_manifest(ReleaseManifest.from_json(bucket.objects[PREVIEW_JSON]["data"]), POLICY_FOR("preview"))
    assert bucket.objects[STABLE_JSON]["data"] == _body(forged)


def test_a_failed_refresh_fails_the_audit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    served, _ = _published(tmp_path)
    monkeypatch.setattr(mirror, "fetch", _fetcher(served))
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    args = ["audit", "--base", BASE, "--repo", REPO, "--github-latest-tag", "v1.2.3",
            "--github-latest-published-at", "2026-01-02T03:04:05Z", "--report", str(tmp_path / "audit.md")]

    assert mirror.main([*args, "--refresh-result", "success"]) == 0
    assert mirror.main([*args, "--refresh-result", "failure"]) == 1
    assert "the update manifest refresh ended with failure" in (tmp_path / "audit.md").read_text()


def test_the_audit_command_compares_pre_json_with_githubs_releases(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    served, _ = _published(tmp_path)
    monkeypatch.setattr(mirror, "fetch", _fetcher(served))
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    (tmp_path / "releases.json").write_text(json.dumps([_github_release("v1.2.4rc1"), _github_release("v1.2.3")]))
    args = ["audit", "--base", BASE, "--repo", REPO, "--github-latest-tag", "v1.2.3",
            "--github-latest-published-at", "2026-01-02T03:04:05Z", "--report", str(tmp_path / "audit.md")]

    assert mirror.main(args) == 0
    assert mirror.main([*args, "--github-releases", str(tmp_path / "releases.json")]) == 1
    assert "GitHub's newest release is v1.2.4rc1" in (tmp_path / "audit.md").read_text()


def test_the_audit_command_checks_the_manifests_when_asked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    served, _ = _with_manifests(tmp_path, datetime.now(timezone.utc).replace(microsecond=0) - timedelta(days=1))
    monkeypatch.setattr(mirror, "fetch", _fetcher(served))
    monkeypatch.setattr(mirror, "app_trust_policy", POLICY_FOR)
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    args = ["audit", "--base", BASE, "--repo", REPO, "--github-latest-tag", "v1.2.3",
            "--github-latest-published-at", "2026-01-02T03:04:05Z", "--report", str(tmp_path / "audit.md"), "--manifests"]

    assert mirror.main(args) == 0
    assert "and the update manifests, match GitHub" in (tmp_path / "audit.md").read_text()
    del served[f"{BASE}/{STABLE_JSON}"]
    assert mirror.main(args) == 1


# ---------------------------------------------------------------------------
# The workflow's contract
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def workflow() -> str:
    return WORKFLOW.read_text(encoding="utf-8")


def _job(workflow: str, name: str) -> str:
    jobs = workflow.split("\njobs:\n", 1)[1]
    blocks = re.split(r"\n  (?=[a-z][a-z-]*:\n)", "\n" + jobs)
    return next(block for block in blocks if block.startswith(f"{name}:\n"))


def _step(workflow: str, name: str) -> str:
    start = workflow.index(f"      - name: {name}\n")
    step = workflow[start:]
    following = re.search(r"\n      - ", step)
    return step[: following.start()] if following else step


def _script(workflow: str, name: str) -> str:
    block = _step(workflow, name).split("        run: |\n", 1)[1]
    lines = []
    for line in block.splitlines():
        if line.strip() and not line.startswith("          "):
            break
        lines.append(line)
    return textwrap.dedent("\n".join(lines))


def _granted(job: str) -> list[tuple[str, str]]:
    """The scopes a job's permissions block grants, in order."""
    block = job.split("    permissions:", 1)[1]
    if block.startswith(" {}"):
        return []
    block = re.split(r"\n    (?! )", block, maxsplit=1)[0]
    return re.findall(r"^      ([a-z-]+): (\w+)$", block, re.MULTILINE)


# The workflows that attach release files, by file and by the name the
# workflow_run trigger must use.
UPSTREAM_WORKFLOWS = {
    "desktop-preview-deb.yml": "Desktop preview .deb",
    "desktop-preview-macos.yml": "Desktop preview macOS",
    "release-install-scripts.yml": "Release install scripts",
}


def _upstream_files() -> list[Path]:
    return [WORKFLOWS / file for file in UPSTREAM_WORKFLOWS]


def test_it_runs_after_the_workflows_that_attach_release_files(workflow: str) -> None:
    triggers = workflow.split("\non:\n", 1)[1].split("\npermissions:", 1)[0]
    for path in _upstream_files():
        declared = re.search(r"^name: (.+)$", path.read_text(encoding="utf-8"), re.MULTILINE).group(1)
        assert declared == UPSTREAM_WORKFLOWS[path.name]
    names = list(UPSTREAM_WORKFLOWS.values())

    assert f"    workflows: [{', '.join(json.dumps(name) for name in names)}]\n    types: [completed]\n" in triggers
    for trigger in ("push:", "pull_request", "release:", "workflow_call:"):
        assert trigger not in triggers
    for name in ("tag:", "dry_run:", "audit:"):
        assert f"      {name}\n" in triggers
    assert re.search(r'  schedule:\n    - cron: "\d+ \d+ \* \* \*"\n', triggers)


def test_each_job_has_the_least_privilege_it_needs(workflow: str) -> None:
    assert "\npermissions:\n  contents: read\n" in workflow
    assert "    permissions: {}\n" in _job(workflow, "resolve")
    assert _granted(_job(workflow, "mirror")) == [("contents", "read"), ("attestations", "read")]
    assert _granted(_job(workflow, "notes")) == [("contents", "write")]
    assert _granted(_job(workflow, "refresh")) == [("contents", "read")]
    assert _granted(_job(workflow, "audit")) == [("contents", "read"), ("issues", "write")]
    assert _granted(_job(workflow, "apt-publish")) == [("contents", "read"), ("attestations", "read")]
    assert _granted(_job(workflow, "apt-audit")) == [("contents", "read")]
    assert _granted(_job(workflow, "apt-report")) == [("contents", "read"), ("issues", "write")]


def test_the_upload_credentials_reach_only_the_jobs_that_write_to_the_mirror(workflow: str) -> None:
    for name in ("resolve", "notes", "audit", "apt-audit", "apt-report", "desktop-policy-report"):
        assert "secrets." not in _job(workflow, name)
    for name in ("mirror", "refresh", "apt-publish", "desktop-policy"):
        job = _job(workflow, name)
        assert "    environment: release-mirror\n" in job
        # Secrets go to steps, never to every step of a job.
        assert "secrets." not in job.split("    steps:\n", 1)[0]
    assert workflow.count("environment:") == 4
    assert "environment:" not in _job(workflow, "apt-audit")
    for step in ("Download the release", "Verify the files against their checksums", "Install the uploader"):
        assert "secrets." not in _step(workflow, step)


def test_only_the_signing_steps_receive_the_manifest_signing_key(workflow: str) -> None:
    signing_steps = (
        "Sign the update manifests", "Re-sign the update manifests before they expire",
        "Publish and verify the signed apply policy",
    )
    assert workflow.count("secrets.RELEASE_MANIFEST_SIGNING_KEY") == len(signing_steps)
    for name in signing_steps:
        step = _step(workflow, name)
        assert "          RELEASE_MANIFEST_SIGNING_KEY: ${{ secrets.RELEASE_MANIFEST_SIGNING_KEY }}\n" in step
        assert "          RELEASE_MANIFEST_KEY_ID: ${{ vars.RELEASE_MANIFEST_KEY_ID }}\n" in step
        assert "          MANIFEST_VALIDITY_DAYS: ${{ vars.RELEASE_MANIFEST_VALIDITY_DAYS }}\n" in step
        assert "          MANIFEST_REFRESH_DAYS: ${{ vars.RELEASE_MANIFEST_REFRESH_DAYS }}\n" in step
        script = _script(workflow, name)
        assert '--validity-days "${MANIFEST_VALIDITY_DAYS}"' in script
        assert '--refresh-days "${MANIFEST_REFRESH_DAYS}"' in script
        # Never on a command line, where a process listing could show it.
        assert "SIGNING_KEY" not in script


def test_the_manifest_code_is_the_apps_own_from_the_checkout(workflow: str) -> None:
    commands = re.findall(
        r"^(.*)python \.github/scripts/release-mirror\.py (manifests|refresh|audit|desktop-policy)\b",
        workflow, re.MULTILINE,
    )
    assert sorted(command for _, command in commands) == ["audit", "desktop-policy", "manifests", "refresh"]
    for prefix, _ in commands:
        assert prefix.strip() == 'PYTHONPATH="${GITHUB_WORKSPACE}/src"'
    # Each of those jobs installs the signature library from the locked file.
    for name in ("mirror", "refresh", "audit", "desktop-policy"):
        assert "-r .github/requirements/release-mirror.txt" in _job(workflow, name)


def test_no_job_checks_out_a_tag_or_keeps_credentials(workflow: str) -> None:
    checkouts = re.findall(r"      - uses: actions/checkout@\S+ # v[\d.]+\n((?:        .+\n)+)", workflow)
    assert len(checkouts) == 10
    for options in checkouts:
        assert "persist-credentials: false" in options
        assert "ref:" not in options


def test_inputs_reach_scripts_only_through_the_environment(workflow: str) -> None:
    for script in re.findall(r"        run: \|\n((?:          .*\n|\n)+)", workflow):
        assert "${{" not in script


def test_every_job_has_a_timeout_and_runs_queue_per_tag(workflow: str) -> None:
    for name in ("resolve", "mirror", "notes", "refresh", "audit", "apt-publish", "apt-audit", "apt-report"):
        assert re.search(r"^    timeout-minutes: \d+$", _job(workflow, name), re.MULTILINE), name
    assert "format('apt-{0}', github.run_id)" in workflow
    assert "|| github.event.workflow_run.head_branch || inputs.tag || 'audit' }}" in workflow
    assert "  cancel-in-progress: false\n  queue: max" in workflow


def test_the_uploader_is_installed_from_hash_locked_requirements(workflow: str) -> None:
    install = _script(workflow, "Install the uploader")
    assert "--require-hashes" in install and "--only-binary=:all:" in install
    assert "-r .github/requirements/release-mirror.txt" in install
    requirements = REQUIREMENTS.read_text(encoding="utf-8")
    pinned = re.findall(
        r"^([a-z0-9-]+)==\S+(?: ;[^\\\n]+)? \\\n((?:    --hash=sha256:[0-9a-f]{64}(?: \\)?\n)+)", requirements, re.MULTILINE
    )
    # The uploader, and the signature library the update manifests need.
    assert {"boto3", "cryptography"} <= {name for name, _ in pinned}
    assert len(pinned) == len(re.findall(r"^[a-z0-9-]+==", requirements, re.MULTILINE))


def test_files_are_verified_before_anything_is_uploaded(workflow: str) -> None:
    mirror_job = _job(workflow, "mirror")
    order = [
        "- name: Download the release",
        "- name: Verify the files against their checksums",
        "- name: Verify the desktop package's build provenance",
        "- name: Verify the macOS disk images' build provenance",
        "- name: Upload the files",
        "- name: Download the files again through the mirror",
        "- name: Point the channel files at the release",
        "- name: Hand the plan to the notes job",
        "- name: Sign the update manifests",
    ]
    positions = [mirror_job.index(marker) for marker in order]
    assert positions == sorted(positions)
    for step in ("Mask the bucket's address", "Upload the files", "Download the files again through the mirror"):
        assert "        if: env.DRY_RUN != 'true' && steps.verify.outputs.asset-count != '0'\n" in _step(workflow, step)


def test_the_update_manifests_follow_the_channel_files(workflow: str) -> None:
    channels = _step(workflow, "Point the channel files at the release")
    assert "        id: channels\n" in channels
    assert 'echo "github-latest-tag=${latest}" >> "${GITHUB_OUTPUT}"' in channels
    step = _step(workflow, "Sign the update manifests")
    # Always runs: the script skips with a notice when there is no key.
    assert "        if:" not in step
    assert "          LATEST_TAG: ${{ steps.channels.outputs.github-latest-tag }}\n" in step
    script = _script(workflow, "Sign the update manifests")
    assert '--github-latest-tag "${LATEST_TAG}"' in script
    assert 'if [ "${DRY_RUN}" = "true" ]; then dry_run_flag=(--dry-run); fi' in script


def test_the_desktop_package_must_come_from_its_own_workflow_and_tag(workflow: str) -> None:
    script = _script(workflow, "Verify the desktop package's build provenance")
    assert 'gh attestation verify "${RUNNER_TEMP}/mirror/files/${DEB}"' in script
    assert '--signer-workflow "${GH_REPO}/.github/workflows/desktop-preview-deb.yml"' in script
    assert '--source-ref "refs/tags/${TAG}"' in script


def test_each_disk_image_must_come_from_the_macos_workflow_and_tag(workflow: str) -> None:
    step = _step(workflow, "Verify the macOS disk images' build provenance")
    assert "        if: steps.verify.outputs.desktop-dmgs != ''\n" in step
    script = _script(workflow, "Verify the macOS disk images' build provenance")
    assert 'for dmg in "${images[@]}"; do' in script
    assert 'gh attestation verify "${RUNNER_TEMP}/mirror/files/${dmg}"' in script
    assert '--signer-workflow "${GH_REPO}/.github/workflows/desktop-preview-macos.yml"' in script
    assert '--source-ref "refs/tags/${TAG}"' in script


def test_the_provenance_loop_checks_every_disk_image(workflow: str, tmp_path: Path) -> None:
    calls = tmp_path / "calls"
    fake = tmp_path / "bin"
    fake.mkdir()
    (fake / "gh").write_text(f'#!/bin/sh\necho "$@" >> "{calls}"\n')
    (fake / "gh").chmod(0o755)
    names = "servonaut-desktop-preview_1.2.3_macos-arm64.dmg servonaut-desktop-preview_1.2.3_macos-x64.dmg"

    result = subprocess.run(
        ["bash", "-c", _script(workflow, "Verify the macOS disk images' build provenance")],
        text=True,
        capture_output=True,
        check=False,
        env={"PATH": f"{fake}:{os.environ['PATH']}", "DMGS": names, "RUNNER_TEMP": "/runner", "GH_REPO": REPO, "TAG": "v1.2.3"},
    )

    assert result.returncode == 0, result.stderr
    verified = [line.split()[2] for line in calls.read_text().splitlines()]
    assert verified == [f"/runner/mirror/files/{name}" for name in names.split()]


def test_the_notes_job_edits_only_after_a_real_mirror_run(workflow: str) -> None:
    notes = _job(workflow, "notes")
    # Every real run that handed the plan on, so a withdrawn package's link
    # is removed again.
    assert (
        "    if: >-\n      !cancelled() && needs.mirror.outputs.plan-artifact != '' &&\n"
        "      needs.resolve.outputs.dry-run != 'true'\n"
    ) in notes
    assert 'gh api -X PATCH "repos/${GH_REPO}/releases/${release_id}"' in notes


def test_a_failure_to_sign_the_manifests_does_not_hold_back_the_notes(workflow: str) -> None:
    mirror_job = _job(workflow, "mirror")
    handoff = _step(workflow, "Hand the plan to the notes job")
    assert "        id: plan-handoff\n" in handoff
    # The plan is handed on only once the channel files point at the release.
    assert "        if:" not in handoff
    assert "      plan-artifact: ${{ steps.plan-handoff.outputs.artifact-id }}\n" in mirror_job
    assert mirror_job.index("- name: Hand the plan to the notes job") < mirror_job.index(
        "- name: Sign the update manifests"
    )
    # Nothing after the handoff decides whether the notes run.
    notes = _job(workflow, "notes")
    assert "needs.mirror.result" not in notes


def test_the_audit_runs_daily_only_while_the_mirror_is_on(workflow: str) -> None:
    audit = _job(workflow, "audit")
    assert "vars.RELEASE_MIRROR == 'on'" in audit
    assert "(github.event.schedule == '41 6 * * *' || inputs.audit == true)" in audit
    assert "if: failure() && steps.audit.outcome == 'failure'" in audit


def test_the_refresh_and_the_audit_learn_the_newest_releases_from_github(workflow: str) -> None:
    refresh = _job(workflow, "refresh")
    listing = _step(refresh, "List GitHub's releases")
    assert "          GH_TOKEN: ${{ github.token }}\n" in listing
    assert "secrets." not in listing
    releases = 'gh api "repos/${GH_REPO}/releases?per_page=100" > "${RUNNER_TEMP}/releases.json"'
    assert releases in _script(refresh, "List GitHub's releases")
    assert refresh.index("- name: List GitHub's releases") < refresh.index(
        "- name: Re-sign the update manifests before they expire"
    )
    assert '--github-releases "${RUNNER_TEMP}/releases.json"' in _script(
        workflow, "Re-sign the update manifests before they expire"
    )
    audit = _script(workflow, "Compare the mirror with GitHub")
    assert releases in audit
    assert '--github-releases "${RUNNER_TEMP}/releases.json"' in audit


def test_the_signing_step_learns_the_newest_releases_from_github(workflow: str) -> None:
    script = _script(workflow, "Sign the update manifests")
    releases = 'gh api "repos/${GH_REPO}/releases?per_page=100" > "${RUNNER_TEMP}/releases.json"'
    assert releases in script
    assert '--github-releases "${RUNNER_TEMP}/releases.json"' in script
    assert script.index(releases) < script.index("--github-releases")


def test_the_manifests_are_re_signed_daily_before_the_audit(workflow: str) -> None:
    refresh = _job(workflow, "refresh")
    audit = _job(workflow, "audit")
    condition = (
        "github.repository == 'zb-ss/servonaut' && vars.RELEASE_MIRROR == 'on' &&\n"
        "      (github.event.schedule == '41 6 * * *' || inputs.audit == true)\n"
    )
    assert f"    if: >-\n      {condition}" in refresh
    # The audit also runs after a failed refresh, to report what users get.
    assert "    needs: refresh\n" in audit
    assert f"    if: >-\n      !cancelled() && {condition}" in audit
    assert "      signing: ${{ steps.refresh.outputs.signing }}\n" in refresh
    step = _step(workflow, "Compare the mirror with GitHub")
    assert "          MANIFESTS_SIGNED: ${{ needs.refresh.outputs.signing }}\n" in step
    assert "          REFRESH_RESULT: ${{ needs.refresh.result }}\n" in step
    script = _script(workflow, "Compare the mirror with GitHub")
    assert 'if [ "${MANIFESTS_SIGNED}" = "true" ]; then' in script
    assert 'manifests_flag=(--manifests)' in script
    assert 'if [ "${DESKTOP_POLICY}" = "on" ]; then manifests_flag+=(--apply-policies); fi' in script
    assert '--refresh-result "${REFRESH_RESULT}"' in script


def _resolve(workflow: str, tmp_path: Path, **env: str) -> tuple[subprocess.CompletedProcess[str], dict[str, str]]:
    output = tmp_path / "output"
    output.write_text("", encoding="utf-8")
    defaults = {
        "GITHUB_EVENT_NAME": "workflow_run",
        "GITHUB_REPOSITORY": REPO,
        "RUN_TAG": "v1.2.3",
        "RUN_CONCLUSION": "success",
        "RUN_EVENT": "release",
        "RUN_REPOSITORY": REPO,
        "INPUT_TAG": "",
        "INPUT_DRY_RUN": "false",
        "MIRROR_SWITCH": "on",
    }
    result = subprocess.run(
        ["bash", "-c", _script(workflow, "Decide what to mirror")],
        cwd=tmp_path,
        text=True,
        capture_output=True,
        check=False,
        env={
            "PATH": os.environ["PATH"],
            "GITHUB_OUTPUT": str(output),
            "GITHUB_STEP_SUMMARY": str(tmp_path / "summary"),
            **defaults,
            **env,
        },
    )
    values = dict(line.split("=", 1) for line in output.read_text(encoding="utf-8").splitlines())
    return result, values


@pytest.mark.parametrize("tag", ["v1.2.3", "v1.3.0rc4"])
def test_a_finished_release_workflow_mirrors_its_tag(workflow: str, tmp_path: Path, tag: str) -> None:
    result, values = _resolve(workflow, tmp_path, RUN_TAG=tag)

    assert result.returncode == 0, result.stderr
    assert values == {"mirror": "true", "tag": tag, "dry-run": "false"}


@pytest.mark.parametrize(
    "env",
    [
        {"RUN_CONCLUSION": "failure"},
        {"RUN_EVENT": "push"},
        {"RUN_REPOSITORY": "someone/fork"},
        {"RUN_TAG": "master"},
        {"MIRROR_SWITCH": "off"},
        {"MIRROR_SWITCH": ""},
    ],
    ids=["failed", "push", "fork", "branch", "switched-off", "switch-unset"],
)
def test_other_runs_are_skipped_without_failing(workflow: str, tmp_path: Path, env: dict[str, str]) -> None:
    result, values = _resolve(workflow, tmp_path, **env)

    assert result.returncode == 0, result.stderr
    assert values == {"mirror": "false"}
    assert "::notice::" in result.stdout


def test_a_dry_run_works_while_the_mirror_is_off(workflow: str, tmp_path: Path) -> None:
    result, values = _resolve(
        workflow, tmp_path, GITHUB_EVENT_NAME="workflow_dispatch", INPUT_TAG="v1.2.3", INPUT_DRY_RUN="true", MIRROR_SWITCH="off"
    )

    assert result.returncode == 0, result.stderr
    assert values == {"mirror": "true", "tag": "v1.2.3", "dry-run": "true"}


def test_a_manual_run_mirrors_only_while_the_mirror_is_on(workflow: str, tmp_path: Path) -> None:
    on, on_values = _resolve(workflow, tmp_path, GITHUB_EVENT_NAME="workflow_dispatch", INPUT_TAG="v1.2.3")
    off, off_values = _resolve(workflow, tmp_path, GITHUB_EVENT_NAME="workflow_dispatch", INPUT_TAG="v1.2.3", MIRROR_SWITCH="off")

    assert on_values == {"mirror": "true", "tag": "v1.2.3", "dry-run": "false"}
    assert off.returncode == 0 and off_values == {"mirror": "false"}


@pytest.mark.parametrize(
    "env",
    [
        {"GITHUB_EVENT_NAME": "workflow_dispatch", "INPUT_TAG": "1.2.3"},
        {"GITHUB_EVENT_NAME": "workflow_dispatch", "INPUT_TAG": ""},
        {"MIRROR_SWITCH": "maybe"},
        {"GITHUB_EVENT_NAME": "push"},
    ],
    ids=["bad-tag", "no-tag", "bad-switch", "other-event"],
)
def test_invalid_requests_fail_instead_of_guessing(workflow: str, tmp_path: Path, env: dict[str, str]) -> None:
    result, values = _resolve(workflow, tmp_path, **env)

    assert result.returncode == 1
    assert "::error::" in result.stdout
    assert values.get("mirror") != "true"


def test_it_accepts_the_same_tags_as_the_workflows_it_follows(workflow: str) -> None:
    pattern = re.compile(r"^          version='(.+)'$", re.MULTILINE)
    ours = pattern.search(workflow).group(1)
    for path in _upstream_files():
        assert pattern.search(path.read_text(encoding="utf-8")).group(1) == ours
    assert mirror.TAG_PATTERN.pattern == rf"^v{ours.replace('(rc[1-9][0-9]*)?', '(?:rc([1-9][0-9]*))?')}$"



def test_apt_writes_and_alerts_keep_default_branch_and_mode_boundaries(workflow: str) -> None:
    default_branch = "github.ref == format('refs/heads/{0}', github.event.repository.default_branch)"
    for job in ("apt-publish", "apt-audit", "apt-report"):
        assert default_branch in _job(workflow, job)
    production = _step(workflow, "Sign and publish the APT archive")
    assert (
        "inputs.dry_run != true && inputs.apt_rehearsal != true &&\n"
        "          vars.APT_RELEASE_MIRROR == 'on'"
    ) in production
    rehearsal = _step(workflow, "Sign and publish a separate rehearsal archive")
    assert "if: inputs.dry_run != true && inputs.apt_rehearsal == true" in rehearsal
    assert '--prefix "apt-rehearsal/${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}"' in rehearsal
    dry = _step(workflow, "Validate the APT publication plan without writing")
    assert "secrets." not in dry
    storage = {"R2_MIRROR_ACCESS_KEY_ID", "R2_MIRROR_SECRET_ACCESS_KEY", "R2_MIRROR_ENDPOINT", "R2_MIRROR_BUCKET"}
    cleanup = _step(workflow, "Remove the failed rehearsal archive")
    sweep = _step(workflow, "Remove expired rehearsal archives")
    for step in (rehearsal, cleanup, sweep):
        assert set(re.findall(r"secrets\.([A-Z0-9_]+)", step)) == storage
    assert set(re.findall(r"secrets\.([A-Z0-9_]+)", production)) == storage | {
        "APT_REPO_SIGNING_SUBKEY", "APT_REPO_SIGNING_PASSPHRASE",
    }
    assert "always() && inputs.apt_rehearsal == true && inputs.dry_run != true" in cleanup
    assert "(steps.rehearse.outcome == 'failure' || steps.rehearse.outcome == 'cancelled')" in cleanup
    assert '--prefix "apt-rehearsal/${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}"' in cleanup
    assert "!cancelled() && github.event.schedule == '17 */6 * * *'" in sweep
    assert "--action sweep-rehearsals" in sweep
    disabled = _step(workflow, "Require the archive opt-in for production writes")
    assert "github.event_name == 'workflow_dispatch' && inputs.dry_run != true" in disabled
    assert "inputs.apt_rehearsal != true && vars.APT_RELEASE_MIRROR != 'on'" in disabled
    assert "exit 1" in disabled
    mask = _step(workflow, "Mask the APT bucket's address")
    assert "inputs.dry_run != true && (inputs.apt_rehearsal == true || vars.APT_RELEASE_MIRROR == 'on' ||" in mask
    assert "github.event.schedule == '17 */6 * * *'" in mask
    for name in ("Sign and publish a separate rehearsal archive", "Sign and publish the APT archive",
                 "Remove the failed rehearsal archive", "Remove expired rehearsal archives"):
        assert workflow.index("name: Mask the APT bucket's address") < workflow.index(f"name: {name}")
    audit = _job(workflow, "apt-audit")
    assert "inputs.dry_run != true && inputs.apt_rehearsal != true" in audit
    assert "vars.APT_REPO_SIGNING_SUBKEY_FINGERPRINT" in audit and "environment:" not in audit
    report = _job(workflow, "apt-report")
    assert "upstream: ${{ steps.publish.outputs.upstream }}" in _job(workflow, "apt-publish")
    assert "needs.apt-audit.result == 'failure' || needs.apt-audit.result == 'success'" in report
    assert "needs.apt-publish.outputs.rotation == 'true'" in report
    assert "needs.apt-publish.outputs.upstream == 'true'" in report
    assert "needs.apt-publish.outputs.unqualified == 'true'" in report
    assert "github.event.schedule == '17 */6 * * *' &&\n          needs.apt-publish.result == 'failure'" in report
    assert "PUBLISH_RESULT: ${{ needs.apt-publish.result }}" in report
    report_step = _step(workflow, "Open or comment on APT archive issues")
    assert "UPSTREAM: ${{ needs.apt-publish.outputs.upstream }}" in report_step
    assert (
        "CHECK_SCHEDULED_PUBLISH: ${{ vars.APT_RELEASE_MIRROR == 'on' && github.event.schedule == '17 */6 * * *' }}"
        in report_step
    )
    assert "APT_ALERT_REMINDER_HOURS: ${{ vars.APT_ALERT_REMINDER_HOURS || '24' }}" in report_step
    assert "group: release-mirror-apt-alert" in report
    assert "python3 .github/scripts/apt-report-alerts.py" in _script(workflow, "Open or comment on APT archive issues")


# Desktop apply policy and explicit manifest withdrawal.


def _desktop_policy_args(tmp_path, releases, action="refresh", identity=None, *, enabled=True):
    (tmp_path / "desktop-releases.json").write_text(json.dumps(releases), encoding="utf-8")
    args = ["desktop-policy", "--action", action, "--base", BASE, "--repo", REPO,
            "--github-releases", str(tmp_path / "desktop-releases.json")]
    if enabled:
        args.append("--publish-enabled")
    if identity is not None:
        args += ["--identity", json.dumps(mirror.asdict(identity))]
    return args


def _policy_fixture_fetcher(bucket, files):
    def fetch(url):
        key = url.removeprefix(BASE + "/")
        if key in bucket.objects:
            data = bucket.objects[key]
            return 200, {"cache-control": data["cache"]}, iter([data["data"]])
        return _fetcher(files)(url)

    return fetch


def _release_metadata(plan):
    return {
        **_github_release(plan["tag"]),
        "assets": [{"name": asset["name"], "size": asset["size"]} for asset in plan["assets"]],
    }


def test_policy_renewal_is_uncached_and_monotonic(tmp_path):
    from servonaut.distribution.apply_policy import DesktopApplyPolicy

    _, _, manifest = _update_manifest(tmp_path)
    bucket = FakeBucket()
    key = mirror.apply_key(STABLE_JSON)
    interval = mirror.apply_intervals("60", "15")
    assert interval == (timedelta(hours=1), timedelta(minutes=15))

    def publish(now, controls=mirror.DesktopControls()):
        return mirror.publish_apply_policy(bucket, "b", key, "stable", manifest, controls,
                                           SIGNER, now, interval, POLICY_FOR)

    publish(NOW)
    first = DesktopApplyPolicy.from_json(bucket.objects[key]["data"])
    etag = bucket.objects[key]["etag"]
    assert "not due" in publish(NOW + timedelta(minutes=14))
    assert bucket.objects[key]["etag"] == etag
    publish(NOW, mirror.DesktopControls(paused=True))
    paused = DesktopApplyPolicy.from_json(bucket.objects[key]["data"])
    assert paused.sequence > first.sequence and paused.paused and not paused.permitted
    assert bucket.puts[-1]["IfMatch"] == etag
    publish(NOW + timedelta(minutes=15), mirror.DesktopControls(paused=True))
    renewed = DesktopApplyPolicy.from_json(bucket.objects[key]["data"])
    assert renewed.sequence > paused.sequence
    assert bucket.objects[key]["cache"] == mirror.UNCACHED
    verify = _policy_fixture_fetcher(bucket, {})
    assert mirror.public_apply_policy(f"{BASE}/{key}", "stable", NOW + timedelta(minutes=15), verify, POLICY_FOR) == renewed
    bucket.objects[key]["cache"] = mirror.SHORT_LIVED
    with pytest.raises(mirror.MirrorError, match="no-store"):
        mirror.public_apply_policy(f"{BASE}/{key}", "stable", NOW + timedelta(minutes=15), verify, POLICY_FOR)


def test_policy_renews_before_a_configured_window_can_expire_between_runs(tmp_path):
    _, _, manifest = _update_manifest(tmp_path)
    bucket = FakeBucket()
    key = mirror.apply_key(STABLE_JSON)
    intervals = mirror.apply_intervals("20", "17")
    mirror.publish_apply_policy(bucket, "b", key, "stable", manifest, mirror.DesktopControls(),
                               SIGNER, NOW, intervals, POLICY_FOR)
    etag = bucket.objects[key]["etag"]
    mirror.publish_apply_policy(bucket, "b", key, "stable", manifest, mirror.DesktopControls(),
                               SIGNER, NOW + timedelta(minutes=15), intervals, POLICY_FOR)
    assert bucket.objects[key]["etag"] != etag
    with pytest.raises(mirror.MirrorError, match="scheduling intervals"):
        mirror.apply_intervals("10", "5")


def test_owner_exact_withdrawal_survives_a_stale_release_rerun(tmp_path, monkeypatch):
    from servonaut.distribution.apply_policy import DesktopApplyPolicy

    _with_signing(monkeypatch)
    directory, plan, manifest = _update_manifest(tmp_path)
    bucket = FakeBucket()
    _seed_desktop_controls(bucket)
    monkeypatch.setattr(mirror, "bucket_client", lambda: (bucket, "b"))
    monkeypatch.setattr(mirror, "fetch", _policy_fixture_fetcher(bucket, _github_sums(directory, plan)))
    manifest_args = _manifests_args(tmp_path, plan, "v1.2.3", "--apply-policies")
    assert mirror.main(manifest_args) == 0
    identities = mirror.desktop_identities(manifest)
    withdrawn = next(item for item in identities if item.platform == "darwin" and item.arch == "arm64")
    near_match = replace(withdrawn, sha256="a" * 64)
    releases = [_release_metadata(plan)]

    before_bad_request = dict(bucket.objects)
    assert mirror.main(_desktop_policy_args(tmp_path, releases, "withdraw", near_match)) == 1
    assert mirror.main(_desktop_policy_args(
        tmp_path, releases, "withdraw", replace(withdrawn, packaging_revision=withdrawn.packaging_revision + 1),
    )) == 1
    assert mirror.main(_desktop_policy_args(
        tmp_path, releases, "withdraw", replace(withdrawn, product_version="1.2.99"),
    )) == 1
    assert bucket.objects == before_bad_request
    unchanged = ReleaseManifest.from_json(bucket.objects[STABLE_JSON]["data"])
    assert set(mirror.desktop_identities(unchanged)) == set(identities)
    assert mirror.main(_desktop_policy_args(tmp_path, releases, "withdraw", withdrawn)) == 0
    # The older plan still contains the withdrawn artifact; withdrawals need GitHub's release list.
    assert mirror.main([*manifest_args, "--github-releases", str(tmp_path / "desktop-releases.json")]) == 0
    assert mirror.main([
        "refresh", "--apply-policies", "--repo", REPO, "--github-releases", str(tmp_path / "desktop-releases.json"),
    ]) == 0
    for key, channel in ((STABLE_JSON, "stable"), (PREVIEW_JSON, "preview")):
        filtered = ReleaseManifest.from_json(bucket.objects[key]["data"])
        verify_manifest(filtered, POLICY_FOR(channel))
        assert set(mirror.desktop_identities(filtered)) == set(identities) - {withdrawn}
        policy = DesktopApplyPolicy.from_json(bucket.objects[mirror.apply_key(key)]["data"])
        assert set(policy.permitted) == set(identities) - {withdrawn}
        assert set(policy.withdrawn) == {withdrawn}
        assert policy.channel.value == channel


@pytest.mark.parametrize("fallback", ["older-release", "none", "bad-digest"])
def test_all_withdrawn_owner_action_only_uses_an_eligible_verified_replacement(tmp_path, monkeypatch, fallback):
    from servonaut.distribution.apply_policy import DesktopApplyPolicy

    _with_signing(monkeypatch)
    newest_dir, newest_plan, newest = _update_manifest(tmp_path, "v1.2.4")
    old_dir, old_plan, _ = _update_manifest(tmp_path, "v1.2.3")
    store = FakeBucket()
    _seed_desktop_controls(store)
    monkeypatch.setattr(mirror, "bucket_client", lambda: (store, "b"))
    files = _github_sums(newest_dir, newest_plan)
    releases = [_release_metadata(newest_plan)]
    if fallback != "none":
        releases.append(_release_metadata(old_plan))
        files.update(_github_sums(old_dir, old_plan))
        files.update(_served(old_dir, old_plan))
    if fallback == "bad-digest":
        for asset in old_plan["assets"]:
            if asset["kind"] in mirror.DESKTOP_KINDS:
                url = mirror.public_url(BASE, "", old_plan["tag"], asset["name"])
                files[url] = (200, asset["content_type"], b"x" * asset["size"])
    monkeypatch.setattr(mirror, "fetch", _policy_fixture_fetcher(store, files))
    manifest_args = _manifests_args(tmp_path, newest_plan, "v1.2.4", "--apply-policies")
    assert mirror.main(manifest_args) == 0
    identities = mirror.desktop_identities(newest)
    for identity in identities[:-1]:
        assert mirror.main(_desktop_policy_args(tmp_path, releases, "withdraw", identity)) == 0

    code = mirror.main(_desktop_policy_args(tmp_path, releases, "withdraw", identities[-1]))
    assert code == (1 if fallback == "bad-digest" else 0)
    for key in (STABLE_JSON, PREVIEW_JSON):
        policy = DesktopApplyPolicy.from_json(store.objects[mirror.apply_key(key)]["data"])
        assert set(policy.withdrawn) == set(identities)
        assert set(policy.permitted).isdisjoint(identities)
        if fallback == "older-release":
            selected = ReleaseManifest.from_json(store.objects[key]["data"])
            assert selected.product_version == "1.2.3" and policy.permitted
        else:
            assert key not in store.objects and not policy.permitted

    if fallback != "bad-digest":
        assert mirror.main(manifest_args) == 0  # no resurrection after a withdrawal and rerun
        assert mirror.main(_desktop_policy_args(tmp_path, releases)) == 0


@pytest.mark.parametrize("withdraw_all", [False, True])
def test_readonly_audit_understands_intentional_withdrawals(tmp_path, monkeypatch, withdraw_all):
    _with_signing(monkeypatch)
    directory, plan, manifest = _update_manifest(tmp_path)
    store = FakeBucket()
    _seed_desktop_controls(store)
    monkeypatch.setattr(mirror, "bucket_client", lambda: (store, "b"))
    files = _served(directory, plan)
    files.update(_github_sums(directory, plan))
    channel_file = json.dumps(mirror.manifest_for(plan, BASE, REPO, "")).encode()
    for key in (mirror.LATEST_KEY, mirror.PRE_KEY):
        files[f"{BASE}/{key}"] = (200, "application/json", channel_file)
    fetcher = _policy_fixture_fetcher(store, files)
    monkeypatch.setattr(mirror, "fetch", fetcher)
    assert mirror.main(_manifests_args(tmp_path, plan, "v1.2.3", "--apply-policies")) == 0
    releases = [_release_metadata(plan)]
    identities = mirror.desktop_identities(manifest)
    for identity in identities if withdraw_all else identities[:1]:
        assert mirror.main(_desktop_policy_args(tmp_path, releases, "withdraw", identity)) == 0

    assert mirror.audit(
        BASE, REPO, "v1.2.3", plan["published_at"], datetime.now(timezone.utc), fetcher,
        manifests=True, policy_for=POLICY_FOR, releases=releases, apply_policies=True,
    ) == []


def test_desktop_owner_dispatch_and_manifests_share_the_serial_writer(workflow):
    for name in ("mirror", "refresh"):
        job = _job(workflow, name)
        assert "vars.RELEASE_DESKTOP_POLICY == 'on' && 'release-mirror-desktop-writer'" in job
        assert f"format('release-mirror-{name}-{{0}}', github.run_id)" in job
        assert "queue: max" in job
    assert "group: release-mirror-desktop-writer\n      queue: max" in _job(workflow, "desktop-policy")
    writer = _job(workflow, "desktop-policy")
    assert "github.ref == format('refs/heads/{0}', github.event.repository.default_branch)" in writer
    assert "github.actor == (vars.RELEASE_MIRROR_OPERATOR || github.repository_owner)" in writer
    assert "github.triggering_actor == (vars.RELEASE_MIRROR_OPERATOR || github.repository_owner)" in writer
    assert "github.event.schedule == '*/15 * * * *'" in writer
    assert "needs.desktop-policy.result == 'failure'" in _job(workflow, "desktop-policy-report")
    assert "--identity \"${DESKTOP_IDENTITY}\"" in _script(workflow, "Publish and verify the signed apply policy")


def test_off_state_skips_publication_and_withholds_the_lock_token(workflow):
    writer = " ".join(_job(workflow, "desktop-policy").split())
    assert "(github.event.schedule == '*/15 * * * *' && vars.RELEASE_DESKTOP_POLICY == 'on')" in writer
    assert (
        "inputs.desktop_action != 'auto' && (vars.RELEASE_DESKTOP_POLICY == 'on' || "
        "inputs.desktop_action == 'initialize-controls' || inputs.desktop_action == 'restore-controls')"
    ) in writer
    dispatch = " ".join(_job(workflow, "desktop-dispatch-check").split())
    assert (
        "(vars.RELEASE_DESKTOP_POLICY != 'on' && inputs.desktop_action != 'initialize-controls' && "
        "inputs.desktop_action != 'restore-controls')"
    ) in dispatch
    for job, step in (
        ("mirror", "Sign the update manifests"),
        ("refresh", "Re-sign the update manifests before they expire"),
    ):
        assert (
            "R2_DESKTOP_LOCK_READ_TOKEN: ${{ vars.RELEASE_DESKTOP_POLICY == 'on' && "
            "secrets.R2_DESKTOP_LOCK_READ_TOKEN || '' }}"
        ) in _step(_job(workflow, job), step)


@pytest.mark.parametrize("damage", ["missing", "corrupt", "rollback"])
def test_lost_or_rolled_back_controls_can_only_be_restored_from_protected_checkpoint(
    tmp_path, monkeypatch, capsys, damage,
):
    from servonaut.distribution.apply_policy import DesktopApplyPolicy

    _with_signing(monkeypatch)
    directory, plan, manifest = _update_manifest(tmp_path)
    bucket = FakeBucket()
    _seed_desktop_controls(bucket)
    monkeypatch.setattr(mirror, "bucket_client", lambda: (bucket, "b"))
    monkeypatch.setattr(mirror, "fetch", _policy_fixture_fetcher(bucket, _github_sums(directory, plan)))
    manifest_args = _manifests_args(tmp_path, plan, "v1.2.3", "--apply-policies")
    assert mirror.main(manifest_args) == 0
    control_key = mirror.DESKTOP_CONTROLS_KEY
    old_controls = dict(bucket.objects[control_key])
    old_manifest = dict(bucket.objects[STABLE_JSON])
    identity = mirror.desktop_identities(manifest)[0]
    releases = [_release_metadata(plan)]
    assert mirror.main(_desktop_policy_args(tmp_path, releases, "withdraw", identity)) == 0
    checkpoint = _stored_checkpoint_key(bucket, 2)
    with pytest.raises(ClientError, match="ObjectLockedByBucketPolicy"):
        bucket.delete_object(Bucket="b", Key=checkpoint)
    bucket.objects[STABLE_JSON] = old_manifest
    if damage == "missing":
        bucket.delete_object(Bucket="b", Key=control_key)
    elif damage == "corrupt":
        bucket.objects[control_key] = {**old_controls, "data": b"{"}
    else:
        bucket.objects[control_key] = old_controls

    untouched = dict(bucket.objects)
    assert mirror.main(manifest_args) == 1
    assert mirror.main(_desktop_policy_args(tmp_path, releases)) == 1
    assert mirror.main([
        "refresh", "--apply-policies", "--repo", REPO, "--github-releases", str(tmp_path / "desktop-releases.json"),
    ]) == 1
    assert bucket.objects == untouched
    assert "protected checkpoint" in capsys.readouterr().err

    assert mirror.main(_desktop_policy_args(tmp_path, releases, "restore-controls")) == 0
    assert bucket.objects[control_key]["data"] == bucket.objects[checkpoint]["data"]
    for manifest_key, _ in mirror.UPDATE_MANIFESTS.values():
        policy = DesktopApplyPolicy.from_json(bucket.objects[mirror.apply_key(manifest_key)]["data"])
        assert identity in policy.withdrawn
        assert identity not in policy.permitted
        assert identity not in mirror.desktop_identities(
            ReleaseManifest.from_json(bucket.objects[manifest_key]["data"]),
        )


def test_controls_signature_required_even_when_every_other_field_matches(
    tmp_path, monkeypatch,
):
    _with_signing(monkeypatch)
    _, plan, _ = _update_manifest(tmp_path)
    bucket = FakeBucket()
    _seed_desktop_controls(bucket)
    active = bucket.objects[mirror.DESKTOP_CONTROLS_KEY]
    forged = json.loads(active["data"])
    forged["signatures"][0]["signature"] = base64.b64encode(b"\x00" * 64).decode()
    active["data"] = json.dumps(forged).encode()
    # The signed backup remains authentic and has precisely the same payload.
    monkeypatch.setattr(mirror, "bucket_client", lambda: (bucket, "b"))
    assert mirror.main(_manifests_args(tmp_path, plan, "v1.2.3", "--apply-policies")) == 1
    assert STABLE_JSON not in bucket.objects


def test_previous_apply_policy_must_authenticate_before_renewal(tmp_path):
    _, _, manifest = _update_manifest(tmp_path)
    bucket = FakeBucket()
    key = mirror.apply_key(STABLE_JSON)
    interval = mirror.apply_intervals("", "")
    mirror.publish_apply_policy(bucket, "b", key, "stable", manifest, mirror.DesktopControls(),
                                SIGNER, NOW, interval, POLICY_FOR)
    stored = bucket.objects[key]
    data = json.loads(stored["data"])
    data["signatures"][0]["signature"] = base64.b64encode(b"\x00" * 64).decode()
    stored["data"] = json.dumps(data).encode()
    with pytest.raises(mirror.MirrorError, match="could not be authenticated"):
        mirror.publish_apply_policy(bucket, "b", key, "stable", manifest, mirror.DesktopControls(),
                                    SIGNER, NOW + timedelta(minutes=16), interval, POLICY_FOR)


def test_desktop_policy_dry_run_opens_no_signer_or_bucket(tmp_path, monkeypatch):
    monkeypatch.setattr(mirror, "bucket_client", _no_bucket)
    monkeypatch.setattr(mirror, "manifest_signer", _no_bucket)
    assert mirror.main(_desktop_policy_args(tmp_path, [], "pause") + ["--dry-run"]) == 0


@pytest.mark.parametrize("operation", ["manifests", "refresh", "initialize-controls"])
def test_missing_indefinite_retention_prevents_every_signed_write(tmp_path, monkeypatch, operation):
    _with_signing(monkeypatch)
    _, plan, _ = _update_manifest(tmp_path)
    bucket = FakeBucket()
    bucket.immutable_prefix = mirror.DESKTOP_CHECKPOINT_ROOT
    if operation != "initialize-controls":
        _seed_desktop_controls(bucket)
    before = dict(bucket.objects)
    bucket.puts.clear()
    monkeypatch.setattr(mirror, "bucket_client", lambda: (bucket, "b-example"))
    monkeypatch.setattr(mirror, "fetch", _policy_fixture_fetcher(bucket, {}))

    from types import SimpleNamespace

    def read_configuration():
        return json.dumps({
            "success": True,
            "result": {"rules": [{"enabled": True, "prefix": mirror.DESKTOP_CHECKPOINT_ROOT,
                                   "condition": {"type": "Age", "maxAgeSeconds": 604800}}]},
        }).encode()

    connection = SimpleNamespace(
        request=lambda *args, **kwargs: None,
        getresponse=lambda: SimpleNamespace(status=200, read=lambda _: read_configuration()),
        close=lambda: None,
    )
    monkeypatch.setattr(mirror.http.client, "HTTPSConnection", lambda *args, **kwargs: connection)
    monkeypatch.setenv("MIRROR_ENDPOINT", "https://" + "a" * 32 + ".r2.cloudflarestorage.com")
    monkeypatch.setenv("R2_DESKTOP_LOCK_READ_TOKEN", "fixture")
    original = _retention_check
    monkeypatch.setattr(mirror, "require_desktop_retention", original)
    if operation == "manifests":
        args = _manifests_args(tmp_path, plan, "v1.2.3", "--apply-policies")
    else:
        args = _desktop_policy_args(tmp_path, [], operation)
        if operation == "refresh":
            args = ["refresh", "--apply-policies", "--repo", REPO, "--github-releases", str(tmp_path / "desktop-releases.json")]
    assert mirror.main(args) == 1
    assert not bucket.puts
    assert bucket.objects == before


_retention_check = mirror.require_desktop_retention


def test_owner_bootstrap_requires_data_plane_lock_and_keeps_one_checkpoint_per_change(tmp_path, monkeypatch):
    _with_signing(monkeypatch)
    bucket = FakeBucket()
    monkeypatch.setattr(mirror, "bucket_client", lambda: (bucket, "b"))
    monkeypatch.setattr(mirror, "fetch", _policy_fixture_fetcher(bucket, {}))
    setup = _desktop_policy_args(tmp_path, [], "initialize-controls")
    assert mirror.main(setup) == 1
    first = _stored_checkpoint_key(bucket, 1)
    assert mirror.DESKTOP_CONTROLS_KEY not in bucket.objects
    assert set(bucket.objects) == {first}

    restore_while_off = _desktop_policy_args(tmp_path, [], "restore-controls", enabled=False)
    assert mirror.main(restore_while_off) == 1
    assert set(bucket.objects) == {first}
    bucket.immutable_prefix = mirror.DESKTOP_CHECKPOINT_ROOT
    assert mirror.main(restore_while_off) == 0
    assert set(bucket.objects) == {first, mirror.DESKTOP_CONTROLS_KEY}
    assert mirror.main(setup) == 1
    assert mirror.main(_desktop_policy_args(tmp_path, [], "pause")) == 0
    assert mirror.main(_desktop_policy_args(tmp_path, [], "refresh")) == 0
    assert mirror.main(_desktop_policy_args(tmp_path, [], "pause")) == 0
    assert [key for key in sorted(bucket.objects) if key.startswith(mirror.DESKTOP_CHECKPOINT_ROOT)] == [
        first, _stored_checkpoint_key(bucket, 2),
    ]


@pytest.mark.parametrize("mode", ["withdrawn", "missing-permission"])
def test_desktop_audit_checks_policy_against_the_published_manifest(tmp_path, mode):
    from servonaut.distribution.apply_policy import DesktopApplyPolicy

    directory, plan, manifest = _update_manifest(tmp_path)
    bucket = FakeBucket()
    manifest = ReleaseManifest.from_json(mirror.published_manifest(manifest, "stable", NOW, POLICY_FOR))
    identities = mirror.desktop_identities(manifest)
    now = NOW
    policy = DesktopApplyPolicy(
        ReleaseChannel.STABLE, 4, now.isoformat(), (now + timedelta(minutes=45)).isoformat(),
        mode == "withdrawn", () if mode == "withdrawn" else identities[1:],
        identities[:1] if mode == "withdrawn" else (),
    )
    files = _github_sums(directory, plan)
    files[f"{BASE}/{STABLE_JSON}"] = (200, "application/json", _body(manifest))
    problems = mirror.update_manifest_problems(
        BASE, REPO, STABLE_JSON, "stable", (mirror.LATEST_KEY, None), now,
        mirror.DEFAULT_REFRESH_DAYS, _policy_fixture_fetcher(bucket, files), policy_for=POLICY_FOR,
        desktop_policy=policy,
    )
    if mode == "withdrawn":
        assert any("withdrawn" in problem for problem in problems)
    else:
        assert any("does not match the manifest" in problem for problem in problems)


@pytest.mark.parametrize("remaining,stale", [(35, "false"), (24, "true"), (-2, "true")])
def test_freshness_observes_threshold_outside_the_writer_schedule(tmp_path, monkeypatch, remaining, stale):
    from servonaut.distribution.apply_policy import DesktopApplyPolicy, sign_apply_policy

    _with_signing(monkeypatch)
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "github-output"))
    bucket = FakeBucket()
    now = datetime.now(timezone.utc)
    expires = now + timedelta(minutes=remaining)
    for key, channel in mirror.UPDATE_MANIFESTS.values():
        policy = sign_apply_policy(DesktopApplyPolicy(
            ReleaseChannel(channel), 1, (expires - timedelta(minutes=60)).isoformat(),
            expires.isoformat(), True, (),
        ), *SIGNER)
        bucket.put_object(Bucket="b", Key=mirror.apply_key(key), Body=json.dumps(policy.to_dict()).encode(),
                          ContentType=mirror.JSON_TYPE, CacheControl=mirror.UNCACHED)
    monkeypatch.setattr(mirror, "fetch", _policy_fixture_fetcher(bucket, {}))
    assert mirror.main(["desktop-freshness", "--base", BASE, "--alert-minutes", "25"]) == 0
    assert (tmp_path / "github-output").read_text() == f"stale={stale}\n"


@pytest.mark.parametrize("remaining_hours,stale", [(25, "false"), (23, "true")])
def test_freshness_alerts_by_default_when_less_than_a_day_remains(tmp_path, monkeypatch, remaining_hours, stale):
    from servonaut.distribution.apply_policy import DesktopApplyPolicy, sign_apply_policy

    _with_signing(monkeypatch)
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "github-output"))
    bucket = FakeBucket()
    now = datetime.now(timezone.utc)
    expires = now + timedelta(hours=remaining_hours)
    for key, channel in mirror.UPDATE_MANIFESTS.values():
        policy = sign_apply_policy(DesktopApplyPolicy(
            ReleaseChannel(channel), 1, (expires - timedelta(days=3)).isoformat(),
            expires.isoformat(), True, (),
        ), *SIGNER)
        bucket.put_object(Bucket="b", Key=mirror.apply_key(key), Body=json.dumps(policy.to_dict()).encode(),
                          ContentType=mirror.JSON_TYPE, CacheControl=mirror.UNCACHED)
    monkeypatch.setattr(mirror, "fetch", _policy_fixture_fetcher(bucket, {}))
    assert mirror.main(["desktop-freshness", "--base", BASE]) == 0
    assert (tmp_path / "github-output").read_text() == f"stale={stale}\n"


def test_desktop_policy_workflow_rejects_silent_skips_and_limits_permissions(workflow):
    assert "    - cron: \"*/15 * * * *\"" in workflow
    assert "inputs.desktop_action != 'auto' && 'desktop-owner'" in workflow
    assert _granted(_job(workflow, "desktop-policy")) == [("contents", "read")]
    assert _granted(_job(workflow, "desktop-policy-report")) == [("contents", "read"), ("issues", "write")]
    assert _granted(_job(workflow, "desktop-policy-freshness")) == [("contents", "read")]
    writer = _job(workflow, "desktop-policy")
    assert "vars.RELEASE_MIRROR == 'on'" in writer
    assert 'if [ "${DESKTOP_DRY_RUN}" = "true" ]; then flags+=(--dry-run); fi' in writer
    assert "Mask the bucket's address" in writer
    assert writer.count("R2_DESKTOP_LOCK_READ_TOKEN:") == 1
    assert not re.search(r"secrets\.", _job(workflow, "desktop-policy-report"))
    guard = _job(workflow, "desktop-dispatch-check")
    assert "vars.RELEASE_MIRROR != 'on'" in guard
    assert "github.actor !=" in guard and "github.triggering_actor !=" in guard
    assert "exit 1" in guard
    assert "7,37 * * * *" in _job(workflow, "desktop-policy-freshness")
    for name in ("Sign the update manifests", "Re-sign the update manifests before they expire"):
        assert 'if [ "${DESKTOP_POLICY}" = "on" ]; then policy_flag=(--apply-policies); fi' in _script(workflow, name)
    assert "python3 .github/scripts/apt-report-alerts.py" in _job(workflow, "desktop-policy-report")


def test_recovery_uses_checkpoint_when_control_commit_was_interrupted(tmp_path, monkeypatch):
    _with_signing(monkeypatch)
    bucket = FakeBucket()
    _seed_desktop_controls(bucket)
    monkeypatch.setattr(mirror, "bucket_client", lambda: (bucket, "b"))
    monkeypatch.setattr(mirror, "fetch", _policy_fixture_fetcher(bucket, {}))

    original = bucket.put_object

    def lose_primary(**kwargs):
        if kwargs["Key"] == mirror.DESKTOP_CONTROLS_KEY:
            raise _error(412, "PreconditionFailed")
        return original(**kwargs)

    with monkeypatch.context() as interrupted:
        interrupted.setattr(bucket, "put_object", lose_primary)
        assert mirror.main(_desktop_policy_args(tmp_path, [], "pause")) == 1
    assert _stored_checkpoint_key(bucket, 2) in bucket.objects
    assert mirror.main(_desktop_policy_args(tmp_path, [], "refresh")) == 1
    assert mirror.main(_desktop_policy_args(tmp_path, [], "restore-controls")) == 0
    controls, _ = mirror.read_desktop_controls(bucket, "b", "")
    assert controls.sequence == 2 and controls.paused


def test_desktop_public_readback_must_match_the_just_signed_policy(tmp_path, monkeypatch):
    from servonaut.distribution.apply_policy import DesktopApplyPolicy

    _with_signing(monkeypatch)
    bucket = FakeBucket()
    _seed_desktop_controls(bucket)
    monkeypatch.setattr(mirror, "bucket_client", lambda: (bucket, "b"))
    monkeypatch.setattr(mirror, "fetch", _policy_fixture_fetcher(bucket, {}))
    assert mirror.main(_desktop_policy_args(tmp_path, [], "refresh")) == 0
    before = {
        channel: DesktopApplyPolicy.from_json(bucket.objects[mirror.apply_key(key)]["data"])
        for key, channel in mirror.UPDATE_MANIFESTS.values()
    }
    monkeypatch.setattr(mirror, "public_apply_policy", lambda url, channel, *args: before[channel])
    assert mirror.main(_desktop_policy_args(tmp_path, [], "pause")) == 1


def test_owner_policy_change_without_signer_fails_visibly(tmp_path, monkeypatch):
    _without_signing(monkeypatch)
    monkeypatch.setattr(mirror, "bucket_client", _no_bucket)
    assert mirror.main(_desktop_policy_args(tmp_path, [], "pause")) == 1


def test_refresh_does_not_resign_a_replayed_manifest_with_a_withdrawn_artifact(
    tmp_path, monkeypatch,
):
    _with_signing(monkeypatch)
    directory, plan, manifest = _update_manifest(tmp_path)
    bucket = FakeBucket()
    _seed_desktop_controls(bucket)
    monkeypatch.setattr(mirror, "bucket_client", lambda: (bucket, "b"))
    monkeypatch.setattr(mirror, "fetch", _policy_fixture_fetcher(bucket, _github_sums(directory, plan)))
    assert mirror.main(_manifests_args(tmp_path, plan, "v1.2.3", "--apply-policies")) == 0
    raw = dict(bucket.objects[STABLE_JSON])
    # The older signature is still authentic but expired, so normal refresh
    # would otherwise verify the release checksums and re-sign this manifest.
    raw["data"] = _body(manifest)
    identity = mirror.desktop_identities(manifest)[0]
    assert mirror.main(_desktop_policy_args(tmp_path, [_release_metadata(plan)], "withdraw", identity)) == 0
    bucket.objects[STABLE_JSON] = raw
    assert mirror.main([
        "refresh", "--apply-policies", "--repo", REPO, "--github-releases", str(tmp_path / "desktop-releases.json"),
    ]) == 1
    assert bucket.objects[STABLE_JSON] == raw


def _load_alert_reporter(monkeypatch):
    spec = importlib.util.spec_from_file_location("release_alerts", SCRIPT.with_name("apt-report-alerts.py"))
    reporter = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, reporter)
    spec.loader.exec_module(reporter)
    return reporter


def test_desktop_alerts_preserve_per_kind_transitions(monkeypatch):
    reporter = _load_alert_reporter(monkeypatch)
    active = reporter.observed_desktop({
        "DESKTOP_PUBLISH_RESULT": "failure", "DESKTOP_CONTROLS_UNAVAILABLE": "true",
        "DESKTOP_AUDIT_RESULT": "success", "DESKTOP_POLICY_STALE": "true",
    })
    assert active == {
        "desktop-publish": True, "desktop-controls": True, "desktop-audit": False, "desktop-stale": True,
    }
    cleared = reporter.observed_desktop({
        "DESKTOP_PUBLISH_RESULT": "success", "DESKTOP_AUDIT_RESULT": "success", "DESKTOP_POLICY_STALE": "false",
    })
    assert cleared == dict.fromkeys(active, False)
    previous = reporter.IssueState(1, True, True, NOW)
    reminder = timedelta(hours=24)
    assert reporter.decision(previous, True, NOW + timedelta(hours=23), reminder) == ""
    assert reporter.decision(previous, True, NOW + reminder, reminder) == "comment"
    assert reporter.decision(previous, False, NOW, reminder) == "comment"
    assert reporter.marker("desktop-stale", False) == "<!-- desktop-policy:desktop-stale:clear -->"
    assert reporter.observed_desktop({}) == {}


def test_bucket_lock_rule_must_be_enabled_indefinite_and_on_the_exact_log():
    root = mirror.DESKTOP_CHECKPOINT_ROOT
    rule = {"enabled": True, "prefix": root, "condition": {"type": "Indefinite"}}

    def matches(record, prefix=""):
        return mirror._matching_desktop_retention({"success": True, "result": {"rules": [record]}}, prefix)

    assert matches(rule)
    assert matches({**rule, "prefix": f"_fixture/{root}"}, "_fixture/")
    assert not matches(rule, "_fixture/")
    assert not matches({**rule, "enabled": False})
    assert not matches({**rule, "condition": {"type": "Date", "date": "2027-01-01T00:00:00Z"}})
    assert not matches({**rule, "prefix": root + "one-file.json"})


def test_default_policy_lasts_three_days_and_renews_once_a_day_old(tmp_path):
    from servonaut.distribution.apply_policy import MAX_POLICY_VALIDITY

    _, _, manifest = _update_manifest(tmp_path)
    bucket = FakeBucket()
    key = mirror.apply_key(STABLE_JSON)
    intervals = mirror.apply_intervals("", "")
    assert intervals == (timedelta(days=3), timedelta(days=1))
    # The publisher can never sign a lifetime the clients reject.
    assert timedelta(minutes=mirror.MAX_APPLY_VALIDITY_MINUTES) == MAX_POLICY_VALIDITY

    def publish(now):
        return mirror.publish_apply_policy(bucket, "b", key, "stable", manifest, mirror.DesktopControls(),
                                           SIGNER, now, intervals, POLICY_FOR)

    publish(NOW)
    assert "not due" in publish(NOW + timedelta(hours=23))
    assert "valid until" in publish(NOW + timedelta(days=1))


def test_a_fresh_policy_is_backdated_with_a_strict_lifetime(tmp_path):
    from servonaut.distribution.apply_policy import DesktopApplyPolicy

    _, _, manifest = _update_manifest(tmp_path)
    bucket = FakeBucket()
    key = mirror.apply_key(STABLE_JSON)
    interval = mirror.apply_intervals("", "")
    mirror.publish_apply_policy(bucket, "b", key, "stable", manifest, mirror.DesktopControls(),
                                SIGNER, NOW, interval, POLICY_FOR)
    policy = DesktopApplyPolicy.from_json(bucket.objects[key]["data"])
    assert NOW - timedelta(minutes=1) <= parse_timestamp(policy.issued_at) < NOW
    assert parse_timestamp(policy.expires_at) - parse_timestamp(policy.issued_at) == timedelta(days=3)
    assert mirror.apply_intervals("10080", "")[0] == timedelta(days=7)
    with pytest.raises(mirror.MirrorError, match="at most seven days"):
        mirror.apply_intervals("10081", "")


def test_desktop_rollout_default_preserves_ordinary_signed_manifest_writes(tmp_path, monkeypatch):
    _with_signing(monkeypatch)
    directory, plan, old = _update_manifest(tmp_path)
    bucket = FakeBucket()
    _seed_desktop_controls(bucket)
    identity = mirror.desktop_identities(old)[0]
    mirror.publish_desktop_controls(bucket, "b", "", "withdraw", identity, SIGNER, NOW)
    before = dict(bucket.objects)
    get_object = bucket.get_object

    def only_ordinary_reads(**kwargs):
        key = kwargs["Key"]
        assert key in (STABLE_JSON, PREVIEW_JSON)
        return get_object(**kwargs)

    monkeypatch.setattr(bucket, "get_object", only_ordinary_reads)
    monkeypatch.setattr(bucket, "list_objects_v2", _no_bucket)
    monkeypatch.setattr(mirror, "bucket_client", lambda: (bucket, "b"))
    monkeypatch.setattr(mirror, "require_desktop_retention", _no_bucket)
    monkeypatch.setattr(mirror, "fetch", _policy_fixture_fetcher(bucket, _github_sums(directory, plan)))
    assert mirror.main(_manifests_args(tmp_path, plan)) == 0
    assert set(bucket.objects) == set(before) | {STABLE_JSON, PREVIEW_JSON}
    assert all(bucket.objects[key] == obj for key, obj in before.items())
    for key, channel in mirror.UPDATE_MANIFESTS.values():
        current = ReleaseManifest.from_json(bucket.objects[key]["data"])
        verify_manifest(current, POLICY_FOR(channel))
        assert set(mirror.desktop_identities(current)) == set(mirror.desktop_identities(old))
        bucket.objects[key] = {**bucket.objects[key], "data": _body(old)}
    release_list = tmp_path / "git-releases.json"
    release_list.write_text(json.dumps([_release_metadata(plan)]))
    assert mirror.main(["refresh", "--repo", REPO, "--github-releases", str(release_list)]) == 0
    for key, channel in mirror.UPDATE_MANIFESTS.values():
        current = ReleaseManifest.from_json(bucket.objects[key]["data"])
        verify_manifest(current, POLICY_FOR(channel))
        assert identity in mirror.desktop_identities(current)
        assert mirror.apply_key(key) not in bucket.objects


def test_policy_activation_requires_explicit_bootstrap_before_publishing(tmp_path, monkeypatch):
    _with_signing(monkeypatch)
    directory, plan, _ = _update_manifest(tmp_path)
    bucket = FakeBucket()
    bucket.immutable_prefix = mirror.DESKTOP_CHECKPOINT_ROOT
    monkeypatch.setattr(mirror, "bucket_client", lambda: (bucket, "b"))
    monkeypatch.setattr(mirror, "fetch", _policy_fixture_fetcher(bucket, _github_sums(directory, plan)))
    releases = [_release_metadata(plan)]
    ordinary = _manifests_args(tmp_path, plan)
    assert mirror.main(ordinary) == 0
    ordinary_only = dict(bucket.objects)
    assert mirror.main([*ordinary, "--apply-policies"]) == 1
    assert mirror.main(_desktop_policy_args(tmp_path, releases)) == 1
    assert bucket.objects == ordinary_only

    assert mirror.main(_desktop_policy_args(tmp_path, releases, "initialize-controls", enabled=False)) == 0
    initialized = dict(bucket.objects)
    for action in ("refresh", "pause"):
        assert mirror.main(_desktop_policy_args(tmp_path, releases, action, enabled=False)) == 1
    assert bucket.objects == initialized
    assert all(mirror.apply_key(key) not in bucket.objects for key, _ in mirror.UPDATE_MANIFESTS.values())
    for key, obj in ordinary_only.items():
        assert bucket.objects[key] == obj
    assert mirror.main([*ordinary, "--apply-policies"]) == 0
    assert all(mirror.apply_key(key) in bucket.objects for key, _ in mirror.UPDATE_MANIFESTS.values())


@pytest.mark.parametrize("bad_entry", ["near", "far", "wrong-signed-sequence"])
def test_invalid_locked_checkpoint_is_ignored_and_alerted_through_recovery(
    tmp_path, monkeypatch, capsys, bad_entry,
):
    _with_signing(monkeypatch)
    bucket = FakeBucket()
    _seed_desktop_controls(bucket)
    monkeypatch.setattr(mirror, "bucket_client", lambda: (bucket, "b"))
    monkeypatch.setattr(mirror, "fetch", _policy_fixture_fetcher(bucket, {}))
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "job.outputs"))
    if bad_entry == "wrong-signed-sequence":
        body = bucket.objects[_stored_checkpoint_key(bucket, 1)]["data"]
    else:
        body = b'{"unsigned":true}\n'
    forged_key = mirror.desktop_checkpoint_key("", 2 if bad_entry == "near" else 9000, body)
    bucket.put_object(Bucket="b", Key=forged_key, Body=body, ContentType=mirror.JSON_TYPE, CacheControl=mirror.UNCACHED)
    assert mirror.main(_desktop_policy_args(tmp_path, [])) == 0
    assert mirror.main(_desktop_policy_args(tmp_path, [], "pause")) == 0
    bucket.delete_object(Bucket="b", Key=mirror.DESKTOP_CONTROLS_KEY)
    assert mirror.main(_desktop_policy_args(tmp_path, [], "restore-controls")) == 0
    assert mirror.read_desktop_controls(bucket, "b", "")[0] == mirror.DesktopControls(paused=True, sequence=2)
    assert bucket.objects[forged_key]["data"] == body
    assert "checkpoint-invalid=true" in (tmp_path / "job.outputs").read_text()
    assert "Ignored an invalid desktop controls checkpoint" in capsys.readouterr().err


@pytest.mark.parametrize("damage", ["different-signed-payload", "missing", "rule-removed"])
def test_live_control_requires_matching_locked_checkpoint(monkeypatch, damage):
    _with_signing(monkeypatch)
    bucket = FakeBucket()
    _seed_desktop_controls(bucket)
    if damage == "different-signed-payload":
        conflicting = mirror._encode_desktop_controls(mirror.DesktopControls(paused=True), SIGNER, NOW)
        bucket.objects[mirror.DESKTOP_CONTROLS_KEY]["data"] = conflicting
        message = "disagree with the protected checkpoint"
    elif damage == "missing":
        bucket.objects.pop(_stored_checkpoint_key(bucket, 1))
        message = "checkpoint is missing"
    else:
        bucket.immutable_prefix = None
        message = "indefinite R2 Bucket Lock rule"
    with pytest.raises(mirror.DesktopControlsError, match=message):
        mirror.read_desktop_controls(bucket, "b", "")


@pytest.mark.parametrize("when", ["first-read", "after-signing"])
def test_live_controls_are_rechecked_before_policy_publication(tmp_path, monkeypatch, when):
    from servonaut.distribution import apply_policy

    _with_signing(monkeypatch)
    bucket = FakeBucket()
    _seed_desktop_controls(bucket)
    monkeypatch.setattr(mirror, "bucket_client", lambda: (bucket, "b"))
    monkeypatch.setattr(mirror, "fetch", _policy_fixture_fetcher(bucket, {}))
    original_get = bucket.get_object
    raced = False

    def change_controls():
        nonlocal raced
        if not raced:
            raced = True
            mirror.publish_desktop_controls(bucket, "b", "", "pause", None, SIGNER, NOW)

    def read_policy(**kwargs):
        if kwargs["Key"] == mirror.apply_key(STABLE_JSON):
            change_controls()
        return original_get(**kwargs)

    def sign_policy(*args, **kwargs):
        signed = real_sign(*args, **kwargs)
        change_controls()
        return signed

    if when == "first-read":
        monkeypatch.setattr(bucket, "get_object", read_policy)
    else:
        real_sign = apply_policy.sign_apply_policy
        monkeypatch.setattr(apply_policy, "sign_apply_policy", sign_policy)
    assert mirror.main(_desktop_policy_args(tmp_path, [])) == 1
    assert raced
    assert mirror.apply_key(STABLE_JSON) not in bucket.objects


@pytest.mark.parametrize("reason", ["missing-token", "http-error"])
def test_retention_requires_configured_readonly_token_and_http_success(monkeypatch, reason):
    from types import SimpleNamespace

    monkeypatch.setenv("MIRROR_ENDPOINT", "https://" + "a" * 32 + ".r2.cloudflarestorage.com")
    if reason == "missing-token":
        monkeypatch.delenv("R2_DESKTOP_LOCK_READ_TOKEN", raising=False)
        monkeypatch.setattr(mirror.http.client, "HTTPSConnection", _no_bucket)
        with pytest.raises(mirror.DesktopControlsError, match="Configure the read-only"):
            mirror.require_desktop_retention("fixture-bucket", "")
    else:
        monkeypatch.setenv("R2_DESKTOP_LOCK_READ_TOKEN", "fixture")
        response = SimpleNamespace(status=403, read=lambda _: json.dumps({
            "success": True,
            "result": {"rules": [{"enabled": True, "prefix": mirror.DESKTOP_CHECKPOINT_ROOT,
                                   "condition": {"type": "Indefinite"}}]},
        }).encode())
        connection = SimpleNamespace(request=lambda *args, **kwargs: None, getresponse=lambda: response, close=lambda: None)
        monkeypatch.setattr(mirror.http.client, "HTTPSConnection", lambda *args, **kwargs: connection)
        with pytest.raises(mirror.DesktopControlsError, match="HTTP 403"):
            mirror.require_desktop_retention("fixture-bucket", "")


@pytest.mark.parametrize("existing", ["controls", "public-policy", "protected-log"])
def test_initialize_controls_refuses_each_form_of_preserved_state(tmp_path, monkeypatch, existing):
    _with_signing(monkeypatch)
    bucket = FakeBucket()
    _seed_desktop_controls(bucket)
    if existing == "controls":
        bucket.objects.pop(_stored_checkpoint_key(bucket, 1))
    else:
        primary = dict(bucket.objects.pop(mirror.DESKTOP_CONTROLS_KEY))
        if existing == "public-policy":
            bucket.objects.pop(_stored_checkpoint_key(bucket, 1))
            bucket.objects[mirror.apply_key(STABLE_JSON)] = primary
    before = dict(bucket.objects)
    monkeypatch.setattr(mirror, "bucket_client", lambda: (bucket, "b"))
    assert mirror.main(_desktop_policy_args(tmp_path, [], "initialize-controls", enabled=False)) == 1
    assert bucket.objects == before


def test_checkpoint_append_is_conditional_even_with_bucket_lock(monkeypatch):
    _with_signing(monkeypatch)
    bucket = FakeBucket()
    _seed_desktop_controls(bucket)
    key = _stored_checkpoint_key(bucket, 1)
    writes = [put for put in bucket.puts if put["Key"] == key]
    assert len(writes) == 2
    assert all(put["IfNoneMatch"] == "*" and not put["IfMatch"] for put in writes)
    first = dict(bucket.objects[key])
    with pytest.raises(mirror.DesktopControlsError, match="already exists"):
        mirror._write_desktop_checkpoint(bucket, "b", "", mirror.DesktopControls(), None, SIGNER, NOW)
    assert bucket.objects[key] == first


def test_mirror_only_withdrawal_requires_bytes_to_match_claimed_digest(tmp_path, monkeypatch):
    _with_signing(monkeypatch)
    directory, plan, manifest = _update_manifest(tmp_path)
    match = manifest.artifacts[0]
    identity = mirror.desktop_identities(manifest)[0]
    bucket = FakeBucket()
    _seed_desktop_controls(bucket)
    key = f"{plan['tag']}/{match.filename}"
    body = (directory / match.filename).read_bytes()
    bucket.put_object(Bucket="b", Key=key, Body=b"x" * len(body), ContentType="application/octet-stream",
                      CacheControl=mirror.IMMUTABLE, Metadata={"sha256": identity.sha256})
    monkeypatch.setattr(mirror, "bucket_client", lambda: (bucket, "b"))
    monkeypatch.setattr(mirror, "fetch", _policy_fixture_fetcher(bucket, {}))
    request = _desktop_policy_args(tmp_path, [], "withdraw", identity)
    before = dict(bucket.objects)
    assert mirror.main(request) == 1
    assert bucket.objects == before
    bucket.objects[key]["data"] = body
    assert mirror.main(request) == 0
    assert mirror.read_desktop_controls(bucket, "b", "")[0].withdrawn == {identity}


def test_desktop_alert_output_wiring_and_secret_boundaries(workflow):
    reporter = _job(workflow, "desktop-policy-report")
    assert "      !cancelled() && github.repository" in reporter
    assert "needs.desktop-policy.result == 'success'" in reporter
    assert "needs.desktop-policy-freshness.result == 'success'" in reporter
    assert "DESKTOP_POLICY_STALE: ${{ needs.desktop-policy-freshness.outputs.stale }}" in reporter
    assert "DESKTOP_CHECKPOINT_INVALID: ${{ needs.desktop-policy.outputs.checkpoint-invalid }}" in reporter
    assert "DESKTOP_ALERT_REMINDER_HOURS: ${{ vars.RELEASE_DESKTOP_ALERT_REMINDER_HOURS || '24' }}" in reporter
    freshness = _job(workflow, "desktop-policy-freshness")
    assert "vars.RELEASE_DESKTOP_POLICY == 'on'" in freshness
    assert '    - cron: "7,37 * * * *"' in workflow
    assert "stale: ${{ steps.freshness.outputs.stale }}" in freshness
    assert "secrets." not in freshness and "R2_DESKTOP_LOCK_READ_TOKEN" not in freshness
    mask = _step(_job(workflow, "desktop-policy"), "Mask the bucket's address")
    assert "if: inputs.dry_run != true" in mask
    assert 'echo "::add-mask::${host}"' in mask
    assert 'echo "::add-mask::${host%%.*}"' in mask


def test_desktop_alert_reminder_is_configurable_and_invalid_checkpoint_stays_visible(monkeypatch):
    reporter = _load_alert_reporter(monkeypatch)
    assert reporter.observed_desktop({
        "DESKTOP_PUBLISH_RESULT": "success", "DESKTOP_CHECKPOINT_INVALID": "true",
    }) == {"desktop-publish": False, "desktop-controls": True}
    monkeypatch.setenv("RELEASE_ALERT_PROFILE", "desktop")
    monkeypatch.setenv("GH_REPO", REPO)
    monkeypatch.setenv("APT_TIMEOUT", "12")
    monkeypatch.setenv("DESKTOP_ALERT_REMINDER_HOURS", "6")
    monkeypatch.setattr(reporter, "observed_desktop", lambda _: {})
    calls = []
    monkeypatch.setattr(reporter, "GitHub", lambda *args, **kwargs: calls.append((args, kwargs)))
    assert reporter.main() == 0
    assert calls == [((REPO, 12.0, timedelta(hours=6)), {"label": "desktop-update-alert"})]
