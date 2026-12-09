"""The weekly voice model pin check, against a local fake download server."""

from __future__ import annotations

import hashlib
import io
from pathlib import Path

from scripts.desktop_shell.voice_model_pins import check_specs, tree_size
from servonaut.services.voice_models import VoiceModelAsset, VoiceModelSpec

_URL = "https://models.example.test/voice/model.bin"
_PAYLOAD = b"voice-model-bytes" * 100


class _Response(io.BytesIO):
    status = 200

    def __init__(self, body: bytes) -> None:
        super().__init__(body)
        self.headers = {"Content-Length": str(len(body))}

    def __enter__(self) -> "_Response":
        return self


class _Opener:
    """Serves one body for every request, like a CDN that swapped the file."""

    def __init__(self, body: bytes) -> None:
        self._body = body
        self.requested: list[str] = []

    def open(self, request, timeout=None) -> _Response:
        self.requested.append(request.full_url)
        return _Response(self._body)


def _spec(*, model_id: str = "fake-model", disk: int | None = None) -> VoiceModelSpec:
    asset = VoiceModelAsset(
        filename="model.bin",
        url=_URL,
        expected_size=len(_PAYLOAD),
        expected_sha256=hashlib.sha256(_PAYLOAD).hexdigest(),
    )
    return VoiceModelSpec(
        model_id=model_id,
        display_name="Fake",
        description="Fake model",
        engine="tts",
        assets=(asset,),
        required_files=("model.bin",),
        model_dir=lambda root: root / model_id,
        total_disk_bytes=len(_PAYLOAD) if disk is None else disk,
    )


def test_a_model_that_matches_its_pins_passes_and_is_deleted(tmp_path: Path) -> None:
    opener = _Opener(_PAYLOAD)

    assert check_specs([_spec()], tmp_path, opener) == []
    assert opener.requested == [_URL]
    assert list(tmp_path.iterdir()) == []


def test_a_swapped_file_of_another_size_fails_with_both_sizes(tmp_path: Path) -> None:
    (failure,) = check_specs([_spec()], tmp_path, _Opener(_PAYLOAD + b"x"))

    assert failure.model_id == "fake-model"
    assert _URL in failure.render()
    assert f"expected {len(_PAYLOAD)} in total" in failure.reason
    assert str(len(_PAYLOAD) + 1) in failure.reason


def test_a_swapped_file_of_the_same_size_fails_with_both_digests(tmp_path: Path) -> None:
    swapped = bytes(reversed(_PAYLOAD))
    (failure,) = check_specs([_spec()], tmp_path, _Opener(swapped))

    assert "hash mismatch" in failure.reason
    assert hashlib.sha256(_PAYLOAD).hexdigest() in failure.reason
    assert hashlib.sha256(swapped).hexdigest() in failure.reason
    assert list(tmp_path.iterdir()) == []


def test_a_stale_disk_size_pin_fails(tmp_path: Path) -> None:
    (failure,) = check_specs([_spec(disk=1)], tmp_path, _Opener(_PAYLOAD))

    assert f"{len(_PAYLOAD)} bytes on disk" in failure.reason
    assert "pins 1" in failure.reason


def test_every_model_is_checked_and_every_failure_reported(tmp_path: Path) -> None:
    specs = [_spec(model_id="b-model", disk=1), _spec(model_id="a-model"), _spec(model_id="c-model", disk=2)]

    failures = check_specs(specs, tmp_path, _Opener(_PAYLOAD))

    assert [failure.model_id for failure in failures] == ["b-model", "c-model"]


def test_tree_size_sums_regular_files(tmp_path: Path) -> None:
    (tmp_path / "sub").mkdir()
    (tmp_path / "a").write_bytes(b"12")
    (tmp_path / "sub" / "b").write_bytes(b"345")

    assert tree_size(tmp_path) == 5
