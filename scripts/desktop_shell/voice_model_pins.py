"""Check that every pinned voice model still downloads exactly as reviewed.

Upstream can replace a release asset or a repository file under a URL the app
pins. This installs every model the app can install, through the app's own
downloader, so the pinned size, the pinned SHA-256, the HTTPS-only redirect
policy, archive extraction and the required files are all checked the way a
user's download checks them. Each model is deleted before the next one starts
to keep disk use low.

Run it from the repository root with network access:

    python -m scripts.desktop_shell.voice_model_pins
"""

from __future__ import annotations

import argparse
import shutil
import sys
import tempfile
import urllib.request
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path

_STAGING_PREFIX = ".pin-check-"


@dataclass(frozen=True)
class PinFailure:
    """One model that no longer matches its pins."""

    model_id: str
    assets: tuple[str, ...]
    reason: str

    def render(self) -> str:
        """Return a one-line description naming the model and its assets."""
        return f"{self.model_id} [{', '.join(self.assets)}]: {self.reason}"


def tree_size(root: Path) -> int:
    """Return the summed size in bytes of every regular file below *root*."""
    return sum(path.stat().st_size for path in root.rglob("*") if path.is_file())


def check_spec(spec, downloader, work_parent: Path) -> PinFailure | None:
    """Install *spec* into a fresh directory and compare it with its pins.

    The directory is removed before returning, whatever the outcome.
    """
    from servonaut.services.voice_models import VoiceModelError

    assets = tuple(f"{asset.filename} <- {asset.url}" for asset in spec.assets)
    root = Path(tempfile.mkdtemp(prefix="voice-pins-", dir=work_parent))
    try:
        try:
            model_dir = downloader.install(spec, root, staging_prefix=_STAGING_PREFIX)
        except (VoiceModelError, OSError) as error:
            return PinFailure(spec.model_id, assets, f"{type(error).__name__}: {error}")
        measured = tree_size(model_dir)
        if measured != spec.total_disk_bytes:
            return PinFailure(
                spec.model_id,
                assets,
                f"extracted tree is {measured} bytes on disk; "
                f"total_disk_bytes pins {spec.total_disk_bytes}",
            )
        return None
    finally:
        shutil.rmtree(root, ignore_errors=True)


def check_specs(
    specs: Iterable, work_parent: Path, opener: urllib.request.OpenerDirector | None = None
) -> list[PinFailure]:
    """Check every spec, in model id order; return the failures."""
    from servonaut.services.voice_models import VoiceModelDownloader

    downloader = VoiceModelDownloader(opener=opener)
    failures = []
    for spec in sorted(specs, key=lambda item: item.model_id):
        print(f"checking {spec.model_id} ({spec.total_download_bytes} bytes)", flush=True)
        failure = check_spec(spec, downloader, work_parent)
        if failure is not None:
            print(f"FAILED {failure.render()}", file=sys.stderr, flush=True)
            failures.append(failure)
    return failures


def main(argv: Sequence[str] | None = None) -> int:
    """Check every model in the app's registry against its pins."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--work-dir", type=Path, help="parent for the temporary downloads")
    args = parser.parse_args(argv)
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
    from servonaut.services.voice_models import MODEL_REGISTRY

    with tempfile.TemporaryDirectory(prefix="voice-model-pins-", dir=args.work_dir) as parent:
        failures = check_specs(MODEL_REGISTRY.values(), Path(parent))
    if failures:
        print(f"{len(failures)} pinned voice model(s) changed upstream:", file=sys.stderr)
        for failure in failures:
            print(f"  {failure.render()}", file=sys.stderr)
        return 1
    print(f"all {len(MODEL_REGISTRY)} pinned voice models match their pins")
    return 0


if __name__ == "__main__":
    sys.exit(main())
