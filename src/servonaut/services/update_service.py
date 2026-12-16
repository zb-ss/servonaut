"""Distribution-aware checks and upgrades for Servonaut.

Installations from the package index (pip, pipx) ask PyPI for the newest
version. Packaged builds read a signed release manifest instead and verify it
against the release keys pinned in :mod:`servonaut.distribution.trust_root`.
"""

from __future__ import annotations

import contextlib
import hashlib
import http.client
import importlib.metadata
import json
import logging
import os
import subprocess
import ssl
import stat
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterator, Mapping
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import BinaryIO, Final, Optional

from servonaut.distribution import (
    ArtifactKind,
    ManifestDowngradeError,
    ManifestError,
    OperatingSystemTooOldError,
    ReleaseArtifact,
    ReleaseChannel,
    ReleaseManifest,
    TrustPolicy,
    build_version_text,
    channels_accepted_by,
    check_downgrade,
    release_trust_policy,
    resolve_target_artifact,
    trust_root,
    verify_manifest,
)
from servonaut.distribution.apply_policy import DesktopApplyPolicy, DesktopArtifactIdentity
from servonaut.distribution.manifest import parse_timestamp
from servonaut.distribution.verify import verify_file_sha256
from servonaut.runtime import (
    DistributionKind,
    RuntimeCapabilityError,
    RuntimeLayout,
    detect_runtime,
)
from servonaut.updates.channel_preference import read_channel_preference, release_channel_for
from servonaut.updates.desktop_apply import (
    DesktopApplyDecision, DesktopApplyEvidence, StagedDesktopUpdate, discard_staged_update, is_prerelease_version,
    prepare_desktop_apply, read_desktop_apply_policy,
)
from servonaut.utils.endpoints import EndpointOverrideError, endpoint_override
from servonaut.utils.package_version import PackageVersion
from servonaut.utils.tls import build_opener

log = logging.getLogger(__name__)

PYPI_URL = "https://pypi.org/pypi/servonaut/json"
# Replaces PYPI_URL (the whole JSON document URL) for a mirror or a local fake.
PYPI_URL_ENV: Final = "SERVONAUT_PYPI_URL"
# Replaces the pinned release manifest URL of a packaged build's channel for a
# mirror or a local fake. The manifest must still be signed by a pinned key.
RELEASE_MANIFEST_URL_ENV: Final = "SERVONAUT_RELEASE_MANIFEST_URL"

# A release manifest lists a handful of artifacts, so anything larger is not a
# manifest. This is a protocol bound, not deployment configuration.
_MAX_MANIFEST_BYTES: Final = 1024 * 1024
_TRANSFER_CHUNK_BYTES: Final = 64 * 1024
_MANIFEST_SOCKET_TIMEOUT_SECONDS: Final = 5
_PYPI_SOCKET_TIMEOUT_SECONDS: Final = 5
_DOWNLOAD_SOCKET_TIMEOUT_SECONDS: Final = 30
DEFAULT_MANIFEST_DEADLINE_SECONDS: Final = 30.0
DEFAULT_DOWNLOAD_DEADLINE_SECONDS: Final = 30 * 60.0

# Failures of a manifest or artifact transfer (including a malformed URL).
_TRANSFER_ERRORS: Final = (
    urllib.error.URLError,
    http.client.HTTPException,
    OSError,
    ValueError,
)

_SOURCE_UPDATE_GUIDANCE = (
    "Servonaut is running from a source installation. Update the source "
    "checkout with its normal project workflow."
)
_TARGET_CHANGED_MESSAGE = "A newer update was found while downloading. Run Update again."
_TARGET_WITHDRAWN_MESSAGE = "This update is no longer offered. Check for updates again."
_DOWNLOAD_IN_PROGRESS_MESSAGE = "An update download is already in progress."
_DOWNLOAD_REJECTED_MESSAGE = (
    "The downloaded update failed verification and was discarded. Try again later."
)
_DOWNLOAD_FAILED_MESSAGE = (
    "The update could not be downloaded. Check your connection and try again."
)


class UpdateCheckResult(Enum):
    """Outcome of the most recent update check."""

    UPDATE_AVAILABLE = "update-available"
    UP_TO_DATE = "up-to-date"
    NOT_CONFIGURED = "not-configured"
    OFFLINE = "offline"
    INVALID_MANIFEST = "invalid-manifest"
    VERIFICATION_FAILED = "verification-failed"
    VERSION_UNCOMPARABLE = "version-uncomparable"
    NO_COMPATIBLE_ARTIFACT = "no-compatible-artifact"
    OS_TOO_OLD = "os-too-old"


# Outcomes after which an earlier offer is withdrawn: the check either
# completed without confirming a release for this host, or the release
# information could not be trusted. OFFLINE is deliberately absent.
_WITHDRAWING_RESULTS: Final[frozenset[UpdateCheckResult]] = frozenset({
    UpdateCheckResult.UP_TO_DATE,
    UpdateCheckResult.NO_COMPATIBLE_ARTIFACT,
    UpdateCheckResult.OS_TOO_OLD,
    UpdateCheckResult.INVALID_MANIFEST,
    UpdateCheckResult.VERIFICATION_FAILED,
    UpdateCheckResult.VERSION_UNCOMPARABLE,
})

# Fixed user-facing status for each frozen-build outcome. Details, which can
# include untrusted manifest content, go to the log only.

_STATUS_MESSAGES: Final[Mapping[UpdateCheckResult, str]] = {
    UpdateCheckResult.UP_TO_DATE: "Servonaut is already on the latest version.",
    UpdateCheckResult.NOT_CONFIGURED: (
        "Automatic updates are not configured for this packaged Servonaut build. "
        "Install a newer signed build when one is provided."
    ),
    UpdateCheckResult.OFFLINE: (
        "Could not reach the update server. Check your connection and try again."
    ),
    UpdateCheckResult.INVALID_MANIFEST: (
        "Could not read the published release information. Try again later."
    ),
    UpdateCheckResult.VERIFICATION_FAILED: (
        "Update verification failed: the published release information is not trusted."
    ),
    UpdateCheckResult.VERSION_UNCOMPARABLE: (
        "Could not compare this build's version with the published release."
    ),
    UpdateCheckResult.NO_COMPATIBLE_ARTIFACT: (
        "No compatible update is published for this system."
    ),
    UpdateCheckResult.OS_TOO_OLD: (
        "The latest update requires a newer operating system version."
    ),
}


class UpdateInProgressError(RuntimeError):
    """Raised when a download starts while another one is still running."""


class UpdateIntegrityError(ValueError):
    """Raised when a transfer exceeds its size limit or does not match its signed description."""


class HttpsOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Follow redirects only to HTTPS URLs so a transfer cannot be downgraded."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        if urllib.parse.urlsplit(newurl).scheme.lower() != "https":
            raise urllib.error.HTTPError(
                req.full_url, code, "Refusing a redirect to a non-HTTPS URL.", headers, fp
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _transfer_failure_reason(exc: BaseException) -> str:
    """Name the cause of a failed transfer without quoting the URL."""
    reason = exc.reason if isinstance(exc, urllib.error.URLError) else exc
    if isinstance(reason, ssl.SSLCertVerificationError):
        return f"certificate verification failed ({reason.verify_message})"
    if isinstance(reason, ssl.SSLError):
        return f"TLS error ({reason.reason or type(reason).__name__})"
    if isinstance(exc, urllib.error.HTTPError):
        return f"HTTP status {exc.code}"
    if isinstance(reason, str):
        return reason
    if isinstance(reason, ValueError):
        return type(reason).__name__  # the text of a URL error quotes the URL
    return f"{type(reason).__name__}: {reason}"


def _transfer_failure_level(exc: BaseException) -> int:
    """WARNING for a TLS failure or an error answer, INFO for a missing connection.

    A failing trust store or a server that refuses the request must stand out
    in the log. Being offline is ordinary: it is still logged, at INFO, which
    reaches the log file but never stderr where logging is not set up.
    """
    reason = exc.reason if isinstance(exc, urllib.error.URLError) else exc
    if isinstance(reason, ssl.SSLError) or isinstance(exc, urllib.error.HTTPError):
        return logging.WARNING
    return logging.INFO


def _log_transfer_failure(what: str, exc: BaseException) -> None:
    log.log(
        _transfer_failure_level(exc), "%s failed (%s): %s",
        what, type(exc).__name__, _transfer_failure_reason(exc),
    )


def build_https_opener() -> urllib.request.OpenerDirector:
    """Return an opener whose redirects can never leave HTTPS."""
    return build_opener(HttpsOnlyRedirectHandler)


class UpdateService:
    """Check for published updates and upgrade mutable or frozen installations.

    A packaged build reads the release manifest named by ``manifest_url``,
    else by :data:`RELEASE_MANIFEST_URL_ENV`, else the one pinned for the
    channel its build marker names (:func:`default_manifest_url`). Without
    any of them, or for a channel packaged builds cannot follow, updates are
    not configured.
    """

    def __init__(
        self,
        runtime: RuntimeLayout | None = None,
        *,
        manifest_url: Optional[str] = None,
        trust_policy: Optional[TrustPolicy] = None,
        opener: Optional[urllib.request.OpenerDirector] = None,
        manifest_deadline_seconds: float = DEFAULT_MANIFEST_DEADLINE_SECONDS,
        download_deadline_seconds: float = DEFAULT_DOWNLOAD_DEADLINE_SECONDS,
    ) -> None:
        self._runtime = runtime or detect_runtime()
        self._current = self._runtime.product_version
        # Same-version builds are ordered only by the integer packaging revision
        # the build wrote into its marker. The free-form build_revision label
        # (for example a CI run identifier) is never parsed for ordering.
        self._current_revision = self._runtime.packaging_revision
        # The override and the pinned default are resolved at check time, like
        # the other endpoint overrides, so a value loaded from the secrets
        # file after construction applies.
        self._manifest_url = manifest_url
        # An injected policy always wins; otherwise the policy follows the
        # effective channel, which the user can change while the app runs.
        self._injected_trust_policy = trust_policy
        self._trust_policy = trust_policy or _pinned_trust_policy(
            self._runtime.release_channel
        )
        self._opener = opener or build_https_opener()
        self._manifest_deadline_seconds = manifest_deadline_seconds
        self._download_deadline_seconds = download_deadline_seconds
        self._latest: Optional[str] = None
        self._unavailable_version: Optional[str] = None
        self._update_status: Optional[str] = None
        self._last_result_value: Optional[UpdateCheckResult] = None
        self._last_checked_at: Optional[float] = None
        self._latest_manifest: Optional[ReleaseManifest] = None
        self._target_artifact: Optional[ReleaseArtifact] = None
        self._macos_offer: tuple[DesktopArtifactIdentity, str] | None = None
        self._downloaded_path: Optional[Path] = None
        # (sha256, filename) the cached download was verified against.
        self._downloaded_identity: Optional[tuple[str, str]] = None
        self._download_lock = threading.Lock()
        # Checks run one at a time in the order they start, so an older check
        # finishing late can never overwrite the verdict of a newer one.
        self._check_lock = threading.Lock()
        self._check_observers: list[Callable[[], None]] = []

    def add_check_observer(self, observer: Callable[[], None]) -> None:
        """Call ``observer`` after every check has recorded its outcome (from the checking thread)."""
        if observer not in self._check_observers:
            self._check_observers.append(observer)

    @property
    def current_version(self) -> str:
        """Version embedded in the resolved runtime layout."""
        return self._current

    @property
    def latest_version(self) -> Optional[str]:
        """The most recently discovered published version, if queried."""
        return self._latest

    @property
    def unavailable_version(self) -> Optional[str]:
        """The published release the last check found without a build for this system, as its tag spells it."""
        return self._unavailable_version

    @property
    def runtime(self) -> RuntimeLayout:
        """Resolved runtime used for update policy."""
        return self._runtime

    @property
    def update_status(self) -> Optional[str]:
        """Concise user-facing status when the current channel cannot update."""
        return self._update_status

    @property
    def update_guidance(self) -> Optional[str]:
        """Compatibility alias for surfaces displaying update guidance."""
        return self._update_status

    @property
    def _last_result(self) -> Optional[UpdateCheckResult]:
        return self._last_result_value

    @_last_result.setter
    def _last_result(self, value: Optional[UpdateCheckResult]) -> None:
        self._last_result_value = value
        self._last_checked_at = time.time()
        if value is not UpdateCheckResult.NO_COMPATIBLE_ARTIFACT:
            # The unavailable release belongs to the result that recorded it.
            self._unavailable_version = None

    @property
    def last_checked_at(self) -> Optional[float]:
        """Wall-clock time (epoch seconds) the last check recorded its outcome."""
        return self._last_checked_at

    @property
    def last_check_result(self) -> Optional[UpdateCheckResult]:
        """Typed outcome of the most recent :meth:`check_for_update` call."""
        return self._last_result

    @property
    def latest_manifest(self) -> Optional[ReleaseManifest]:
        """Discovered and verified release manifest for frozen distributions."""
        return self._latest_manifest

    @property
    def target_artifact(self) -> Optional[ReleaseArtifact]:
        """Resolved matching update artifact for frozen distributions."""
        return self._target_artifact

    @property
    def downloaded_path(self) -> Optional[Path]:
        """Path to downloaded and integrity-verified update artifact."""
        return self._downloaded_path

    def effective_channel(self) -> str:
        """The channel updates follow now: the user's choice, else the build's.

        Only a packaged desktop build can follow a choice. It is read on every
        use, so a switch applies without a restart.
        """
        if self._runtime.kind is DistributionKind.PACKAGED_DESKTOP:
            choice = read_channel_preference(self._runtime.data_root)
            if choice is not None:
                return release_channel_for(choice).value
        return self._runtime.release_channel

    def _refresh_channel_policy(self) -> None:
        """Point the trust policy at the effective channel before a check or apply."""
        if self._injected_trust_policy is None:
            self._trust_policy = _pinned_trust_policy(self.effective_channel())

    def check_for_update(self) -> Optional[str]:
        """Check for an update depending on the distribution channel.

        Every check records its own result and status. Only a check that
        completes changes the confirmed offer; a network failure leaves it
        usable, while an untrusted or non-confirming outcome withdraws it.
        """
        with self._check_lock:
            latest = self._run_check()
            for observer in list(self._check_observers):
                try:
                    observer()
                except Exception as exc:  # noqa: BLE001 — an observer must not break the check
                    log.debug("Update check observer failed: %s", exc)
            return latest

    def _run_check(self) -> Optional[str]:
        self._refresh_channel_policy()
        if self._runtime.is_frozen:
            if self._runtime.kind is DistributionKind.PACKAGED_DESKTOP:
                from servonaut.updates.apt import (
                    APT_UPGRADE_COMMAND,
                    is_apt_probe_candidate,
                    refresh_apt_status,
                )

                if is_apt_probe_candidate(self._runtime):
                    apt_status = refresh_apt_status(self._runtime)
                    if apt_status.managed:
                        self._latest = None
                        self._last_result = UpdateCheckResult.NOT_CONFIGURED
                        self._update_status = (
                            "Updates are managed by apt. "
                            f"To update now, run: {APT_UPGRADE_COMMAND}"
                        )
                        return None
            return self._check_frozen_update()

        try:
            override = endpoint_override(PYPI_URL_ENV)
        except EndpointOverrideError as exc:
            return self._record_refused_override(exc)
        try:
            latest = self._fetch_pypi_version(override or PYPI_URL)
        except (*_TRANSFER_ERRORS, KeyError, TypeError) as exc:
            if override:
                # The exception text can quote the URL; name the variable only.
                log.warning(
                    "Version check via %s failed (%s).", PYPI_URL_ENV, type(exc).__name__
                )
            else:
                log.debug("Version check failed: %s", exc)
            return self._record(UpdateCheckResult.OFFLINE)

        self._latest = latest
        self._update_status = None
        if latest is not None and self._is_newer(latest, self._current):
            self._last_result = UpdateCheckResult.UPDATE_AVAILABLE
            return self._latest
        self._last_result = UpdateCheckResult.UP_TO_DATE
        return None

    @property
    def follows_prereleases(self) -> bool:
        """True when the running version is itself a pre-release.

        Only then are newer pre-releases offered and installed; a stable
        installation is offered stable releases only.
        """
        current = PackageVersion.parse_installed(self._current)
        return current is not None and current.is_prerelease

    def _fetch_pypi_version(self, url: str) -> Optional[str]:
        """Return the version to offer from a PyPI-style JSON document.

        Uses the HTTPS-only opener, so a redirect can never downgrade the
        request to plain http.
        """
        request = urllib.request.Request(url, headers={"Accept": "application/json"})
        with self._opener.open(request, timeout=_PYPI_SOCKET_TIMEOUT_SECONDS) as response:
            data = json.loads(response.read())
        return latest_index_version(data, include_prereleases=self.follows_prereleases)

    def _check_frozen_update(self) -> Optional[str]:
        """Check the canonical signed release manifest for frozen distributions."""
        try:
            manifest_url = self._resolve_manifest_url()
        except EndpointOverrideError as exc:
            return self._record_refused_override(exc)
        if manifest_url is None or self._trust_policy is None:
            return self._record(UpdateCheckResult.NOT_CONFIGURED)
        try:
            raw_bytes = self._fetch_manifest(manifest_url)
        except UpdateIntegrityError as exc:
            log.warning("Release manifest rejected: %s", exc)
            return self._record(UpdateCheckResult.INVALID_MANIFEST)
        except _TRANSFER_ERRORS as exc:
            _log_transfer_failure("Release manifest request", exc)
            return self._record(UpdateCheckResult.OFFLINE)
        try:
            manifest = ReleaseManifest.from_json(raw_bytes)
        except ManifestError as exc:
            log.warning("Invalid release manifest: %s", exc)
            return self._record(UpdateCheckResult.INVALID_MANIFEST)
        try:
            verify_manifest(manifest, self._trust_policy)
        except ManifestError as exc:
            log.warning("Release manifest failed trust verification: %s", exc)
            return self._record(UpdateCheckResult.VERIFICATION_FAILED)
        return self._select_update(manifest)

    def _resolve_manifest_url(self) -> Optional[str]:
        """The constructor's manifest URL, else the validated override, else the pinned default.

        Raises:
            EndpointOverrideError: The override is set to an unacceptable URL;
                the pinned default is never used in its place.
        """
        if self._manifest_url:
            return self._manifest_url
        return endpoint_override(RELEASE_MANIFEST_URL_ENV) or default_manifest_url(
            self._runtime, self.effective_channel()
        )

    def _record_refused_override(self, exc: EndpointOverrideError) -> None:
        """Report an endpoint override that was refused before any request was made."""
        log.warning("Version check skipped: %s", exc)
        self._last_result = UpdateCheckResult.OFFLINE
        self._update_status = f"Could not check for updates: {exc}"
        return None

    def _fetch_manifest(self, url: str, *, uncached: bool = False) -> bytes:
        headers = {"Accept": "application/json", "User-Agent": f"servonaut/{self._current}"}
        if uncached:
            headers["Cache-Control"] = "no-cache, no-store, max-age=0"
            headers["Pragma"] = "no-cache"
        request = urllib.request.Request(url, headers=headers)
        deadline = time.monotonic() + self._manifest_deadline_seconds
        with self._opener.open(request, timeout=_MANIFEST_SOCKET_TIMEOUT_SECONDS) as response:
            return b"".join(
                _read_limited(response, max_bytes=_MAX_MANIFEST_BYTES, deadline=deadline)
            )

    def authorize_staged_desktop_apply(self, staged: StagedDesktopUpdate) -> DesktopApplyDecision:
        """Check both signed documents before a staged desktop replacement."""
        result = self.prepare_staged_desktop_apply(staged)
        return DesktopApplyDecision.AUTHORIZED if isinstance(result, DesktopApplyEvidence) else result

    def prepare_staged_desktop_apply(self, staged: StagedDesktopUpdate) -> DesktopApplyEvidence | DesktopApplyDecision:
        """Fetch and verify a staged replacement before excluding launches."""
        self._refresh_channel_policy()
        if self._runtime.kind is not DistributionKind.PACKAGED_DESKTOP or self._trust_policy is None:
            return DesktopApplyDecision.DEFERRED
        if self.effective_channel() == ReleaseChannel.STABLE.value and is_prerelease_version(
            staged.identity.product_version
        ):
            # The user went back to Stable after this candidate was staged.
            return discard_staged_update(staged, self._runtime.data_root)
        try:
            manifest_url = self._resolve_manifest_url()
            if manifest_url is None:
                return DesktopApplyDecision.DEFERRED
            return prepare_desktop_apply(
                staged, data_root=self._runtime.data_root,
                fetch=lambda url: self._fetch_manifest(url, uncached=True),
                manifest_url=manifest_url, trust=self._trust_policy,
                channel=ReleaseChannel(self.effective_channel()),
                running_version=self._current, running_revision=self._current_revision,
                status=self._record_desktop_apply_warning,
            )
        except _TRANSFER_ERRORS:
            return DesktopApplyDecision.DEFERRED

    def _read_macos_policy(self) -> DesktopApplyPolicy | None:
        self._refresh_channel_policy()
        try:
            manifest_url = self._resolve_manifest_url()
            if manifest_url is not None and self._trust_policy is not None:
                return read_desktop_apply_policy(
                    data_root=self._runtime.data_root, fetch=lambda url: self._fetch_manifest(url, uncached=True),
                    manifest_url=manifest_url, trust=self._trust_policy, channel=ReleaseChannel(self.effective_channel()),
                    warn=log.warning,
                )
        except (ManifestError, RecursionError, *_TRANSFER_ERRORS):
            log.debug("Automatic macOS update policy is unavailable.")
        return None

    def _check_macos_offer(self, manifest: ReleaseManifest, target: ReleaseArtifact) -> None:
        from servonaut.updates.macos_install import Installation, MacUpdateError

        try:
            installation = Installation.from_runtime(self._runtime)
            if installation is None:
                return
            installation.validate_offer()
        except (OSError, MacUpdateError, KeyError, ValueError):
            return
        policy = self._read_macos_policy()
        identity = DesktopArtifactIdentity.from_artifact(manifest, target)
        if policy is not None and not policy.paused and identity in policy.permitted and identity not in policy.withdrawn:
            self._macos_offer = identity, policy.expires_at

    @property
    def macos_install_offered(self) -> bool:
        if self._macos_offer is None or self._latest_manifest is None or self._target_artifact is None:
            return False
        identity, expires = self._macos_offer
        return (
            self._latest is not None
            and identity == DesktopArtifactIdentity.from_artifact(self._latest_manifest, self._target_artifact)
            and datetime.now(timezone.utc) < parse_timestamp(expires)
        )

    def _record_desktop_apply_warning(self, message: str) -> None:
        self._update_status = message

    def _select_update(self, manifest: ReleaseManifest) -> Optional[str]:
        """Accept a verified manifest when it is newer and has an artifact for this host."""
        try:
            check_downgrade(manifest, self._current, self._current_revision)
        except ManifestDowngradeError:
            return self._record(UpdateCheckResult.UP_TO_DATE)
        except ManifestError as exc:
            log.warning("Could not compare the running version with the release: %s", exc)
            return self._record(UpdateCheckResult.VERSION_UNCOMPARABLE)
        try:
            target = resolve_target_artifact(manifest, self._runtime)
        except OperatingSystemTooOldError as exc:
            log.info("Update needs a newer operating system: %s", exc)
            return self._record(UpdateCheckResult.OS_TOO_OLD)
        except ManifestError as exc:
            log.warning("Target artifact resolution failed: %s", exc)
            return self._record(
                UpdateCheckResult.NO_COMPATIBLE_ARTIFACT,
                unavailable_version=build_version_text(manifest.product_version),
            )

        if self._downloaded_identity != self._artifact_identity(target):
            # A cached download belongs to the artifact it was verified for.
            self._drop_cached_download()
        self._latest_manifest = manifest
        self._target_artifact = target
        self._macos_offer = None
        if target.kind is ArtifactKind.MACOS_DMG:
            self._check_macos_offer(manifest, target)
        # Offered as its tag spells it: a candidate reads X.Y.ZrcN, not X.Y.Z-rc.N.
        self._latest = build_version_text(manifest.product_version)
        return self._record(UpdateCheckResult.UPDATE_AVAILABLE)

    @staticmethod
    def _artifact_identity(artifact: ReleaseArtifact) -> tuple[str, str]:
        return artifact.sha256.lower(), artifact.filename

    def _drop_cached_download(self) -> None:
        self._downloaded_path = None
        self._downloaded_identity = None

    def _cached_download(self) -> Optional[Path]:
        """Return the cached installer only when it was verified for the current target."""
        target, path = self._target_artifact, self._downloaded_path
        if target is None or path is None or self._downloaded_identity != self._artifact_identity(target):
            return None
        return path if path.is_file() else None

    def _withdraw_offer(self) -> None:
        self._latest = None
        self._latest_manifest = None
        self._target_artifact = None
        self._macos_offer = None
        self._drop_cached_download()

    def _record(
        self, result: UpdateCheckResult, *, unavailable_version: Optional[str] = None
    ) -> Optional[str]:
        """Store a frozen check outcome with its fixed status; return the new version."""
        if unavailable_version is not None:
            # Set before the result so a reader never sees the result without it.
            self._unavailable_version = unavailable_version
        self._last_result = result
        if result in _WITHDRAWING_RESULTS or (
            result is UpdateCheckResult.OFFLINE and self._offer_no_longer_trusted()
        ):
            # A completed check that does not confirm a release withdraws the
            # earlier offer: Update must not hand out what the manifest no longer names.
            # An offer kept across an offline check also ends with its manifest's expiry.
            self._withdraw_offer()
        if result is UpdateCheckResult.UPDATE_AVAILABLE:
            self._update_status = f"Update available: v{self._latest}"
            return self._latest
        self._update_status = _STATUS_MESSAGES[result]
        return None

    def download_update(
        self,
        destination_dir: Optional[Path] = None,
        progress_callback: Optional[Callable[[int, int], None]] = None,
    ) -> Path:
        """Download and verify the resolved update artifact.

        Raises:
            RuntimeCapabilityError: If no verified target artifact is available.
            UpdateInProgressError: If another download is still running.
            UpdateIntegrityError: If the payload's size or SHA-256 digest does not match.
            TimeoutError: If the transfer does not finish before its deadline.
        """
        if not self._download_lock.acquire(blocking=False):
            raise UpdateInProgressError(_DOWNLOAD_IN_PROGRESS_MESSAGE)
        try:
            return self._download_exclusive(destination_dir, progress_callback)
        finally:
            self._download_lock.release()

    def stage_macos_desktop_update(self) -> StagedDesktopUpdate:
        """Download the selected signed DMG into private desktop apply staging."""
        from servonaut.updates.desktop_apply import DESKTOP_STAGING_DIR

        if not self._download_lock.acquire(blocking=False):
            raise UpdateInProgressError(_DOWNLOAD_IN_PROGRESS_MESSAGE)
        try:
            self._refresh_expired_offer()
            target, manifest = self._target_artifact, self._latest_manifest
            if (
                manifest is None or target is None or target.kind is not ArtifactKind.MACOS_DMG
                or target not in manifest.artifacts
            ):
                raise RuntimeCapabilityError("Check for a verified macOS update first.")
            identity = DesktopArtifactIdentity.from_artifact(manifest, target)
            policy = self._read_macos_policy()
            if policy is None or policy.paused or identity not in policy.permitted or identity in policy.withdrawn:
                self._macos_offer = None
                raise RuntimeCapabilityError("Automatic installation is unavailable. Use Download and install in Updates.")
            staged = self._runtime.data_root / DESKTOP_STAGING_DIR
            staged.mkdir(mode=0o700, parents=True, exist_ok=True)
            info = staged.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                raise RuntimeCapabilityError("The application update folder is not private.")
            path = staged / f"{target.sha256.lower()}.dmg"
            if not self._reusable_macos_download(path, target):
                path = self._download_verified(target, staged, filename=path.name, mode=0o600)
            return StagedDesktopUpdate(identity, path)
        finally:
            self._download_lock.release()

    @staticmethod
    def _reusable_macos_download(path: Path, target: ReleaseArtifact) -> bool:
        try:
            info = path.lstat()
        except FileNotFoundError:
            return False
        return (
            stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and not info.st_mode & 0o077
            and info.st_nlink == 1 and info.st_size == target.byte_size and verify_file_sha256(path, target.sha256)
        )

    def _offer_no_longer_trusted(self) -> bool:
        """True when the manifest behind the kept offer no longer passes the trust policy.

        Expiry is the usual cause; a channel switch makes the policy reject it too.
        The policy is refreshed first, so a switch is honoured before any new check.
        """
        self._refresh_channel_policy()
        manifest, policy = self._latest_manifest, self._trust_policy
        if manifest is None or policy is None:
            return False
        try:
            verify_manifest(manifest, policy)
        except ManifestError:
            return True
        return False

    def _refresh_expired_offer(self) -> bool:
        """Check again before an offer kept across failed checks outlives its manifest."""
        if self._target_artifact is None or not self._offer_no_longer_trusted():
            return False
        self.check_for_update()
        return True

    def _download_exclusive(
        self,
        destination_dir: Optional[Path],
        progress_callback: Optional[Callable[[int, int], None]],
    ) -> Path:
        refreshed = self._refresh_expired_offer()
        if self._target_artifact is None and not refreshed:
            self.check_for_update()
        target = self._target_artifact
        if target is None:
            raise RuntimeCapabilityError("No verified update artifact is available to download.")

        dest_dir = self._download_directory(destination_dir)
        dest_dir.mkdir(parents=True, exist_ok=True)
        path = self._download_verified(target, dest_dir, progress_callback)
        current = self._target_artifact
        if current is not None and self._artifact_identity(current) == self._artifact_identity(target):
            self._downloaded_path = path
            self._downloaded_identity = self._artifact_identity(target)
        return path

    def _download_verified(
        self,
        target: ReleaseArtifact,
        dest_dir: Path,
        progress_callback: Optional[Callable[[int, int], None]] = None,
        *,
        filename: str | None = None,
        mode: int = 0o644,
    ) -> Path:
        """Stream into a private temporary file; move it into place only once verified."""
        # A temporary file per call, so concurrent or leftover downloads never
        # share a partial file.
        fd, part_name = tempfile.mkstemp(
            dir=dest_dir, prefix=f".{target.filename}.", suffix=".part"
        )
        part_file = Path(part_name)
        try:
            with os.fdopen(fd, "wb") as part:
                computed_sha256 = self._stream_artifact(target, part, progress_callback)
            expected_sha256 = target.sha256.lower()
            if computed_sha256 != expected_sha256:
                raise UpdateIntegrityError(
                    f"Integrity check failed: downloaded SHA-256 {computed_sha256} "
                    f"does not match expected {expected_sha256}."
                )
            # mkstemp creates owner-only files; give the verified download the
            # permissions of an ordinary downloaded file.
            os.chmod(part_file, mode)
            return part_file.replace(dest_dir / (filename or target.filename))
        except BaseException:
            part_file.unlink(missing_ok=True)
            raise

    def _download_directory(self, destination_dir: Optional[Path]) -> Path:
        if destination_dir is not None:
            return Path(destination_dir)
        user_downloads = Path.home() / "Downloads"
        return user_downloads if user_downloads.is_dir() else (self._runtime.data_root / "downloads")

    def _stream_artifact(
        self,
        target: ReleaseArtifact,
        part: BinaryIO,
        progress_callback: Optional[Callable[[int, int], None]],
    ) -> str:
        """Write the artifact to ``part`` within its signed size; return its SHA-256."""
        request = urllib.request.Request(
            target.download_url,
            headers={"User-Agent": f"servonaut/{self._current}"},
        )
        deadline = time.monotonic() + self._download_deadline_seconds
        hasher = hashlib.sha256()
        downloaded = 0
        with self._opener.open(request, timeout=_DOWNLOAD_SOCKET_TIMEOUT_SECONDS) as response:
            _require_declared_length(response, target.byte_size)
            for chunk in _read_limited(response, max_bytes=target.byte_size, deadline=deadline):
                part.write(chunk)
                hasher.update(chunk)
                downloaded += len(chunk)
                if progress_callback:
                    progress_callback(downloaded, target.byte_size)
        if downloaded != target.byte_size:
            raise UpdateIntegrityError(
                f"Size mismatch: downloaded {downloaded} bytes, expected {target.byte_size}."
            )
        return hasher.hexdigest().lower()

    def source_install_path(self) -> Optional[str]:
        """Return local/editable package metadata when it is available.

        This compatibility helper reports evidence only. Update policy is
        determined exclusively by :attr:`runtime`.
        """
        try:
            raw = importlib.metadata.distribution("servonaut").read_text(
                "direct_url.json"
            )
        except Exception:  # noqa: BLE001 - metadata can be absent
            return None
        if not raw:
            return None
        try:
            info = json.loads(raw)
        except json.JSONDecodeError:
            return None
        directory_info = info.get("dir_info")
        url = info.get("url")
        if (
            isinstance(directory_info, dict)
            and isinstance(url, str)
            and url.startswith("file:")
            and not isinstance(info.get("archive_info"), dict)
        ):
            return url
        return None

    def detect_install_method(self) -> str:
        """Return the resolved distribution kind for compatibility callers."""
        return self._runtime.kind.value

    def get_upgrade_command(self) -> list[str] | None:
        """Return a self-update argv, or None when the runtime cannot self-update.

        The argv is the plain upgrade for every installation and never asks
        for pre-releases. A running pre-release that moves to a newer one runs
        the same argv with :meth:`prerelease_target` as a pip constraint.

        This has no side effects; :meth:`run_upgrade` reports why an update
        cannot run.
        """
        try:
            return self._runtime.package_management.self_update_argv()
        except RuntimeCapabilityError:
            return None

    def prerelease_target(self, installed: Optional[str] = None) -> Optional[str]:
        """The version a pre-release installation upgrades to, or None.

        ``installed`` is the version installed now, the running version by
        default. Only while that is itself a pre-release, and only for a
        version newer than it: an upgrade never reinstalls the same version or
        moves back to an older one.
        """
        current = PackageVersion.parse_installed(installed or self._current)
        latest = PackageVersion.parse(self._latest)
        if current is None or latest is None or not current.is_prerelease:
            return None
        return latest.text if latest > current else None

    @staticmethod
    def _installed_package_version() -> Optional[str]:
        """The version the installed package metadata records at this moment.

        Another terminal may have upgraded the installation since this
        process started, so this can differ from :attr:`current_version`.
        """
        try:
            return importlib.metadata.version("servonaut")
        except importlib.metadata.PackageNotFoundError:
            return None

    def installed_version_external(self) -> Optional[str]:
        """Query the target mutable environment after an upgrade."""
        kind = self._runtime.kind
        if kind in {
            DistributionKind.SOURCE,
            DistributionKind.FROZEN_CLI,
            DistributionKind.PACKAGED_DESKTOP,
        }:
            return None

        try:
            if kind is DistributionKind.PIPX:
                result = subprocess.run(
                    [*self._runtime.package_management.argv_prefix, "list", "--short"],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                for line in result.stdout.splitlines():
                    parts = line.split()
                    if len(parts) >= 2 and parts[0] == "servonaut":
                        return parts[1]
                return None

            result = subprocess.run(
                [*self._runtime.package_management.argv_prefix, "show", "servonaut"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            for line in result.stdout.splitlines():
                if line.lower().startswith("version:"):
                    return line.split(":", 1)[1].strip()
        except (subprocess.SubprocessError, OSError):
            return None
        return None

    async def run_upgrade(self) -> tuple[bool, str]:
        """Run and externally verify a permitted update operation."""
        import asyncio

        if self._runtime.is_frozen:
            if self._runtime.kind is DistributionKind.PACKAGED_DESKTOP:
                from servonaut.updates.apt import (
                    APT_UPGRADE_COMMAND,
                    is_apt_probe_candidate,
                    refresh_apt_status,
                )

                if is_apt_probe_candidate(self._runtime):
                    apt_status = await asyncio.to_thread(refresh_apt_status, self._runtime)
                    if apt_status.managed:
                        self._update_status = (
                            "Updates are managed by apt. "
                            f"To update now, run: {APT_UPGRADE_COMMAND}"
                        )
                        return False, self._update_status
            return await self._run_frozen_upgrade()

        command = self.get_upgrade_command()
        if command is None:
            self._update_status = _SOURCE_UPDATE_GUIDANCE
            return False, self._update_status

        before = await asyncio.to_thread(self.installed_version_external) or self._current
        if self.follows_prereleases:
            # An offer can be days old in an open TUI: since then the version
            # may have been yanked, which pip would still install when a
            # constraint names it. Check again, and never reuse the old offer.
            self._latest = None
            await asyncio.to_thread(self.check_for_update)
            target = self._latest
        else:
            target = self._latest or await asyncio.to_thread(self.check_for_update)
        # The installation may also have moved on since this process started.
        installed = self._highest_version(
            await asyncio.to_thread(self._installed_package_version), before, self._current
        )
        try:
            with _upgrade_environment(self.prerelease_target(installed)) as environment:
                process = await asyncio.create_subprocess_exec(
                    *command,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    env=environment,
                )
                stdout, stderr = await process.communicate()
            output = (
                stdout.decode(errors="replace") + stderr.decode(errors="replace")
            ).strip()
        except OSError as exc:
            return False, f"Could not run the updater: {exc}. Update Servonaut manually."

        if process.returncode != 0:
            return False, (
                f"Update command failed (exit {process.returncode}):\n"
                f"{output[-800:] or '(no output)'}"
            )

        after = await asyncio.to_thread(self.installed_version_external)
        if after and self._is_newer(after, before):
            return True, f"Updated v{before} → v{after}. Restart Servonaut to use it."
        if after and target and not self._is_newer(target, after):
            return True, f"Already on the latest version (v{after})."
        return False, (
            f"The update ran but the installed version is still v{after or before}"
            + (f" (expected v{target})" if target else "")
            + ". Update Servonaut manually.\n"
            f"Command output:\n{output[-500:] or '(no output)'}"
        )

    async def _run_frozen_upgrade(self) -> tuple[bool, str]:
        """Perform verified download and present installation guidance for frozen builds."""
        import asyncio

        await asyncio.to_thread(self._refresh_expired_offer)
        if self._target_artifact is None:
            await asyncio.to_thread(self.check_for_update)
            if self._target_artifact is None:
                if self._last_result is UpdateCheckResult.UP_TO_DATE:
                    return True, "Already on the latest version."
                return False, self._update_status or _STATUS_MESSAGES[
                    UpdateCheckResult.NOT_CONFIGURED
                ]

        target = self._target_artifact
        try:
            downloaded_file = self._cached_download()
            if downloaded_file is None:
                downloaded_file = await asyncio.to_thread(self.download_update)
        except UpdateInProgressError:
            return False, _DOWNLOAD_IN_PROGRESS_MESSAGE
        except UpdateIntegrityError as exc:
            log.warning("Downloaded update failed verification: %s", exc)
            return False, _DOWNLOAD_REJECTED_MESSAGE
        except (RuntimeCapabilityError, *_TRANSFER_ERRORS) as exc:
            if self._target_artifact is None and isinstance(exc, RuntimeCapabilityError):
                return False, _TARGET_WITHDRAWN_MESSAGE
            log.warning("Update download failed: %s", exc)
            return False, _DOWNLOAD_FAILED_MESSAGE

        current = self._target_artifact
        if current is None:
            # The release was withdrawn while it downloaded. The file stays
            # where the download put it; it is not cached or handed out.
            return False, _TARGET_WITHDRAWN_MESSAGE
        if self._artifact_identity(current) != self._artifact_identity(target):
            # A check moved the target while the download ran; do not hand out the old file.
            return False, _TARGET_CHANGED_MESSAGE
        guidance = self._get_install_guidance(target, downloaded_file)
        return True, guidance

    @staticmethod
    def _get_install_guidance(artifact: ReleaseArtifact, path: Path) -> str:
        """Return platform-tailored installation guidance for a verified download."""
        if artifact.kind == ArtifactKind.STANDALONE_CLI:
            return (
                f"Downloaded verified update to {path}.\n"
                "Extract the archive and replace your current servonaut binary to complete the upgrade."
            )
        if artifact.kind == ArtifactKind.MACOS_DMG:
            return (
                f"Downloaded verified installer to {path}.\n"
                "Open the DMG disk image and drag Servonaut to your Applications folder."
            )
        if artifact.kind == ArtifactKind.WINDOWS_MSI:
            return (
                f"Downloaded verified installer to {path}.\n"
                "Run the installer to complete the Servonaut upgrade."
            )
        if artifact.kind == ArtifactKind.UBUNTU_DEB:
            return (
                f"Downloaded verified package to {path}.\n"
                f"Install with: sudo apt install {path}"
            )
        return f"Downloaded verified update to {path}."

    @staticmethod
    def _highest_version(*versions: Optional[str]) -> Optional[str]:
        """The highest of the versions that can be ordered, or None."""
        parsed = [
            (version, found)
            for found in versions
            if (version := PackageVersion.parse_installed(found)) is not None
        ]
        return max(parsed, key=lambda pair: pair[0])[1] if parsed else None

    @staticmethod
    def _is_newer(latest: str, current: str) -> bool:
        """Compare PEP 440 versions; a version that cannot be ordered is never newer."""
        latest_version = PackageVersion.parse_installed(latest)
        current_version = PackageVersion.parse_installed(current)
        if latest_version is None or current_version is None:
            return False
        return latest_version > current_version


def default_manifest_url(
    runtime: RuntimeLayout, channel: Optional[str] = None
) -> Optional[str]:
    """The pinned release manifest URL of the channel a packaged build was cut for.

    Only a build marker states a build's channel and packaging revision. A
    frozen layout without one reports the stable channel as a fallback and,
    with no revision to order by, would be offered its own version again, so
    it gets no default. Neither does a channel without a pinned manifest.
    *channel* replaces the build's when the user follows another one.
    """
    if runtime.packaging_revision is None:
        return None
    return trust_root.DEFAULT_MANIFEST_URLS.get(channel or runtime.release_channel)


def _pinned_trust_policy(channel: str) -> Optional[TrustPolicy]:
    """The pinned trust policy for a build channel, or None if packaged builds cannot follow it."""
    try:
        build_channel = ReleaseChannel(channel)
        channels_accepted_by(build_channel)
    except ValueError:
        return None
    return release_trust_policy(build_channel)


@contextlib.contextmanager
def _upgrade_environment(pinned: Optional[str]) -> Iterator[Optional[dict[str, str]]]:
    """The upgrade's environment: inherited, or with a constraint pinning Servonaut.

    pip, and pipx through it, read ``PIP_CONSTRAINT`` from the environment,
    so the pin applies to this run only. Unlike ``--pre`` or a pinned
    requirement it is not stored in pipx's metadata, keeps the extras the
    installation was made with, and lets no dependency become a pre-release.
    The constraint file is named by a ``file:`` URL, which has no spaces for
    pip to split the variable on.
    """
    if pinned is None:
        yield None
        return
    with tempfile.TemporaryDirectory(prefix="servonaut-upgrade-") as directory:
        constraint = Path(directory) / "constraints.txt"
        constraint.write_text(f"servonaut=={pinned}\n", encoding="utf-8")
        existing = os.environ.get("PIP_CONSTRAINT", "").strip()
        yield {**os.environ, "PIP_CONSTRAINT": f"{existing} {constraint.as_uri()}".strip()}


def latest_index_version(
    document: Mapping[str, object], *, include_prereleases: bool
) -> Optional[str]:
    """The newest installable version in a PyPI JSON project document.

    ``info.version`` is the index's latest non-yanked stable release, but it
    can name a pre-release when no stable release is available, and a mirror
    may fill it differently. The ``releases`` table, when present, decides
    instead: yanked versions and versions without files are never offered,
    and pre-releases only when ``include_prereleases`` is set. Documents
    without that table (some mirrors) fall back to ``info.version`` under the
    same pre-release rule.

    Raises:
        KeyError, TypeError: If the document has no ``info.version``.
    """
    reported = document["info"]["version"]  # type: ignore[index]
    installable: dict[str, bool] = {}
    releases = document.get("releases")
    if isinstance(releases, Mapping):
        for version, files in releases.items():
            installable[version] = (
                isinstance(files, list)
                and bool(files)
                and not all(
                    isinstance(entry, Mapping) and entry.get("yanked") is True
                    for entry in files
                )
            )
    versions = [version for version, ok in installable.items() if ok]
    if installable.get(reported, True):
        versions.append(reported)
    offered = [
        parsed
        for parsed in map(PackageVersion.parse, versions)
        if parsed is not None and (include_prereleases or not parsed.is_prerelease)
    ]
    return max(offered).text if offered else None


def _read_limited(
    response: BinaryIO, *, max_bytes: int, deadline: float
) -> Iterator[bytes]:
    """Yield response chunks, stopping a transfer that is too large or too slow."""
    received = 0
    while True:
        if time.monotonic() > deadline:
            raise TimeoutError("The transfer did not finish before its deadline.")
        chunk = response.read(_TRANSFER_CHUNK_BYTES)
        if not chunk:
            return
        received += len(chunk)
        if received > max_bytes:
            raise UpdateIntegrityError(f"The transfer exceeded its {max_bytes}-byte limit.")
        yield chunk


def _require_declared_length(response: http.client.HTTPResponse, expected: int) -> None:
    """Refuse a response whose Content-Length disagrees with the signed byte size."""
    declared = response.headers.get("Content-Length")
    if declared is None:
        return
    try:
        length = int(declared)
    except ValueError:
        raise UpdateIntegrityError("The server sent an invalid Content-Length.") from None
    if length != expected:
        raise UpdateIntegrityError(
            f"The server announced {length} bytes but the release declares {expected}."
        )
