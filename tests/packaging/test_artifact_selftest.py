"""Protocol and isolation tests for the private frozen-artifact smoke check."""

from __future__ import annotations

import io
import json
import os
import socket
import subprocess
import sys
import urllib.parse
from pathlib import Path
from types import SimpleNamespace
from typing import Iterator

import pytest

import servonaut._artifact_selftest as selftest
import servonaut.main as main_mod


def _request(**overrides: object) -> bytes:
    value: dict[str, object] = {
        "schema_version": 1,
        "token": "test-token",
        "check": "tui",
    }
    value.update(overrides)
    return json.dumps(value).encode("utf-8")


def test_request_accepts_the_single_fixed_shape() -> None:
    request = selftest._read_request(io.BytesIO(_request()))

    assert request == selftest.SmokeRequest(token="test-token", check="tui")


@pytest.mark.parametrize(
    "payload",
    [
        b"",
        b"not-json",
        _request(extra=True),
        _request(check="other"),
        _request(schema_version=True),
        _request(schema_version=2),
        _request(token=""),
        _request(token="\u4f60\u597d"),
        _request(token="a" * (selftest._MAX_TOKEN_BYTES + 1)),
        b'{"schema_version":1,"check":"tui"}',
        b"\xff",
        b'{"schema_version":1,"token":"a","token":"b","check":"tui"}',
        _request() + b" {}",
        b"[" * 10_000 + b"]" * 10_000,
    ],
)
def test_request_rejects_malformed_or_unbounded_input(payload: bytes) -> None:
    with pytest.raises(selftest._SelftestFailure, match="request-invalid"):
        selftest._read_request(io.BytesIO(payload))


def test_request_rejects_oversized_input() -> None:
    with pytest.raises(selftest._SelftestFailure, match="request-invalid"):
        selftest._read_request(io.BytesIO(b"x" * (selftest._MAX_STDIN_BYTES + 1)))


def test_authentication_is_ascii_and_does_not_echo_token(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SERVONAUT_ARTIFACT_SELFTEST_TOKEN", "expected-token")
    selftest._authenticate(selftest.SmokeRequest("expected-token", "tui"))

    with pytest.raises(selftest._SelftestFailure, match="authentication-failed"):
        selftest._authenticate(selftest.SmokeRequest("wrong-token", "tui"))


@pytest.mark.parametrize(
    "payload",
    [
        b"\xff",
        _request(schema_version=2),
        b'{"schema_version":1,"check":"tui"}',
        _request(token="a" * (selftest._MAX_TOKEN_BYTES + 1)),
    ],
)
def test_invalid_request_never_starts_the_isolated_application(
    payload: bytes, monkeypatch: pytest.MonkeyPatch
) -> None:
    class _Input:
        buffer = io.BytesIO(payload)

    def fail_isolated_boot(_runtime: object) -> dict[str, object]:
        raise AssertionError("invalid requests must not start the isolated application")

    monkeypatch.setattr(selftest.sys, "stdin", _Input())
    monkeypatch.setenv("SERVONAUT_ARTIFACT_SELFTEST_TOKEN", "expected-token")
    monkeypatch.setattr(selftest, "_run_isolated_check", fail_isolated_boot)

    assert selftest.run_artifact_selftest(SimpleNamespace()) == 1


def test_missing_expected_token_never_starts_the_isolated_application(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Input:
        buffer = io.BytesIO(_request())

    def fail_isolated_boot(_runtime: object) -> dict[str, object]:
        raise AssertionError(
            "authentication failures must not start the isolated application"
        )

    monkeypatch.setattr(selftest.sys, "stdin", _Input())
    monkeypatch.delenv("SERVONAUT_ARTIFACT_SELFTEST_TOKEN", raising=False)
    monkeypatch.setattr(selftest, "_run_isolated_check", fail_isolated_boot)

    assert selftest.run_artifact_selftest(SimpleNamespace()) == 1


def test_failure_result_is_bounded_and_does_not_echo_request(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Input:
        buffer = io.BytesIO(_request(token="secret-value"))

    output = io.StringIO()
    monkeypatch.setattr(selftest.sys, "stdin", _Input())
    monkeypatch.setattr(selftest.sys, "stdout", output)
    monkeypatch.setenv("SERVONAUT_ARTIFACT_SELFTEST_TOKEN", "other-value")

    assert selftest.run_artifact_selftest(SimpleNamespace()) == 1
    assert "secret-value" not in output.getvalue()
    assert "other-value" not in output.getvalue()
    assert json.loads(output.getvalue())["error"] == "authentication-failed"


def test_diagnostics_use_real_local_checks_without_external_access(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import boto3
    import hcloud
    import keyring
    import requests

    attempts: list[str] = []

    def blocked(*_args: object, **_kwargs: object) -> object:
        attempts.append("external")
        raise AssertionError("diagnostics must not use external access")

    monkeypatch.setenv("PYTHON_KEYRING_BACKEND", "keyring.backends.null.Keyring")
    monkeypatch.setenv("OVH_ENDPOINT", "caller-canary")
    monkeypatch.setenv("OVH_APPLICATION_KEY", "caller-canary")
    monkeypatch.setenv("OVH_APPLICATION_SECRET", "caller-canary")
    monkeypatch.setattr(socket, "create_connection", blocked)
    monkeypatch.setattr(socket.socket, "connect", blocked)
    monkeypatch.setattr(requests.sessions.Session, "request", blocked)
    monkeypatch.setattr(boto3.session.Session, "get_credentials", blocked)
    monkeypatch.setattr(hcloud.Client, "request", blocked)
    monkeypatch.setattr(keyring, "get_password", blocked)
    monkeypatch.setattr(keyring, "set_password", blocked)
    monkeypatch.setattr(keyring, "delete_password", blocked)
    monkeypatch.delitem(sys.modules, "ovh", raising=False)

    assert selftest._run_diagnostics() == {
        "metadata": True,
        "sdk": True,
        "crypto": True,
        "ca": True,
        "keyring": True,
    }
    assert attempts == []
    assert "ovh" not in sys.modules


def test_default_main_app_and_mcp_graph_avoids_ovh_and_external_inputs(
    tmp_path: Path,
) -> None:
    home = tmp_path / "caller-home"
    home.mkdir()
    canary = home / ".ovh.conf"
    canary.write_text("[default]\nendpoint=caller-canary\n", encoding="utf-8")
    source_root = Path(__file__).parents[2] / "src"
    script = """
import builtins
import os
from pathlib import Path
import socket
import sys

source_root = Path(sys.argv[1])
home = Path(sys.argv[2])
canary = home / ".ovh.conf"
canary_bytes = canary.read_bytes()

def blocked(*_args, **_kwargs):
    raise AssertionError("external access is forbidden")

original_open = builtins.open
def guarded_open(path, *args, **kwargs):
    if Path(path) == canary:
        raise AssertionError("OVH canary must not be read")
    return original_open(path, *args, **kwargs)

builtins.open = guarded_open
socket.socket.connect = blocked
socket.create_connection = blocked
sys.path.insert(0, str(source_root))

assert "ovh" not in sys.modules
import servonaut.main
assert "ovh" not in sys.modules
from servonaut.app import ServonautApp
app = ServonautApp()
app._init_services()
assert "ovh" not in sys.modules
from servonaut.mcp.server import create_mcp_server
assert create_mcp_server() is not None
assert "ovh" not in sys.modules
assert canary.read_bytes() == canary_bytes
print("graph-ok")
"""
    environment = {
        "HOME": str(home),
        "USERPROFILE": str(home),
        "TMPDIR": str(tmp_path),
        "TEMP": str(tmp_path),
        "TMP": str(tmp_path),
        "PYTHON_KEYRING_BACKEND": "keyring.backends.null.Keyring",
        "AWS_EC2_METADATA_DISABLED": "true",
        "OVH_ENDPOINT": "caller-canary",
        "OVH_APPLICATION_KEY": "caller-canary",
        "OVH_APPLICATION_SECRET": "caller-canary",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    if os.name == "nt":
        for name in ("SystemRoot", "WINDIR", "ComSpec", "PATHEXT"):
            if os.environ.get(name):
                environment[name] = os.environ[name]

    completed = subprocess.run(
        [sys.executable, "-I", "-c", script, str(source_root), str(home)],
        capture_output=True,
        check=False,
        cwd=Path(__file__).parents[2],
        env=environment,
        text=True,
        timeout=30,
    )

    assert completed.returncode == 0
    assert completed.stdout == "graph-ok\n"
    assert completed.stderr == ""


def test_fixture_cache_uses_the_real_cache_service_format(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data_root = tmp_path / ".servonaut"
    monkeypatch.setenv("HOME", str(tmp_path))
    config_path, cache_path, expected = selftest._create_fixtures(data_root)

    from servonaut.services.cache_service import CacheService

    monkeypatch.setattr(CacheService, "CACHE_PATH", cache_path)
    cache = CacheService(ttl_seconds=3600)
    assert cache.get_age() is not None
    assert cache.is_fresh() is True
    assert cache.load_any() == [selftest._FIXTURE_INSTANCE]
    assert selftest._verify_fixtures(config_path, cache_path, expected) == {
        "config": True,
        "cache": True,
    }


def test_windows_home_parts_reconstruct_the_owned_home() -> None:
    drive, home_path = selftest._windows_home_parts(Path("C:/scratch/selftest-home"))

    assert drive + home_path == r"C:\scratch\selftest-home"


def test_isolation_leaves_the_owned_home_before_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    previous = Path.cwd()
    monkeypatch.setattr(selftest, "_temporary_parent", lambda: str(tmp_path))
    monkeypatch.setattr(
        selftest,
        "_isolated_environment",
        lambda home, inherited: {"HOME": str(home), "USERPROFILE": str(home)},
    )
    monkeypatch.setattr(selftest, "_require_owned_directory", lambda path: None)

    observed: dict[str, bool] = {}

    class _TemporaryDirectory:
        def __init__(self, **_kwargs: object) -> None:
            self.path = tmp_path / "owned-home"

        def __enter__(self) -> str:
            self.path.mkdir()
            return str(self.path)

        def __exit__(self, *_args: object) -> None:
            observed["left_home"] = Path.cwd() != self.path
            self.path.rmdir()

    monkeypatch.setattr(selftest.tempfile, "TemporaryDirectory", _TemporaryDirectory)

    with pytest.raises(selftest._SelftestFailure, match="runtime-invalid"):
        selftest._run_isolated_check(SimpleNamespace(product_version="fixture"))

    assert observed == {"left_home": True}
    assert Path.cwd() == previous


def test_isolation_rejects_ovh_imported_by_the_pilot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from servonaut.runtime import DistributionKind

    def detected_runtime() -> SimpleNamespace:
        home = Path(selftest.os.environ["HOME"])
        return SimpleNamespace(
            kind=DistributionKind.FROZEN_CLI,
            is_frozen=True,
            build_revision="build-1",
            data_root=home / ".servonaut",
            product_version="fixture",
        )

    def pilot_with_provider_import(*_args: object) -> dict[str, bool]:
        monkeypatch.setitem(selftest.sys.modules, "ovh", object())
        return {"main": True, "sidebar": True, "adjacent": True, "exited": True}

    monkeypatch.setattr("servonaut.runtime.detect_runtime", detected_runtime)
    monkeypatch.setattr(selftest, "_temporary_parent", lambda: str(tmp_path))
    monkeypatch.setattr(selftest, "_run_diagnostics", lambda: {"sdk": True})
    monkeypatch.setattr(selftest, "_run_tui_lifecycle", pilot_with_provider_import)

    with pytest.raises(selftest._SelftestFailure, match="diagnostic-sdk"):
        selftest._run_isolated_check(SimpleNamespace(product_version="fixture"))


def test_ovh_metadata_probe_has_a_finite_component_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def unavailable(_name: str) -> object:
        raise LookupError

    monkeypatch.setattr(selftest.importlib.metadata, "distribution", unavailable)

    with pytest.raises(selftest._SelftestFailure, match="diagnostic-sdk-ovh-metadata"):
        selftest._probe_ovh_metadata()


def test_ovh_metadata_probe_accepts_path_distribution_record_for_pyz_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    metadata_directory = tmp_path / "ovh-1.2.0.dist-info"
    metadata_directory.mkdir()
    (metadata_directory / "RECORD").write_text(
        "ovh/client.py,sha256=fixture,1\n",
        encoding="utf-8",
    )
    distribution = selftest.importlib.metadata.PathDistribution(metadata_directory)

    assert not (tmp_path / "ovh" / "client.py").exists()
    assert distribution.read_text("RECORD") == "ovh/client.py,sha256=fixture,1\n"
    monkeypatch.setattr(
        selftest.importlib.metadata, "distribution", lambda _name: distribution
    )

    selftest._probe_ovh_metadata()


def test_hidden_dispatch_requires_marker_backed_frozen_cli(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runtime = SimpleNamespace(kind=object(), is_frozen=False, build_revision=None)
    monkeypatch.setattr(main_mod.sys, "argv", ["servonaut", "--_artifact-selftest"])
    monkeypatch.setattr("servonaut.runtime.detect_runtime", lambda: runtime)
    monkeypatch.setattr(main_mod, "_prune_empty_env", lambda: None)

    with pytest.raises(SystemExit) as error:
        main_mod._main()

    assert error.value.code == 2


def test_hidden_dispatch_calls_only_the_frozen_marker_path(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from servonaut.runtime import DistributionKind

    def fail_prune() -> None:
        raise AssertionError("hidden dispatch must precede pruning")

    runtime = SimpleNamespace(
        kind=DistributionKind.FROZEN_CLI,
        is_frozen=True,
        build_revision="build-1",
    )
    monkeypatch.setattr(main_mod.sys, "argv", ["servonaut", "--_artifact-selftest"])
    monkeypatch.setattr("servonaut.runtime.detect_runtime", lambda: runtime)
    monkeypatch.setattr(
        "servonaut._artifact_selftest.run_artifact_selftest", lambda value: 0
    )
    monkeypatch.setattr(main_mod, "_prune_empty_env", fail_prune)

    with pytest.raises(SystemExit) as error:
        main_mod._main()

    assert error.value.code == 0


def test_hidden_dispatch_rejects_extra_arguments_without_private_dispatch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail_private_dispatch(*_args: object) -> object:
        raise AssertionError("private dispatch must require the exact argv shape")

    monkeypatch.setattr(
        main_mod.sys,
        "argv",
        ["servonaut", "--_artifact-selftest", "extra"],
    )
    monkeypatch.setattr("servonaut.runtime.detect_runtime", fail_private_dispatch)
    monkeypatch.setattr(
        "servonaut._artifact_selftest.run_artifact_selftest", fail_private_dispatch
    )
    monkeypatch.setattr(main_mod, "_prune_empty_env", lambda: None)

    with pytest.raises(SystemExit) as error:
        main_mod._main()

    assert error.value.code == 2


def test_source_help_does_not_expose_the_private_switch(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(main_mod.sys, "argv", ["servonaut", "--help"])
    monkeypatch.setattr(main_mod, "_prune_empty_env", lambda: None)

    with pytest.raises(SystemExit) as error:
        main_mod._main()

    assert error.value.code == 0
    assert "--_artifact-selftest" not in capsys.readouterr().out


def test_record_contains_ovh_client_accepts_backslash() -> None:
    record = "ovh\\client.py,sha256=fixture,1\n"
    assert selftest._record_contains_ovh_client(record)


def test_isolated_environment_sets_utf8_and_case_insensitive_windows_vars(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    inherited = {
        "SYSTEMROOT": r"C:\Windows",
        "WINDIR": r"C:\Windows",
        "PATHEXT": ".COM;.EXE;.BAT;.CMD",
    }
    monkeypatch.setattr(selftest.os, "name", "nt")
    monkeypatch.setattr(
        selftest,
        "_windows_home_parts",
        lambda _h: ("C:", r"\temp\scratch"),
    )
    env = selftest._isolated_environment(tmp_path, inherited)
    assert env["PYTHONUTF8"] == "1"
    assert env["PYTHONIOENCODING"] == "utf-8"
    assert env["SystemRoot"] == r"C:\Windows"
    assert env["WINDIR"] == r"C:\Windows"
    assert env["PATHEXT"] == ".COM;.EXE;.BAT;.CMD"


def test_isolated_environment_keeps_the_update_check_off_the_release_host(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from servonaut.services import update_service
    from servonaut.utils.endpoints import LOOPBACK_HOSTS, endpoint_override

    env = selftest._isolated_environment(
        tmp_path, {update_service.RELEASE_MANIFEST_URL_ENV: "https://mirror.example.net/m.json"}
    )
    for name, value in env.items():
        monkeypatch.setenv(name, value)

    # The app accepts the override (a refused one would log a warning), and it is loopback.
    override = endpoint_override(update_service.RELEASE_MANIFEST_URL_ENV)
    assert override == selftest._UNREACHABLE_MANIFEST_URL
    assert urllib.parse.urlsplit(override).hostname in LOOPBACK_HOSTS


def test_the_boto3_probe_reports_missing_resource_definitions(monkeypatch: pytest.MonkeyPatch) -> None:
    import boto3.session
    from boto3.exceptions import ResourceNotExistsError

    def missing(self, service_name, *args, **kwargs):
        raise ResourceNotExistsError(service_name, [], has_low_level_client=True)

    monkeypatch.setattr(boto3.session.Session, "resource", missing)

    with pytest.raises(selftest._SelftestFailure, match="diagnostic-sdk-boto3"):
        selftest.probe_boto3_resources()


@pytest.mark.parametrize("helper", ["boto3.ec2", "boto3.s3"])
def test_the_boto3_probe_reports_a_missing_helper_module(monkeypatch: pytest.MonkeyPatch, helper: str) -> None:
    import boto3.utils

    real_import = boto3.utils.import_module

    def frozen_without_helper(name: str):
        if name == helper or name.startswith(f"{helper}."):
            raise ModuleNotFoundError(f"No module named {helper!r}")
        return real_import(name)

    monkeypatch.setattr(boto3.utils, "import_module", frozen_without_helper)

    with pytest.raises(selftest._SelftestFailure, match="diagnostic-sdk-boto3"):
        selftest.probe_boto3_resources()


def test_the_boto3_probe_builds_a_resource_without_any_request(monkeypatch: pytest.MonkeyPatch) -> None:
    import botocore.endpoint

    def blocked(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("the probe must not send a request")

    monkeypatch.setattr(socket, "create_connection", blocked)
    monkeypatch.setattr(botocore.endpoint.Endpoint, "make_request", blocked)

    selftest.probe_boto3_resources()


@pytest.mark.parametrize(
    ("module", "code"),
    [
        ("google.auth.transport.requests", "diagnostic-sdk-google-auth"),
        ("google.oauth2.service_account", "diagnostic-sdk-google-auth"),
        ("azure.identity", "diagnostic-sdk-azure-identity"),
    ],
)
def test_a_sign_in_library_left_out_of_the_build_fails_the_sdk_probe(
    monkeypatch: pytest.MonkeyPatch, module: str, code: str
) -> None:
    monkeypatch.delitem(sys.modules, "ovh", raising=False)
    monkeypatch.setitem(sys.modules, module, None)

    with pytest.raises(selftest._SelftestFailure, match=code):
        selftest._probe_sdks()


def test_the_sign_in_probes_never_look_up_a_login_or_open_a_connection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import azure.identity
    import google.auth

    def blocked(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("the probe must not look up a login or connect")

    monkeypatch.setattr(socket, "create_connection", blocked)
    monkeypatch.setattr(socket.socket, "connect", blocked)
    monkeypatch.setattr(google.auth, "default", blocked)
    monkeypatch.setattr(azure.identity, "DefaultAzureCredential", blocked)

    selftest._probe_google_auth()
    selftest._probe_azure_identity()


def test_frozen_widget_probe_fails_if_a_lazy_module_was_omitted(monkeypatch):
    from textual import widgets

    missing = "._markdown_viewer"
    original = widgets.import_module

    def import_widget(name, package):
        if name == missing:
            raise ModuleNotFoundError(name)
        return original(name, package)

    monkeypatch.setattr(widgets, "_WIDGETS_LAZY_LOADING_CACHE", {})
    monkeypatch.setattr(widgets, "import_module", import_widget)
    with pytest.raises(selftest._SelftestFailure, match="textual-widget-import"):
        selftest.probe_textual_widgets()


@pytest.fixture
def remembered_usable() -> Iterator[None]:
    """The library check has already said yes, and forgets what a test made it say.

    It keeps its answer for the whole process: a primitive that a test breaks
    would otherwise stay "not usable" for every later test.
    """
    from servonaut.services.vault import hybrid_kem

    hybrid_kem._check.cache_clear()
    assert hybrid_kem.is_usable()
    yield
    hybrid_kem._check.cache_clear()


def test_the_vault_crypto_probe_is_silent_and_offline(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def blocked(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("the probe must not connect")

    monkeypatch.setattr(socket, "create_connection", blocked)
    monkeypatch.setattr(socket.socket, "connect", blocked)

    selftest.probe_vault_crypto()

    assert capsys.readouterr() == ("", "")


def _raise(*_args: object, **_kwargs: object) -> object:
    raise RuntimeError("canary-value")


@pytest.mark.parametrize(
    ("module", "name", "replacement"),
    [
        ("hybrid_kem", "is_usable", lambda: False),
        ("crypto_v2", "wrap_item_key", _raise),
        ("crypto_v2", "unwrap_item_key", lambda *_args, **_kwargs: b"other"),
    ],
)
def test_every_broken_vault_primitive_fails_the_diagnostics_with_its_own_code(
    remembered_usable: None, monkeypatch: pytest.MonkeyPatch, module: str, name: str, replacement: object
) -> None:
    monkeypatch.setattr(f"servonaut.services.vault.{module}.{name}", replacement)
    for earlier in ("_require_metadata", "probe_textual_widgets", "_probe_sdks", "_probe_crypto"):
        monkeypatch.setattr(selftest, earlier, lambda: None)

    with pytest.raises(selftest._SelftestFailure, match="^diagnostic-crypto-vault$") as failure:
        selftest._run_diagnostics()

    assert failure.value.__suppress_context__


def test_a_vault_primitive_module_left_out_of_the_build_fails_the_probe(
    remembered_usable: None, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from servonaut.services.vault import hybrid_kem

    monkeypatch.setitem(sys.modules, "cryptography.hazmat.primitives.asymmetric.mlkem", None)
    monkeypatch.delattr("cryptography.hazmat.primitives.asymmetric.mlkem", raising=False)
    hybrid_kem._check.cache_clear()
    with pytest.raises(selftest._SelftestFailure, match="^diagnostic-crypto-vault$"):
        selftest.probe_vault_crypto()


@pytest.mark.parametrize(
    "module",
    [
        "servonaut.connectors.session",
        "servonaut.connectors.transport_windows"
        if sys.platform == "win32" else "servonaut.connectors.transport_posix",
    ],
)
def test_a_connector_module_left_out_of_the_build_fails_the_probe(
    monkeypatch: pytest.MonkeyPatch, module: str
) -> None:
    import servonaut.connectors

    selftest.probe_connectors()
    monkeypatch.delattr(servonaut.connectors, module.rsplit(".", 1)[1], raising=False)
    monkeypatch.setitem(sys.modules, module, None)

    with pytest.raises(selftest._SelftestFailure, match="diagnostic-connectors"):
        selftest.probe_connectors()


def test_a_supervisor_script_left_out_of_the_build_fails_the_probe(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from servonaut.connectors import store

    monkeypatch.setattr(store, "resources", SimpleNamespace(files=lambda _package: tmp_path))

    with pytest.raises(selftest._SelftestFailure, match="diagnostic-connectors"):
        selftest.probe_connectors()


def test_a_log_guard_that_misses_the_library_fails_the_probe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from servonaut.connectors import log_privacy

    selftest.probe_connectors()  # the guard is installed
    monkeypatch.setattr(log_privacy, "_from_library", lambda _path, _folder: False)

    with pytest.raises(selftest._SelftestFailure, match="diagnostic-connectors"):
        selftest.probe_connectors()



def test_install_pins_left_out_of_the_build_fail_the_probe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from servonaut.connectors.install import pins

    selftest.probe_connectors()
    monkeypatch.setattr(pins, "PINS_FILE", "missing.json")

    with pytest.raises(selftest._SelftestFailure, match="diagnostic-connectors"):
        selftest.probe_connectors()
