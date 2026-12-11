"""Tests for the ``servonaut hetzner ...`` CLI dispatcher."""

from __future__ import annotations

import argparse
import io
import json
import os
import signal
import sys
import time
from contextlib import redirect_stdout, redirect_stderr
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from servonaut.cli import hetzner as cli_hetzner
from servonaut.cli.hetzner import (
    _EXIT_DECLINED,
    _EXIT_GENERIC_ERROR,
    _EXIT_NOT_CONFIGURED,
    _EXIT_SUCCESS,
    _EXIT_VALIDATION,
    add_hetzner_parser,
    handle_hetzner_command,
)
from servonaut.services.hetzner_service import HetznerImageNotFoundError
from tests._account_fixtures import build_registry


def _make_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest='subcommand')
    add_hetzner_parser(sub)
    return parser


# ---------------------------------------------------------------------------
# argparse wiring
# ---------------------------------------------------------------------------

class TestArgparse:
    def test_list_parses(self):
        parser = _make_parser()
        args = parser.parse_args(['hetzner', 'list', '--json'])
        assert args.hetzner_command == 'list'
        assert args.json is True

    @pytest.mark.parametrize("argv", [
        ["images"],
        ["images", "show"],
        ["images", "show", "web-1"],
    ])
    def test_image_commands_require_a_subcommand_and_numeric_detail_id(self, argv):
        with pytest.raises(SystemExit) as exc:
            _make_parser().parse_args(["hetzner", *argv])
        assert exc.value.code == 2

    def test_create_requires_name(self):
        parser = _make_parser()
        with pytest.raises(SystemExit):
            parser.parse_args(['hetzner', 'create'])

    def test_create_repeatable_ssh_keys(self):
        parser = _make_parser()
        args = parser.parse_args([
            'hetzner', 'create', 'demo', '--ssh-key', 'a', '--ssh-key', 'b',
        ])
        assert args.ssh_keys == ['a', 'b']
        assert args.no_wait is False

    def test_destroy_requires_identifier(self):
        parser = _make_parser()
        with pytest.raises(SystemExit):
            parser.parse_args(['hetzner', 'destroy'])

    def test_ssh_keys_add_requires_source(self):
        parser = _make_parser()
        with pytest.raises(SystemExit):
            parser.parse_args(['hetzner', 'ssh-keys', 'add', 'name'])
        # Either flag is fine
        a = parser.parse_args([
            'hetzner', 'ssh-keys', 'add', 'name', '--public-key', 'ssh-ed25519 X',
        ])
        assert a.public_key == 'ssh-ed25519 X'


# ---------------------------------------------------------------------------
# Handler tests — patch _build_service to inject a mock
# ---------------------------------------------------------------------------

@pytest.fixture
def mocked_service():
    """Patch _build_service to return a controllable mock."""
    svc = MagicMock()
    with patch.object(cli_hetzner, '_build_service', return_value=svc):
        yield svc


class _TerminalStdin(io.StringIO):
    """Standard input that reports itself as a terminal."""

    def isatty(self) -> bool:
        return True


@pytest.fixture
def terminal_stdin(monkeypatch):
    """``create`` only asks y/N on a terminal; pytest's stdin is not one."""
    monkeypatch.setattr(sys, 'stdin', _TerminalStdin())


def _run_cli(parser: argparse.ArgumentParser, argv: list) -> tuple[int, str, str]:
    args = parser.parse_args(argv)
    out_buf, err_buf = io.StringIO(), io.StringIO()
    with redirect_stdout(out_buf), redirect_stderr(err_buf):
        rc = handle_hetzner_command(args)
    return rc, out_buf.getvalue(), err_buf.getvalue()


SAMPLE_IMAGE = {
    "id": 101,
    "type": "snapshot",
    "description": "Before upgrade",
    "architecture": "x86",
    "status": "available",
    "image_size": None,
    "source_server_id": 7,
    "source_server_name": None,
    "delete_protected": False,
}


class TestImagesHandler:
    def test_json_list_and_detail_use_only_selected_projects(self, monkeypatch):
        primary = SAMPLE_IMAGE
        extra = {**SAMPLE_IMAGE, "id": 201, "type": "backup"}
        registry, services = build_registry(
            monkeypatch, hetzner={"hetzner": [], "staging": []},
        )
        monkeypatch.setattr(cli_hetzner, "_headless_registry", lambda: registry)
        primary_service = services[("hetzner", "hetzner")]
        primary_service.returns["list_server_images"] = [primary]
        extra_service = services[("hetzner", "staging")]
        extra_service.returns.update(list_server_images=[extra], get_server_image=extra)

        parser = _make_parser()
        rc, out, err = _run_cli(parser, ["hetzner", "images", "list", "--json"])
        assert (rc, json.loads(out), err) == (0, [{**primary, "account": "hetzner"}], "")
        rc, out, err = _run_cli(
            parser, ["hetzner", "images", "list", "--account", "sTaGinG", "--json"],
        )
        assert (rc, json.loads(out), err) == (0, [{**extra, "account": "staging"}], "")
        rc, out, err = _run_cli(
            parser, ["hetzner", "images", "show", "201", "--account", "staging", "--json"],
        )
        assert (rc, json.loads(out), err) == (0, {**extra, "account": "staging"}, "")
        assert primary_service.called("get_server_image") == []
        assert extra_service.called("get_server_image") == [(201,)]
        assert primary_service.called("list_server_images") == [()]
        assert extra_service.called("list_server_images") == [()]

    @pytest.mark.parametrize(("label", "unusable", "exit_code", "message"), [
        ("missing", {"staging"}, _EXIT_VALIDATION, "No Hetzner account named"),
        ("staging", {"staging"}, _EXIT_NOT_CONFIGURED, "staging' is not available"),
        ("staging", {"hetzner", "staging"}, _EXIT_NOT_CONFIGURED, "staging' is not available"),
        (None, {"hetzner"}, _EXIT_NOT_CONFIGURED, "hetzner' is not available"),
    ])
    def test_no_reads_for_unknown_or_unavailable_project(
        self, monkeypatch, label, unusable, exit_code, message,
    ):
        registry, services = build_registry(
            monkeypatch, hetzner={"hetzner": [], "staging": []}, unusable=unusable,
        )
        monkeypatch.setattr(cli_hetzner, "_headless_registry", lambda: registry)
        argv = ["hetzner", "images", "list", "--json"]
        if label is not None:
            argv.extend(["--account", label])
        rc, out, err = _run_cli(_make_parser(), argv)
        assert (rc, out) == (exit_code, "")
        assert message in err
        assert all(not service.calls for service in services.values())

    def test_empty_and_error_are_distinct(self, monkeypatch):
        service = MagicMock()
        service.list_server_images = AsyncMock(side_effect=[[], RuntimeError("unreachable")])
        service.get_server_image = AsyncMock(side_effect=HetznerImageNotFoundError(404))
        monkeypatch.setattr(cli_hetzner, "_build_hetzner_project", lambda account: ("Archive-Main", service))
        parser = _make_parser()
        args = ["hetzner", "images", "list", "--json"]
        assert _run_cli(parser, args) == (_EXIT_SUCCESS, "[]\n", "")
        rc, out, err = _run_cli(parser, args)
        assert (rc, out) == (_EXIT_GENERIC_ERROR, "")
        assert "Error listing Hetzner images: unreachable" in err
        rc, out, err = _run_cli(parser, ["hetzner", "images", "show", "404", "--json"])
        assert (rc, out) == (_EXIT_GENERIC_ERROR, "")
        assert "image 404 not found" in err

    def test_show_text_has_unknown_metadata_and_explicit_protection(self, monkeypatch):
        service = MagicMock()
        service.get_server_image = AsyncMock(return_value=SAMPLE_IMAGE)
        monkeypatch.setattr(cli_hetzner, "_build_hetzner_project", lambda account: ("Archive-Main", service))
        rc, out, err = _run_cli(_make_parser(), ["hetzner", "images", "show", "101"])
        assert (rc, err) == (_EXIT_SUCCESS, "")
        assert out.startswith("Hetzner project Archive-Main\n")
        assert "Size (GB): Unknown" in out
        assert "Source server: Unknown" in out
        assert "Source server ID: 7" in out
        assert "Delete protected: No" in out

    @pytest.mark.parametrize("argv", [["show", "0"], ["list", "--account", " "]])
    def test_invalid_image_input_does_not_build_a_service(self, monkeypatch, argv):
        build = MagicMock()
        monkeypatch.setattr(cli_hetzner, "_build_hetzner_project", build)
        rc, out, _ = _run_cli(_make_parser(), ["hetzner", "images", *argv])
        assert (rc, out) == (_EXIT_VALIDATION, "")
        build.assert_not_called()


def test_storage_box_review_uses_resolved_project_without_service_config(monkeypatch):
    service = MagicMock(spec=["prepare_storage_box_action"])
    service.prepare_storage_box_action = AsyncMock(return_value={"target": "41", "marker": "a" * 32})
    monkeypatch.setattr(cli_hetzner, "_build_hetzner_project", lambda account: ("Main-Archive", service))

    rc, out, err = _run_cli(_make_parser(), [
        "hetzner", "storage-boxes", "protect", "41", "--delete-protection", "--preview", "--json",
    ])
    assert (rc, out) == (3, "")
    review = json.JSONDecoder().raw_decode(err)[0]
    assert review["account"] == "Main-Archive"
    assert review["confirmation"] == f"Main-Archive/storage-box/41/protect@{'a' * 32}"


@pytest.mark.parametrize(
    ("resource", "module", "resolve", "prepare", "apply"),
    [
        ("dns", "hetzner_dns", "_project", "prepare_dns_acknowledgement", "acknowledge_dns_receipt"),
        ("load-balancers", "hetzner_load_balancers", "_network_project",
         "prepare_load_balancer_acknowledgement", "acknowledge_load_balancer_receipt"),
    ],
)
@pytest.mark.parametrize("choice", ["confirm", "wrong", "noninteractive"])
def test_acknowledge_load_balancer_and_dns_requires_typed_same_project_receipt(
    monkeypatch, resource: str, module: str, resolve: str, prepare: str, apply: str, choice: str,
) -> None:
    marker = "a" * 32
    review = {"confirmation_target": f"staging/{resource}/create/fixture/{marker}/acknowledge", "provider_status": "unknown"}
    disposition = {"fence_active": False}
    prepare_mock = AsyncMock(return_value=review)
    acknowledge = AsyncMock(return_value={"status": "unknown", "operator_disposition": disposition})
    service = MagicMock()
    setattr(service, prepare, prepare_mock)
    setattr(service, apply, acknowledge)
    project = MagicMock(return_value=("staging", service))
    monkeypatch.setattr(f"servonaut.cli.{module}.{resolve}", project)
    monkeypatch.setattr(cli_hetzner, "_stdin_is_terminal", lambda: choice != "noninteractive")
    monkeypatch.setattr("builtins.input", lambda: review["confirmation_target"] if choice == "confirm" else "yes")

    code, out, err = _run_cli(_make_parser(), [
        "hetzner", resource, "acknowledge", "--marker", marker, "--account", "staging", "--json",
    ])
    project.assert_called_once_with("staging")
    if choice == "noninteractive":
        assert (code, out) == (_EXIT_VALIDATION, "")
        assert "local interactive terminal" in err
        prepare_mock.assert_not_awaited()
        acknowledge.assert_not_awaited()
        return
    prepare_mock.assert_awaited_once_with(marker, account="staging")
    assert "could duplicate the change or incur additional charges" in err
    if choice == "wrong":
        assert (code, out) == (_EXIT_DECLINED, "")
        acknowledge.assert_not_awaited()
        return
    assert code == _EXIT_SUCCESS
    receipt = json.loads(out)
    assert (receipt["account"], receipt["status"], receipt["operator_disposition"]) == ("staging", "unknown", disposition)
    acknowledge.assert_awaited_once_with(
        marker, account="staging", review=review, confirmation=review["confirmation_target"], surface="cli",
    )


class TestListHandler:
    def test_table_render(self, mocked_service):
        mocked_service.fetch_instances_cached = AsyncMock(return_value=[
            {
                "id": "1", "name": "demo-1", "type": "cx22",
                "state": "running", "public_ip": "1.2.3.4", "region": "fsn1",
            },
        ])
        rc, out, _ = _run_cli(_make_parser(), ['hetzner', 'list'])
        assert rc == _EXIT_SUCCESS
        assert "demo-1" in out
        assert "1.2.3.4" in out

    def test_json_output(self, mocked_service):
        instances = [{"id": "1", "name": "demo"}]
        mocked_service.fetch_instances_cached = AsyncMock(return_value=instances)
        rc, out, _ = _run_cli(_make_parser(), ['hetzner', 'list', '--json'])
        assert rc == _EXIT_SUCCESS
        assert json.loads(out) == instances

    def test_state_filter(self, mocked_service):
        mocked_service.fetch_instances_cached = AsyncMock(return_value=[
            {"id": "1", "name": "alpha-running", "state": "running"},
            {"id": "2", "name": "bravo-stopped", "state": "off"},
        ])
        rc, out, _ = _run_cli(_make_parser(), [
            'hetzner', 'list', '--state', 'running',
        ])
        assert rc == _EXIT_SUCCESS
        assert "alpha-running" in out
        assert "bravo-stopped" not in out

    def test_api_error(self, mocked_service):
        mocked_service.fetch_instances_cached = AsyncMock(
            side_effect=RuntimeError("rate-limit"),
        )
        rc, _, err = _run_cli(_make_parser(), ['hetzner', 'list'])
        assert rc == _EXIT_GENERIC_ERROR
        assert "rate-limit" in err


@pytest.mark.usefixtures("terminal_stdin")
class TestCreateHandler:
    def test_happy(self, mocked_service):
        mocked_service.create_server = AsyncMock(return_value={
            "id": "555", "name": "demo-1", "type": "cx22",
            "state": "running", "public_ip": "1.2.3.4", "region": "fsn1",
        })
        rc, out, _ = _run_cli(_make_parser(), [
            'hetzner', 'create', 'demo-1',
        ])
        assert rc == _EXIT_SUCCESS
        assert "Created Hetzner server" in out
        mocked_service.create_server.assert_awaited_once()

    def test_validation_error_exit_code(self, mocked_service):
        mocked_service.create_server = AsyncMock(
            side_effect=ValueError("bad name"),
        )
        rc, _, err = _run_cli(_make_parser(), [
            'hetzner', 'create', 'demo',
        ])
        assert rc == _EXIT_VALIDATION
        assert "bad name" in err

    def test_no_wait_flag(self, mocked_service):
        mocked_service.create_server = AsyncMock(return_value={
            "id": "1", "name": "demo", "type": "cx22", "state": "pending",
            "public_ip": "", "region": "fsn1",
        })
        rc, _, _ = _run_cli(_make_parser(), [
            'hetzner', 'create', 'demo', '--no-wait',
        ])
        assert rc == _EXIT_SUCCESS
        kwargs = mocked_service.create_server.call_args.kwargs
        assert kwargs['wait_until_running'] is False


@pytest.mark.usefixtures("terminal_stdin")
class TestCreateConfirmation:
    """``hetzner create`` shows what it will create and asks y/N first."""

    @pytest.fixture
    def service(self, tmp_path):
        pytest.importorskip("hcloud")
        from types import SimpleNamespace

        from servonaut.config.schema import HetznerConfig
        from servonaut.services.hetzner_service import HetznerService

        svc = HetznerService(HetznerConfig(
            enabled=True, api_token="t",
            cache_path=str(tmp_path / "cache.json"),
            audit_path=str(tmp_path / "audit.jsonl"),
        ))
        client = MagicMock()
        client.ssh_keys.get_by_name.return_value = SimpleNamespace(id=11, name="deploy")
        client.servers.create.return_value = SimpleNamespace(server=SimpleNamespace(
            id=555, name="web-2", status="initializing",
            public_net=None, server_type=SimpleNamespace(name="cx32"),
            location=SimpleNamespace(name="nbg1"), created=None, labels={},
        ))
        svc._get_client = lambda: client
        svc._get_image_action_client = lambda **_: client
        svc.client_mock = client
        with patch.object(cli_hetzner, '_build_service', return_value=svc):
            yield svc

    ARGV = [
        'hetzner', 'create', 'web-2', '--type', 'cx32', '--image', 'debian-12',
        '--location', 'nbg1', '--ssh-key', 'deploy', '--no-wait',
    ]

    def _answer(self, monkeypatch, answer):
        def fake_input(*_args):
            if answer is None:
                raise EOFError
            return answer
        monkeypatch.setattr('builtins.input', fake_input)

    @pytest.mark.parametrize("answer", ["n", "", "no", None])
    def test_anything_but_yes_creates_nothing(self, service, monkeypatch, answer):
        self._answer(monkeypatch, answer)
        rc, out, _ = _run_cli(_make_parser(), self.ARGV)
        assert rc == _EXIT_DECLINED
        assert "About to create Hetzner server 'web-2':" in out
        for line in ("type:      cx32", "image:     debian-12",
                     "location:  nbg1", "SSH keys:  deploy", "Create it? [y/N]"):
            assert line in out
        assert "Cancelled." in out
        service.client_mock.servers.create.assert_not_called()

    def test_yes_creates_the_summarised_server(self, service, monkeypatch):
        self._answer(monkeypatch, "y")
        rc, out, _ = _run_cli(_make_parser(), self.ARGV)
        assert rc == _EXIT_SUCCESS
        assert "Created Hetzner server 'web-2'" in out
        service.client_mock.servers.create.assert_called_once()

    def test_yes_flag_skips_the_question(self, service, monkeypatch):
        monkeypatch.setattr('builtins.input', MagicMock(side_effect=AssertionError("asked")))
        rc, out, _ = _run_cli(_make_parser(), self.ARGV + ['--yes'])
        assert rc == _EXIT_SUCCESS
        assert "About to create" not in out
        service.client_mock.servers.create.assert_called_once()

    def test_json_keeps_the_question_off_stdout(self, service, monkeypatch):
        self._answer(monkeypatch, "yes")
        rc, out, err = _run_cli(_make_parser(), self.ARGV + ['--json'])
        assert rc == _EXIT_SUCCESS
        assert json.loads(out)["name"] == "web-2"
        assert "Create it? [y/N]" in err

    def test_ctrl_c_at_the_question_cancels_and_creates_nothing(
        self, service, monkeypatch, tmp_path,
    ):
        def press_ctrl_c(*_args):
            os.kill(os.getpid(), signal.SIGINT)
            # With Python's default handler the interrupt is raised while
            # this waits. A handler that only cancels the asyncio task lets
            # the wait end and the "y" through.
            deadline = time.monotonic() + 2
            while time.monotonic() < deadline:
                time.sleep(0.01)
            return "y"

        monkeypatch.setattr('builtins.input', press_ctrl_c)
        try:
            previous_sigint_handler = signal.getsignal(signal.SIGINT)
            rc, out, _ = _run_cli(_make_parser(), self.ARGV)
        except KeyboardInterrupt:
            pytest.fail("Ctrl-C escaped the question instead of cancelling it")

        assert rc == _EXIT_DECLINED
        assert "Cancelled." in out
        service.client_mock.servers.create.assert_not_called()
        audit = (tmp_path / "audit.jsonl").read_text()
        assert "declined: not confirmed" in audit
        # The prompt hands SIGINT back to whoever handled it before.
        assert signal.getsignal(signal.SIGINT) is previous_sigint_handler

    def test_ctrl_c_cancels_and_restores_nondefault_signal_handler(
        self, service, monkeypatch, tmp_path,
    ):
        def previous_sigint_handler(_signum, _frame):
            pass

        original_sigint_handler = signal.signal(signal.SIGINT, previous_sigint_handler)
        try:
            def press_ctrl_c(*_args):
                os.kill(os.getpid(), signal.SIGINT)
                return "y"

            monkeypatch.setattr('builtins.input', press_ctrl_c)
            rc, out, _ = _run_cli(_make_parser(), self.ARGV)

            assert rc == _EXIT_DECLINED
            assert "Cancelled." in out
            service.client_mock.servers.create.assert_not_called()
            audit = (tmp_path / "audit.jsonl").read_text()
            assert "declined: not confirmed" in audit
            # A fixed default-handler assertion would reject a valid prior handler.
            assert signal.getsignal(signal.SIGINT) is not signal.default_int_handler
            assert signal.getsignal(signal.SIGINT) is previous_sigint_handler
        finally:
            signal.signal(signal.SIGINT, original_sigint_handler)

    def test_refusal_is_reported_without_asking(self, service, monkeypatch):
        # No key anywhere: the create is refused before any question.
        monkeypatch.setattr('builtins.input', MagicMock(side_effect=AssertionError("asked")))
        argv = [a for a in self.ARGV if a not in ('--ssh-key', 'deploy')]
        rc, _, err = _run_cli(_make_parser(), argv)
        assert rc == _EXIT_GENERIC_ERROR
        assert "Refusing to create a Hetzner server without SSH keys" in err
        service.client_mock.servers.create.assert_not_called()


class TestCreateWithoutATerminal:
    def test_refuses_without_asking_and_points_at_yes(self, monkeypatch):
        # Not a terminal and not at EOF: an answer is waiting, but a script
        # must not be asked at all.
        monkeypatch.setattr(sys, 'stdin', io.StringIO("y\n"))
        build = MagicMock(side_effect=AssertionError("service built"))
        monkeypatch.setattr(cli_hetzner, '_build_service', build)

        rc, out, err = _run_cli(_make_parser(), ['hetzner', 'create', 'web-2'])

        assert rc == _EXIT_DECLINED
        assert "--yes" in err
        assert "Create it?" not in out + err
        build.assert_not_called()
        assert sys.stdin.read() == "y\n"

    def test_yes_creates_without_a_terminal(self, mocked_service, monkeypatch):
        monkeypatch.setattr(sys, 'stdin', io.StringIO(""))
        mocked_service.create_server = AsyncMock(return_value={
            "id": "555", "name": "web-2", "type": "cx22",
            "state": "running", "public_ip": "9.9.9.9", "region": "fsn1",
        })

        rc, _, _ = _run_cli(_make_parser(), ['hetzner', 'create', 'web-2', '--yes'])

        assert rc == _EXIT_SUCCESS
        assert mocked_service.create_server.call_args.kwargs['confirm'] is None


class TestDestroyHandler:
    def test_yes_flag_skips_prompt(self, mocked_service):
        mocked_service.delete_server = AsyncMock(return_value=True)
        rc, out, _ = _run_cli(_make_parser(), [
            'hetzner', 'destroy', 'demo-1', '--yes',
        ])
        assert rc == _EXIT_SUCCESS
        assert "Deleted Hetzner server" in out

    def test_typed_confirm_required_without_yes(self, mocked_service, monkeypatch):
        monkeypatch.setattr('builtins.input', lambda _: 'wrong-name')
        rc, _, err = _run_cli(_make_parser(), [
            'hetzner', 'destroy', 'demo-1',
        ])
        assert rc == _EXIT_DECLINED
        assert "Confirmation mismatch" in err
        mocked_service.delete_server.assert_not_called() if hasattr(
            mocked_service.delete_server, "assert_not_called",
        ) else None

    def test_typed_confirm_match_proceeds(self, mocked_service, monkeypatch):
        mocked_service.delete_server = AsyncMock(return_value=True)
        monkeypatch.setattr('builtins.input', lambda _: 'demo-1')
        rc, out, _ = _run_cli(_make_parser(), [
            'hetzner', 'destroy', 'demo-1',
        ])
        assert rc == _EXIT_SUCCESS
        assert "Deleted Hetzner server" in out


class TestSshKeysHandlers:
    def test_list_table(self, mocked_service):
        mocked_service.list_ssh_keys = AsyncMock(return_value=[
            {"id": "1", "name": "laptop", "fingerprint": "aa:bb"},
        ])
        rc, out, _ = _run_cli(_make_parser(), ['hetzner', 'ssh-keys', 'list'])
        assert rc == _EXIT_SUCCESS
        assert "laptop" in out

    def test_add_with_inline(self, mocked_service):
        mocked_service.create_ssh_key = AsyncMock(return_value={
            "id": "9", "name": "laptop", "fingerprint": "aa:bb",
        })
        rc, out, _ = _run_cli(_make_parser(), [
            'hetzner', 'ssh-keys', 'add', 'laptop',
            '--public-key', 'ssh-ed25519 AAAA',
        ])
        assert rc == _EXIT_SUCCESS
        assert "Registered SSH key" in out

    def test_add_with_file(self, mocked_service, tmp_path):
        keyfile = tmp_path / "id_ed25519.pub"
        keyfile.write_text("ssh-ed25519 AAAA test\n")
        mocked_service.create_ssh_key = AsyncMock(return_value={
            "id": "9", "name": "laptop", "fingerprint": "aa:bb",
        })
        rc, out, _ = _run_cli(_make_parser(), [
            'hetzner', 'ssh-keys', 'add', 'laptop',
            '--public-key-file', str(keyfile),
        ])
        assert rc == _EXIT_SUCCESS
        assert "Registered SSH key" in out

    def test_add_rejects_unrecognised_prefix(self, mocked_service):
        rc, _, err = _run_cli(_make_parser(), [
            'hetzner', 'ssh-keys', 'add', 'laptop',
            '--public-key', 'PRIVATE KEY-----',
        ])
        assert rc == _EXIT_VALIDATION
        assert "must start with" in err

    def test_add_missing_file_returns_validation(self, mocked_service, tmp_path):
        rc, _, err = _run_cli(_make_parser(), [
            'hetzner', 'ssh-keys', 'add', 'laptop',
            '--public-key-file', str(tmp_path / "absent"),
        ])
        assert rc == _EXIT_VALIDATION
        assert "reading public key file" in err


class TestServerTypesHandler:
    def test_table(self, mocked_service):
        mocked_service.list_server_types = AsyncMock(return_value=[
            {
                "id": "1", "name": "cx22", "description": "CX 22",
                "cores": 2, "memory_gb": 4, "disk_gb": 40,
                "architecture": "x86", "hourly_price_gross": "0.005",
                "monthly_price_gross": "3.79", "currency": "EUR",
            },
        ])
        rc, out, _ = _run_cli(_make_parser(), ['hetzner', 'server-types'])
        assert rc == _EXIT_SUCCESS
        assert "cx22" in out
        assert "EUR" in out


class TestTestConnectionHandler:
    def test_success_returns_zero(self, mocked_service):
        mocked_service.test_connection = AsyncMock(return_value={
            "success": True, "message": "OK", "server_count": 0,
        })
        rc, out, _ = _run_cli(_make_parser(), ['hetzner', 'test-connection'])
        assert rc == _EXIT_SUCCESS
        assert "OK" in out

    def test_failure_returns_nonzero(self, mocked_service):
        mocked_service.test_connection = AsyncMock(return_value={
            "success": False, "message": "401",
        })
        rc, _, err = _run_cli(_make_parser(), ['hetzner', 'test-connection'])
        assert rc == _EXIT_GENERIC_ERROR
        assert "401" in err
