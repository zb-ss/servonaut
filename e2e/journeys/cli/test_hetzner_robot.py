"""Run the installed Robot command tree against separate fake accounts."""

import json
import os
import subprocess
import time
from dataclasses import replace

import pytest

from e2e.harness.hetzner_robot import BAD_LOGIN, EMPTY, PRIMARY, SHARED_NUMBER, STAGING, UNSUPPORTED, seed_robot_projects
from e2e.harness.processes import CliResult, require_armed
from e2e.harness.seed import HomeSeeder

pytestmark = pytest.mark.e2e_pr


def test_robot_accounts_and_runtime_state(journey, providers, cli):
    sandbox = journey.new_sandbox()
    seed_robot_projects(HomeSeeder(sandbox.home), providers)

    def command(*args, account=PRIMARY):
        return cli(sandbox, "hetzner", "robot", *args, "--account", account, "--json")

    result = command("show", str(SHARED_NUMBER))
    assert result.returncode == 0, result.describe()
    server = json.loads(result.stdout)
    assert (server["name"], server["provisioning_status"], server["runtime_state"]) == ("web-1", "ready", "unknown")
    assert server["primary_ipv4"] == "192.0.2.151"
    caps = command("reset-methods", str(SHARED_NUMBER))
    assert json.loads(caps.stdout)["runtime_state"] == "stopped"
    assert json.loads(command("list", account=EMPTY).stdout) == []
    second = json.loads(command("list", account=STAGING).stdout)
    assert [(row["name"], row["primary_ipv4"]) for row in second] == [("web-1", "192.0.2.154")]

    refused = command("test-connection", account=BAD_LOGIN)
    assert refused.returncode == 1, refused.describe()
    assert "refused the web-service login" in refused.stderr


def test_robot_reset_confirmation_and_recovery_across_processes(journey, providers, cli, servonaut_cmd):
    sandbox = journey.new_sandbox()
    seed = HomeSeeder(sandbox.home)
    seed_robot_projects(seed, providers)
    account = providers.robot_accounts.get(PRIMARY)

    def command(*args, stdin=None, account=PRIMARY):
        return cli(sandbox, "hetzner", "robot", *args, "--account", account, "--json", stdin=stdin)

    unsupported = command("reset-software", str(UNSUPPORTED), stdin=f"{PRIMARY}/{UNSUPPORTED}/software\n")
    assert unsupported.returncode == 1, unsupported.describe()
    cancelled = command("reset-software", str(SHARED_NUMBER), stdin=f"{PRIMARY}/{SHARED_NUMBER}/hardware\n")
    assert cancelled.returncode == 3, cancelled.describe()
    assert account.resets == []

    account.script_reset("rate_limited", retry_after=8)
    limited = command("reset-software", str(SHARED_NUMBER), stdin=f"{PRIMARY}/{SHARED_NUMBER}/software\n")
    assert limited.returncode == 1, limited.describe()
    assert json.loads(limited.stdout)["retry_after_seconds"] == 8
    assert account.resets == []

    accepted = command("reset-software", str(SHARED_NUMBER), stdin=f"{PRIMARY}/{SHARED_NUMBER}/software\n")
    assert accepted.returncode == 0, accepted.describe()
    assert json.loads(accepted.stdout)["status"] == "accepted"

    account.script_reset("timeout")
    unknown = command("reset-hardware", str(SHARED_NUMBER), stdin=f"{PRIMARY}/{SHARED_NUMBER}/hardware\n")
    assert unknown.returncode == 5, unknown.describe()
    receipt = json.loads(unknown.stdout)
    assert receipt["status"] == "unknown"
    assert account.resets == [(SHARED_NUMBER, "sw"), (SHARED_NUMBER, "hw")]
    status = command("reset-status", str(SHARED_NUMBER), "--marker", receipt["marker"])
    assert status.returncode == 0, status.describe()
    assert json.loads(status.stdout) == receipt

    fenced = command("reset-software", str(SHARED_NUMBER), stdin=f"{PRIMARY}/{SHARED_NUMBER}/software\n")
    assert fenced.returncode == 1, fenced.describe()
    assert account.resets == [(SHARED_NUMBER, "sw"), (SHARED_NUMBER, "hw")]

    rotated = "fixture-new-robot-password"
    account.login = replace(account.login, password=rotated)
    (seed.data_dir / f"fixture-{PRIMARY}.pw").write_text(rotated, encoding="ascii")
    marker = receipt["marker"]
    args = ("acknowledge-reset", str(SHARED_NUMBER), "--marker", marker)
    typed = f"{PRIMARY}/robot/hardware-reset/{SHARED_NUMBER}/{marker}/acknowledge"
    def acknowledge(text: str, *, label: str = PRIMARY) -> CliResult:
        argv = [*servonaut_cmd, "hetzner", "robot", *args, "--account", label, "--json"]
        master, slave = os.openpty()
        started = time.monotonic()
        try:
            with subprocess.Popen(
                argv, stdin=slave, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                env=journey.child_env(sandbox), cwd=sandbox.base,
            ) as process:
                try:
                    os.write(master, (text + "\n").encode())
                    stdout, stderr = process.communicate(timeout=15)
                    require_armed(journey.armed_log, pid=process.pid)
                finally:
                    if process.poll() is None:
                        process.kill()
                        process.wait(timeout=15)
            return CliResult(argv, process.returncode, stdout, stderr, time.monotonic() - started)
        finally:
            os.close(master)
            os.close(slave)

    foreign = acknowledge(typed, label=STAGING)
    assert foreign.returncode == 1 and not foreign.stdout and marker not in foreign.stderr
    piped = command(*args, stdin=typed + "\n")
    assert piped.returncode == 1 and "in a terminal" in piped.stderr and marker not in piped.stderr
    cancelled = acknowledge("yes")
    assert cancelled.returncode == 3 and not cancelled.stdout
    assert json.loads(command("pending-resets").stdout) == [receipt]

    acknowledged = acknowledge(typed)
    assert acknowledged.returncode == 0, acknowledged.describe()
    saved = json.loads(acknowledged.stdout)
    assert saved["status"] == "unknown"
    assert saved["disposition"]["disposition"] == "operator_acknowledged_unknown"
    assert saved["disposition"]["surface"] == "cli"
    assert saved["disposition"]["fence_active"] is False
    assert rotated not in acknowledged.stdout + acknowledged.stderr
    assert account.resets == [(SHARED_NUMBER, "sw"), (SHARED_NUMBER, "hw")]
    assert json.loads(command("reset-status", str(SHARED_NUMBER), "--marker", marker).stdout) == saved
    assert json.loads(command("pending-resets").stdout) == []
    later = command("reset-software", str(SHARED_NUMBER), stdin=f"{PRIMARY}/{SHARED_NUMBER}/software\n")
    assert later.returncode == 0, later.describe()
    assert "A previous reset with an unknown outcome may already have happened." in later.stderr
    assert account.resets == [(SHARED_NUMBER, "sw"), (SHARED_NUMBER, "hw"), (SHARED_NUMBER, "sw")]


def test_cli_rechecks_robot_opt_in_after_the_prompt(journey, providers, servonaut_cmd):
    sandbox = journey.new_sandbox()
    seed = HomeSeeder(sandbox.home)
    config = seed_robot_projects(seed, providers)
    stderr_path = sandbox.base / "robot-reset.stderr"
    argv = [
        *servonaut_cmd, "hetzner", "robot", "reset-hardware", str(SHARED_NUMBER),
        "--account", PRIMARY, "--json",
    ]
    with stderr_path.open("wb") as stderr:
        with subprocess.Popen(
            argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=stderr,
            env=journey.child_env(sandbox), cwd=sandbox.base,
        ) as process:
            try:
                deadline = time.monotonic() + 15
                while "to submit once" not in stderr_path.read_text():
                    assert time.monotonic() < deadline and process.poll() is None
                    time.sleep(0.05)
                seed.config(hetzner_robot=replace(config.hetzner_robot, enabled=False))
                output, _ = process.communicate(
                    f"{PRIMARY}/{SHARED_NUMBER}/hardware\n".encode(), timeout=15,
                )
                require_armed(journey.armed_log, pid=process.pid)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=15)
    assert process.returncode == 1
    assert not output
    assert "Robot settings changed" in stderr_path.read_text()
    assert providers.robot_accounts.get(PRIMARY).resets == []
