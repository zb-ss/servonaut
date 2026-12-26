"""Static contract tests for the desktop shell CI qualification workflow."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest

from scripts.desktop_shell.linux_abi import (
    GUI_SMOKE_SYSTEM_DEPS,
    REQUIRED_SYSTEM_DEPS,
    SOURCE_BUILD_SYSTEM_DEPS,
)

_REPO_ROOT = Path(__file__).resolve().parents[2]
_WORKFLOW_PATH = _REPO_ROOT / ".github" / "workflows" / "desktop-shell.yml"


@pytest.fixture(scope="module")
def workflow_content() -> str:
    """Read the workflow content."""
    assert _WORKFLOW_PATH.is_file(), f"Workflow not found at {_WORKFLOW_PATH}"
    return _WORKFLOW_PATH.read_text(encoding="utf-8")


def test_workflow_permissions_read_only(workflow_content: str):
    """Workflow must only declare contents: read permissions."""
    assert "permissions:\n  contents: read" in workflow_content
    # Ensure no write permissions are granted
    assert "contents: write" not in workflow_content
    assert "packages: write" not in workflow_content
    assert "actions: write" not in workflow_content
    assert "pull_request_target" not in workflow_content


def test_workflow_no_secrets(workflow_content: str):
    """Workflow must not reference any signing credentials or secrets."""
    assert "secrets." not in workflow_content
    assert "CSC_LINK" not in workflow_content
    assert "APPLE_CERTIFICATE" not in workflow_content
    assert "AZURE_KEY_VAULT" not in workflow_content


def test_checkout_persist_credentials_false(workflow_content: str):
    """All checkout steps must specify persist-credentials: false."""
    checkouts = re.findall(r"uses:\s*actions/checkout@[^\n]+", workflow_content)
    persist_false = re.findall(r"persist-credentials:\s*false", workflow_content)
    assert len(checkouts) > 0
    assert len(checkouts) == len(persist_false)


def test_qualification_matrix_covers_all_four_targets(workflow_content: str):
    """Matrix must contain all four targeted platform architectures."""
    required_targets = [
        "linux-x64-ubuntu-22.04",
        "windows-x64",
        "macos-x64",
        "macos-arm64",
    ]
    for target in required_targets:
        assert f"target: {target}" in workflow_content

    assert "fail-fast: false" in workflow_content


def test_contract_job_gates_qualification(workflow_content: str):
    """Contract job must run first and qualify job must depend on it."""
    assert "contract:" in workflow_content
    assert "qualify:" in workflow_content
    assert "needs: contract" in workflow_content


def test_qualification_steps_orchestration(workflow_content: str):
    """Qualify job must invoke build, inspect, and smoke scripts."""
    assert "scripts.desktop_shell.build" in workflow_content
    assert "scripts.desktop_shell.inspect" in workflow_content
    assert "scripts.desktop_shell.smoke_artifact" in workflow_content


def test_debian_upgrade_uses_the_pr_desktop_build_for_changed_packaging(workflow_content: str) -> None:
    qualify = _job_block(workflow_content, "qualify")
    selector = _named_step(qualify, "Select Debian upgrade qualification")
    upgrade = _named_step(qualify, "Exercise a signed APT upgrade with the PR native build")
    assert "runner.os == 'Linux' && github.event_name == 'pull_request'" in selector
    assert "git diff --name-only" in selector and "packaging/deb scripts/distribution" in selector
    assert "steps.apt-upgrade-paths.outputs.run == 'true'" in upgrade
    assert "PAYLOAD_DIR: ${{ steps.build.outputs.payload-dir }}" in upgrade
    assert "tests.packaging.apt_upgrade.build_native_fixtures" in upgrade
    assert "--network none" in upgrade and "--verify-pr-source" in upgrade
    assert "--source-pair" in upgrade and "--verify-pr-source --verify-restart" in upgrade
    assert "git archive HEAD" in upgrade and '--wheel "${before_wheel}"' in upgrade
    assert 'before_source="${upgrade_dir}/before-source"' in upgrade
    assert 'before_output="${upgrade_dir}/before-wheel.out"' in upgrade
    assert ': > "${before_output}"' in upgrade
    assert '--checkout "${before_source}"' in upgrade
    assert '--lock "${before_source}/packaging/standalone_cli/requirements/wheel-build-tools.txt"' in upgrade
    assert '--policy "${before_source}/packaging/standalone_cli/wheel-tools-policy.json"' in upgrade
    assert '--github-output "${before_output}"' in upgrade
    assert "src/servonaut/__init__.py" in upgrade and "__version__ = '0.0.1'" in upgrade
    assert "ubuntu:22.04@sha256:" in upgrade and "ubuntu:24.04@sha256:" in upgrade


def test_no_runnable_executables_retained(workflow_content: str):
    """Workflow must delete executables and only upload sanitized non-executable evidence."""
    # Ensure cleanup step runs always
    assert "Cleanup build material and executables" in workflow_content
    assert "rm -rf" in workflow_content

    # Ensure upload step only retains *.json files
    upload_section = workflow_content.split(
        "Upload sanitized qualification evidence", 1
    )[1]
    upload_block = upload_section.split("Cleanup build material", 1)[0]
    assert "path: ${{ steps.paths.outputs.upload-dir }}/*.json" in upload_block
    assert "retention-days: 1" in upload_block
    assert "*.whl" not in upload_block
    assert "*.exe" not in upload_block


def _job_block(workflow_content: str, job: str) -> str:
    jobs = workflow_content.split("\njobs:\n", 1)[1]
    blocks = re.split(r"\n  (?=[a-z][a-z-]*:\n)", "\n" + jobs)
    return next(block for block in blocks if block.startswith(f"{job}:\n"))


def test_remote_actions_are_pinned_to_commit_shas(workflow_content: str):
    """Every remote action is pinned to a full commit SHA with a version comment."""
    uses = re.findall(r"uses:\s*(\S+)(.*)", workflow_content)
    assert uses
    for reference, comment in uses:
        if reference.startswith("./"):
            continue
        assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", reference), reference
        assert re.fullmatch(r"\s*# v\d+\.\d+\.\d+", comment), reference


def test_every_job_has_a_timeout(workflow_content: str):
    for job in ("contract", "qualify"):
        assert re.search(r"\n    timeout-minutes: \d+\n", _job_block(workflow_content, job))


def test_path_filters_cover_the_shared_standalone_tooling(workflow_content: str):
    """The desktop build, inspect and smoke import the standalone tooling."""
    for trigger in ("push:", "pull_request:"):
        block = workflow_content.split(f"  {trigger}\n", 1)[1].split("\n  workflow_dispatch", 1)[0]
        paths = block.split("paths:\n", 1)[1].split("\n  pull_request:", 1)[0]
        assert "- 'scripts/standalone_cli/**'" in paths
        assert "- 'packaging/standalone_cli/**'" in paths
        assert "- '.github/actions/setup-standalone-cli/**'" in paths


def test_qualification_toolchain_is_hash_locked(workflow_content: str):
    qualify = _job_block(workflow_content, "qualify")
    assert "uses: ./.github/actions/setup-standalone-cli" in qualify
    assert "--upgrade" not in workflow_content
    assert "python -m build" not in workflow_content
    assert "pip install pyinstaller" not in workflow_content
    # Python packages only; the Linux system packages come from the Ubuntu archive.
    installs = [
        line
        for line in qualify.splitlines()
        if " install " in line and "apt-get" not in line
    ]
    assert installs
    assert all("--require-hashes" in line for line in installs)
    assert "qualification-tools-${TARGET}.txt" in qualify


def test_contract_dependencies_are_pinned(workflow_content: str):
    contract = _job_block(workflow_content, "contract")
    assert '"pyinstaller==6.22.3"' in contract
    assert '"textual-serve==1.1.3"' in contract


def test_inspect_and_smoke_receive_build_metadata(workflow_content: str):
    qualify = _job_block(workflow_content, "qualify")
    for module in ("scripts.desktop_shell.inspect", "scripts.desktop_shell.smoke_artifact"):
        step = qualify.split(module, 1)[1].split("\n      - ", 1)[0]
        assert '--build-metadata "${METADATA_DIR}"' in step


def _step(qualify: str, module: str) -> str:
    return qualify.split(module, 1)[1].split("\n      - ", 1)[0]


def test_every_target_embeds_and_runs_the_gui_selftest(workflow_content: str):
    """The matrix runs one qualify job per target, each with the self-test."""
    qualify = _job_block(workflow_content, "qualify")

    # The build always embeds the self-test; it is not a build option.
    assert "artifact-selftest" not in _step(qualify, "scripts.desktop_shell.build")
    smoke = _step(qualify, "scripts.desktop_shell.smoke_artifact")
    assert "--selftest" in smoke.split()
    assert "--no-selftest" not in workflow_content
    assert "--skip-selftest" not in workflow_content
    # Opening the native window needs a display the runners do not have.
    assert "--selftest-window" not in smoke


def test_matrix_values_reach_run_steps_only_through_env(workflow_content: str):
    qualify = _job_block(workflow_content, "qualify")
    run_blocks = re.findall(r"\n        run: \|\n(.*?)(?=\n      - |\Z)", qualify, re.S)

    assert run_blocks
    for block in run_blocks:
        assert "${{" not in block


_DRIFT_WORKFLOW_PATH = _WORKFLOW_PATH.with_name("voice-runtime-drift.yml")


def test_voice_runtime_drift_check_is_scheduled_and_read_only() -> None:
    content = _DRIFT_WORKFLOW_PATH.read_text(encoding="utf-8")

    assert re.search(r"\n  schedule:\n    - cron: '[0-9 *]+'\n", content)
    assert "\npermissions:\n  contents: read\n" in content
    assert "persist-credentials: false" in content
    assert "secrets." not in content
    assert re.search(r"\n    timeout-minutes: \d+\n", content)
    assert "python -m scripts.desktop_shell.voice_drift" in content
    uses = re.findall(r"uses:\s*(\S+)(.*)", content)
    assert uses
    for reference, comment in uses:
        assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", reference), reference
        assert re.fullmatch(r"\s*# v\d+\.\d+\.\d+", comment), reference


def test_voice_runtime_drift_check_uses_the_same_action_pins(workflow_content: str) -> None:
    drift = _DRIFT_WORKFLOW_PATH.read_text(encoding="utf-8")
    pinned = set(re.findall(r"uses:\s*(\S+)", workflow_content))

    assert set(re.findall(r"uses:\s*(\S+)", drift)) <= pinned


def test_voice_runtime_drift_check_runs_when_its_inputs_change() -> None:
    content = _DRIFT_WORKFLOW_PATH.read_text(encoding="utf-8")
    paths = content.split("  pull_request:\n", 1)[1].split("\n  workflow_dispatch", 1)[0]

    for path in (
        "packaging/desktop_shell/voice-runtime.json",
        "packaging/desktop_shell/target-policy.json",
        "packaging/desktop_shell/requirements/voice*",
        "scripts/desktop_shell/voice_*.py",
        "scripts/desktop_shell/model.py",
        "scripts/desktop_shell/native_headers.py",
        "scripts/standalone_cli/pinned_asset.py",
        "src/servonaut/utils/pinned_asset.py",
    ):
        assert f"- '{path}'" in paths, path


def test_voice_runtime_drift_check_installs_every_pinned_model_weekly() -> None:
    content = _DRIFT_WORKFLOW_PATH.read_text(encoding="utf-8")
    job = content.split("\n  model-pins:\n", 1)[1]

    assert re.search(r"\n    timeout-minutes: \d+\n", job)
    assert "persist-credentials: false" in job
    assert "-m scripts.desktop_shell.voice_model_pins" in job
    assert "env -u PYTHONPATH" in job
    assert "secrets." not in job
    # The pins and the code that serves them re-run the check on a pull request.
    paths = content.split("  pull_request:\n", 1)[1].split("\n  workflow_dispatch", 1)[0]
    for path in ("scripts/desktop_shell/voice_*.py", "src/servonaut/services/voice_*.py"):
        assert f"- '{path}'" in paths, path


def test_voice_runtime_drift_check_uses_a_hash_locked_pip_and_a_read_only_token() -> None:
    content = _DRIFT_WORKFLOW_PATH.read_text(encoding="utf-8")

    assert "--require-hashes" in content
    assert "-r packaging/desktop_shell/requirements/voice-drift-tools.txt" in content
    assert "GITHUB_TOKEN: ${{ github.token }}" in content
    assert re.search(r"permissions:\n  contents: read\n", content)
    assert "write" not in content.split("\njobs:", 1)[1]


def _named_step(qualify: str, name: str) -> str:
    return qualify.split(f"- name: {name}\n", 1)[1].split("\n      - ", 1)[0]


def test_linux_system_packages_follow_the_abi_contract(workflow_content: str) -> None:
    qualify = _job_block(workflow_content, "qualify")
    step = _named_step(qualify, "Install Linux GTK build and window packages")

    assert "if: runner.os == 'Linux'" in step
    installed = set(step.split("--no-install-recommends", 1)[1].replace("\\", " ").split())
    assert installed == {
        *REQUIRED_SYSTEM_DEPS,
        *SOURCE_BUILD_SYSTEM_DEPS,
        *GUI_SMOKE_SYSTEM_DEPS,
    }
    # Installed before the build compiles the GTK binding against them.
    assert qualify.index("Install Linux GTK build and window packages") < qualify.index(
        "scripts.desktop_shell.build"
    )
    assert workflow_content.count("apt-get install") == 1


def test_linux_runs_the_packaged_window_under_a_virtual_display(
    workflow_content: str,
) -> None:
    qualify = _job_block(workflow_content, "qualify")
    step = _named_step(qualify, "Run packaged window smoke")

    assert "id: window-smoke" in step
    assert "if: runner.os == 'Linux'" in step
    assert "xvfb-run" in step
    assert "-m scripts.desktop_shell.window_smoke" in step
    assert '--evidence-dir "${EVIDENCE_DIR}"' in step
    assert '--screenshot "${SCREENSHOT_DIR}/' in step
    # After the headless smoke, against the same payload.
    assert qualify.index("scripts.desktop_shell.smoke_artifact") < qualify.index(
        "scripts.desktop_shell.window_smoke"
    )


def test_the_window_smoke_gates_linux_qualification(workflow_content: str) -> None:
    qualify = _job_block(workflow_content, "qualify")
    gate = _named_step(qualify, "Require successful qualification")

    assert "WINDOW_SMOKE_STATUS: ${{ steps.window-smoke.outcome }}" in gate
    assert 'if [[ "${RUNNER_OS}" == "Linux" ]]; then' in gate
    assert 'test "${WINDOW_SMOKE_STATUS}" = "success"' in gate
    assert '"window_smoke_status": "${WINDOW_SMOKE_STATUS}"' in qualify


def test_the_window_screenshot_is_uploaded_before_cleanup(workflow_content: str) -> None:
    qualify = _job_block(workflow_content, "qualify")
    upload = _named_step(qualify, "Upload packaged window screenshot")

    assert "if: always() && runner.os == 'Linux'" in upload
    assert "path: ${{ steps.paths.outputs.screenshot-dir }}/*.png" in upload
    assert "if-no-files-found: warn" in upload
    assert qualify.index("Upload packaged window screenshot") < qualify.index(
        "Cleanup build material and executables"
    )


_FORWARD_SCRIPT = _REPO_ROOT / "scripts" / "desktop_shell" / "forward_window_smoke.sh"
_WESTON_RUN = _REPO_ROOT / "scripts" / "desktop_shell" / "weston_run.sh"
_FORWARD_STEP = "Run packaged window smoke on Ubuntu 24.04 and 26.04"


def _forward_images(step: str) -> list[str]:
    block = step.split("FORWARD_IMAGES: >-\n", 1)[1].split("\n        run: |", 1)[0]
    return [line.strip() for line in block.splitlines()]


def test_linux_payload_is_qualified_on_every_policy_platform(workflow_content: str) -> None:
    """The 22.04 build runs on its runner; each newer release gets a pinned container."""
    from scripts.desktop_shell.model import load_desktop_target_policy

    linux = load_desktop_target_policy().targets["linux-x64-ubuntu-22.04"].linux_abi
    assert linux is not None
    qualify = _job_block(workflow_content, "qualify")
    build_runner = f"runner: {linux.build_platform}"
    assert f"target: linux-x64-ubuntu-22.04\n            {build_runner}" in qualify
    forward = [
        platform.replace("-", ":", 1)
        for platform in linux.qualification_platforms
        if platform != linux.build_platform
    ]
    images = _forward_images(_named_step(qualify, _FORWARD_STEP))
    # Pinned by digest, in the policy's order: 24.04's tripwire runs before
    # 26.04's policy, which stays loaded, could blunt it.
    assert [image.split("@", 1)[0] for image in images] == forward == [
        "ubuntu:24.04",
        "ubuntu:26.04",
    ]
    for image in images:
        assert re.fullmatch(r"ubuntu:\d\d\.04@sha256:[0-9a-f]{64}", image), image


def test_every_forward_release_is_qualified_before_the_step_fails(workflow_content: str) -> None:
    step = _named_step(_job_block(workflow_content, "qualify"), _FORWARD_STEP)
    loop = step.split('for image in "${images[@]}"; do', 1)[1]

    assert 'read -ra images <<< "${FORWARD_IMAGES}"' in step
    assert "if ! docker run --rm" in loop
    assert 'failed+=("${image%%@*}")' in loop
    after = loop.split("\n          done\n", 1)[1]
    assert after.split("fi", 1)[0].strip().startswith("if ((${#failed[@]})); then")
    assert "exit 1" in after


def test_forward_smoke_installs_the_deb_in_a_clean_container(workflow_content: str) -> None:
    qualify = _job_block(workflow_content, "qualify")
    step = _named_step(qualify, _FORWARD_STEP)

    assert "id: window-smoke-forward" in step
    assert "if: runner.os == 'Linux'" in step
    assert "-m scripts.distribution.package_deb" in step
    # scripts.distribution imports the product's release-identity code.
    assert 'PYTHONPATH="${GITHUB_WORKSPACE}/src"' in step
    assert "docker run --rm" in step
    assert '--volume "${GITHUB_WORKSPACE}:/src:ro"' in step
    assert '"${image}"' in step
    assert "bash scripts/desktop_shell/forward_window_smoke.sh" in step
    # The payload never leaves the job: no artifact carries it to another job.
    assert qualify.index("Run packaged window smoke\n") < qualify.index(
        _FORWARD_STEP
    ) < qualify.index("Prepare sanitized non-executable evidence")
    gate = _named_step(qualify, "Require successful qualification")
    assert 'test "${WINDOW_SMOKE_FORWARD_STATUS}" = "success"' in gate
    assert '"window_smoke_forward_status": "${WINDOW_SMOKE_FORWARD_STATUS}"' in qualify


def test_forward_smoke_runs_under_ubuntus_user_namespace_restriction(
    workflow_content: str,
) -> None:
    qualify = _job_block(workflow_content, "qualify")
    step = _named_step(qualify, _FORWARD_STEP)

    assert "restriction=kernel.apparmor_restrict_unprivileged_userns" in step
    # A runner without the restriction fails instead of passing vacuously.
    missing = step.split('if ! host_restriction="$(sysctl -n "${restriction}"', 1)[1]
    assert missing.split("fi\n", 1)[0].rstrip().endswith("exit 1")
    enable = 'sudo sysctl -qw "${restriction}=1"'
    restore = "trap 'sudo sysctl -qw \"${restriction}=${host_restriction}\";"
    # One restriction for every release, restored once they all ran.
    assert step.index(restore) < step.index(enable) < step.index("for image in")
    assert step.count("sysctl -qw") == 2
    # Unconfined like a desktop session, so the restriction applies; seccomp
    # off, or Docker's filter would refuse the namespace first; and allowed to
    # load AppArmor policy, as installing AppArmor and the package does.
    for option in (
        "--security-opt seccomp=unconfined",
        "--security-opt apparmor=unconfined",
        "--cap-add MAC_ADMIN",
        "--volume /sys/kernel/security:/sys/kernel/security",
    ):
        assert option in step
    assert "--privileged" not in step


def test_forward_script_opens_the_window_under_the_release_restriction() -> None:
    """The tripwire for the day the window needs a user namespace."""
    script = _FORWARD_SCRIPT.read_text(encoding="utf-8")

    assert "/proc/sys/kernel/apparmor_restrict_unprivileged_userns)\" != 1" in script
    steps = [
        'apt-get install --yes --no-install-recommends "${deb}"',
        "--no-install-recommends python3 xvfb xauth imagemagick apparmor\n",
        'runuser -u "${smoke_user}" -- unshare --user --map-root-user true',
        '[[ "${refusal}" == *"/proc/self/uid_map"* ]]',
        "-m scripts.desktop_shell.window_smoke",
        '"process_security_labels"',
        "AppArmor profile that grants the launcher userns",
    ]
    positions = [script.index(step) for step in steps]
    assert positions == sorted(positions)
    # The control must fail closed: a namespace that works means no restriction.
    control = script.split("unshare --user --map-root-user true", 1)[1]
    assert control.split("\nfi\n", 1)[0].strip().startswith("2>&1); then\n  fail ")
    # Every window runs as the unprivileged user, after the control.
    opener = script.split("open_window() {", 1)[1].split("\n}\n", 1)[0]
    assert 'runuser -u "${smoke_user}" --' in opener
    assert script.index("unshare --user") < script.index("open_window() {")
    # No profile is shipped, and nothing switches the sandbox off to pass.
    assert "apparmor_parser" not in script
    assert "WEBKIT_DISABLE_SANDBOX" not in script


def test_forward_script_opens_the_window_on_x11_and_then_on_wayland_only() -> None:
    script = _FORWARD_SCRIPT.read_text(encoding="utf-8")
    opener = script.split("open_window() {", 1)[1].split("\n}\n", 1)[0]

    assert '--display "${display}"' in opener
    assert '--screenshot "${output}/desktop-window-${target}-on-${host}-${display}.png"' in opener
    x11 = 'if open_window x11 xvfb-run --auto-servernum --server-args="-screen 0 1280x800x24"; then'
    weston = "apt-get install --yes --no-install-recommends weston\n"
    no_xwayland = "if [[ -e /usr/bin/Xwayland ]]; then\n  fail "
    wayland = "if open_window wayland bash scripts/desktop_shell/weston_run.sh; then"
    verdict = "if ((${#failed[@]})); then\n  fail "
    # The X11 window opens with the tools it always had; weston, and a check
    # that it brought no X server, come before the Wayland window. A failed
    # X11 window still lets the Wayland one run, and either fails the script.
    positions = [script.index(line) for line in (x11, weston, no_xwayland, wayland, verdict)]
    assert positions == sorted(positions)
    assert script.count("failed+=(") == 2
    assert script.count("if open_window ") == 2


def test_weston_run_offers_wayland_and_nothing_else() -> None:
    script = _WESTON_RUN.read_text(encoding="utf-8")
    subprocess.run(["bash", "-n", str(_WESTON_RUN)], check=True)

    for option in (
        "--backend=headless",
        "--renderer=pixman",
        "--shell=kiosk",
        "--debug",
        "--no-config",
    ):
        assert option in script
    # Without --xwayland weston starts no X server; DISPLAY never reaches the command.
    code = [line for line in script.splitlines() if not line.lstrip().startswith("#")]
    assert not any("xwayland" in line.lower() for line in code)
    assert "env -u DISPLAY -u XAUTHORITY" in script
    assert 'WAYLAND_DISPLAY="${socket_name}"' in script


def test_forward_script_installs_only_the_depends_before_its_own_tools() -> None:
    script = _FORWARD_SCRIPT.read_text(encoding="utf-8")
    subprocess.run(["bash", "-n", str(_FORWARD_SCRIPT)], check=True)

    deb_install = script.index('apt-get install --yes --no-install-recommends "${deb}"')
    library_check = script.index("xargs -0 ldd")
    tools_install = script.index("apt-get install --yes --no-install-recommends python3")
    assert deb_install < library_check < tools_install
    assert 'runuser -u "${smoke_user}"' in script
    assert "-m scripts.desktop_shell.window_smoke" in script
    assert "WEBKIT_DISABLE_SANDBOX" not in script


def test_path_filters_cover_the_deb_packaging(workflow_content: str) -> None:
    for trigger in ("push:", "pull_request:"):
        block = workflow_content.split(f"  {trigger}\n", 1)[1].split("\n  workflow_dispatch", 1)[0]
        paths = block.split("paths:\n", 1)[1].split("\n  pull_request:", 1)[0]
        assert "- 'scripts/distribution/**'" in paths
        assert "- 'packaging/deb/**'" in paths


def test_macos_packages_and_signs_the_app_ad_hoc(workflow_content: str) -> None:
    qualify = _job_block(workflow_content, "qualify")
    step = _named_step(qualify, "Package and ad-hoc sign the macOS app")

    assert "id: macos-app" in step
    assert "if: runner.os == 'macOS'" in step
    assert 'PYTHONPATH="${GITHUB_WORKSPACE}/src"' in step
    assert "scripts.distribution.package_macos --app-only" in step
    assert '--payload-dir "${PAYLOAD_DIR}"' in step
    assert 'scripts.distribution.sign_macos --target "${APP}" --identity - --verify' in step
    # No signing identity or certificate reaches the job: ad-hoc only.
    assert "secrets." not in step
    assert "security import" not in step
    # Verified as a whole and per executable; Gatekeeper rejects ad-hoc apps.
    assert 'codesign --verify --strict --deep --verbose=2 "${APP}"' in step
    assert "codesign -d --entitlements -" in step
    for name in ("servonaut-desktop", "servonaut-desktop-child", "servonaut"):
        assert f"{name}.runtime" in step
    assert "spctl" not in step
    # uv keeps its publisher's signature.
    assert "grep -q '^Authority=Developer ID Application'" in step
    # The disk image is made from the signed app, which must still verify inside
    # it; the packager mounts it, retrying hdiutil only while it is busy.
    image = step.split('scripts.distribution.package_macos --app-bundle "${APP}"', 1)[1]
    assert "--verify-image" in image.split("\n          echo", 1)[0]
    assert "hdiutil" not in step
    assert qualify.index("scripts.desktop_shell.smoke_artifact") < qualify.index(
        "Package and ad-hoc sign the macOS app"
    )


def test_macos_replacement_is_qualified_on_both_pr_runners(workflow_content: str) -> None:
    pull_request = workflow_content.split("  pull_request:\n", 1)[1].split("  workflow_dispatch:", 1)[0]
    assert "- 'packaging/macos/**'" in pull_request
    assert "- 'src/**'" in pull_request
    job = _job_block(workflow_content, "macos-replacement")
    assert "github.event_name == 'pull_request'" in job
    assert "arch: x64\n            runner: macos-15-intel" in job
    assert "arch: arm64\n            runner: macos-15" in job
    assert "--log-cli-level=INFO" in _named_step(job, "Qualify macOS replacement and cross-user admission")
    assert "test_desktop_macos_apply.py" in job
    assert "test_desktop_macos_safety.py" in job
    assert "test_desktop_macos_published.py" in job
    assert "continue-on-error: true" in _named_step(job, "Assess an available published signed disk image")
    qualify = _job_block(workflow_content, "qualify")
    step = _named_step(qualify, "Verify admission with the signed app in Applications")
    assert "steps.macos-app.outputs.app-dir" in step
    assert (
        'PYTHONPATH="${GITHUB_WORKSPACE}/src" "${QUALIFIED_PYTHON}" \\\n'
        '            -m scripts.distribution.check_macos_admission "${APP_DIR}"'
    ) in step


def test_macos_self_tests_and_opens_the_signed_app(workflow_content: str) -> None:
    qualify = _job_block(workflow_content, "qualify")
    smoke = _named_step(qualify, "Run policy-bound smoke checks on the signed macOS app")
    window = _named_step(qualify, "Run signed macOS app window smoke")

    for step, step_id in ((smoke, "macos-app-smoke"), (window, "macos-window-smoke")):
        assert f"id: {step_id}" in step
        assert "if: runner.os == 'macOS'" in step
        assert "APP_DIR: ${{ steps.macos-app.outputs.app-dir }}" in step
        assert '--payload-root "${APP_DIR}/Contents/MacOS"' in step
    assert "-m scripts.desktop_shell.smoke_artifact" in smoke
    assert "--selftest" in smoke.split()
    assert "--selftest-window" not in smoke
    # Its report must not overwrite the payload's report of the same name.
    assert '"${EVIDENCE_DIR}/app-smoke-report-${TARGET}.json"' in smoke
    assert "-m scripts.desktop_shell.window_smoke" in window
    assert "xvfb-run" not in window
    assert '--screenshot "${SCREENSHOT_DIR}/desktop-window-${TARGET}.png"' in window
    assert qualify.index("Package and ad-hoc sign the macOS app") < qualify.index(
        "Run policy-bound smoke checks on the signed macOS app"
    ) < qualify.index("Run signed macOS app window smoke") < qualify.index(
        "Prepare sanitized non-executable evidence"
    )


def test_the_signed_app_gates_macos_qualification(workflow_content: str) -> None:
    qualify = _job_block(workflow_content, "qualify")
    gate = _named_step(qualify, "Require successful qualification")

    for variable, step_id in (
        ("MACOS_APP_STATUS", "macos-app"),
        ("MACOS_APP_SMOKE_STATUS", "macos-app-smoke"),
        ("MACOS_WINDOW_SMOKE_STATUS", "macos-window-smoke"),
    ):
        assert f"{variable}: ${{{{ steps.{step_id}.outcome }}}}" in gate
        assert f'test "${{{variable}}}" = "success"' in gate
    assert 'if [[ "${RUNNER_OS}" == "macOS" ]]; then' in gate
    assert '"macos_window_smoke_status": "${MACOS_WINDOW_SMOKE_STATUS}"' in qualify


def test_the_macos_window_screenshot_is_uploaded_before_cleanup(workflow_content: str) -> None:
    qualify = _job_block(workflow_content, "qualify")
    upload = _named_step(qualify, "Upload signed macOS app window screenshot")

    assert "if: always() && runner.os == 'macOS'" in upload
    assert "name: desktop-window-${{ matrix.target }}" in upload
    assert "path: ${{ steps.paths.outputs.screenshot-dir }}/*.png" in upload
    assert qualify.index("Upload signed macOS app window screenshot") < qualify.index(
        "Cleanup build material and executables"
    )


def test_path_filters_cover_the_macos_packaging(workflow_content: str) -> None:
    for trigger in ("push:", "pull_request:"):
        block = workflow_content.split(f"  {trigger}\n", 1)[1].split("\n  workflow_dispatch", 1)[0]
        paths = block.split("paths:\n", 1)[1].split("\n  pull_request:", 1)[0]
        assert "- 'packaging/macos/**'" in paths
