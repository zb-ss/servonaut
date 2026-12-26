"""Stands in for ``uv`` in tests; run with the test's Python.

It takes only the options and ``UV_`` variables listed here, as strict as the
real one about what it does not know. It writes down what it was given and makes
what ``uv venv`` and ``uv pip install`` would. ``behaviour.json`` beside this file says how a
command (``venv`` or ``pip``) goes wrong.
"""

from __future__ import annotations

import json
import os
import pathlib
import re
import subprocess
import sys
import time

HERE = pathlib.Path(__file__).parent
SITE = (
    pathlib.Path("Lib", "site-packages") if sys.platform == "win32"
    else pathlib.Path("lib", "python3.12", "site-packages")
)
INTERPRETER = (
    pathlib.Path("Scripts", "python.exe") if sys.platform == "win32"
    else pathlib.Path("bin", "python")
)

# What uv's documentation and source (main branch, not yet the pinned 0.12.16,
# which the install test with the real one still has to prove) say:
#
# Confirmed: ``pip install --python <path> --require-hashes --only-binary :all:
# --default-index``; ``--no-build`` conflicts with ``--only-binary``;
# UV_CACHE_DIR; UV_NO_CONFIG (no pyproject.toml or uv.toml; uv does not read
# pip.conf); UV_PYTHON_INSTALL_DIR (for later commands too);
# UV_PYTHON_INSTALL_BIN=0; UV_PYTHON_INSTALL_REGISTRY=0 (since 0.8.0);
# UV_PYTHON_INSTALL_MIRROR with file:// (replaces everything up to
# ``releases/download``); UV_PYTHON_DOWNLOADS=never.
# Open: ``venv --python``, ``python install <version>``, ``--link-mode``,
# ``-r``, UV_NO_PROGRESS, UV_PYTHON_PREFERENCE.
#
# Command words -> (options taking a value, flags, positional arguments).
COMMANDS = {
    ("venv",): ({"--python"}, set(), 1),
    ("python", "install"): (set(), {"--compile-bytecode"}, 1),
    ("pip", "install"): (
        {"--python", "--only-binary", "--link-mode", "--default-index", "-r"},
        {"--require-hashes", "--no-build"}, 0,
    ),
}
CONFLICTS = [("--no-build", "--only-binary")]
VARIABLES = {
    "UV_NO_CONFIG", "UV_CACHE_DIR", "UV_PYTHON_INSTALL_DIR", "UV_PYTHON_PREFERENCE",
    "UV_PYTHON_DOWNLOADS", "UV_PYTHON_INSTALL_BIN", "UV_PYTHON_INSTALL_REGISTRY",
    "UV_PYTHON_INSTALL_MIRROR", "UV_NO_PROGRESS",
}


def refusal(arguments: list, variables: set) -> str:
    """Why this is a usage error, or ""."""
    words = next((w for w in COMMANDS if tuple(arguments[:len(w)]) == w), None)
    if words is None:
        return f"unknown command {arguments[:2]}"
    valued, flags, positionals = COMMANDS[words]
    used, plain, rest = set(), 0, iter(arguments[len(words):])
    for argument in rest:
        if argument in valued:
            if next(rest, "-").startswith("-"):
                return f"{argument} needs a value"
        elif argument.startswith("-") and argument not in flags:
            return f"unexpected argument {argument}"
        elif not argument.startswith("-"):
            plain += 1
            continue
        used.add(argument)
    for pair in CONFLICTS:
        if used.issuperset(pair):
            return f"{pair[0]} cannot be used with {pair[1]}"
    if plain != positionals:
        return f"{plain} positional arguments"
    unknown = {name for name in variables if name.startswith("UV_")} - VARIABLES
    return f"unknown variables {sorted(unknown)}" if unknown else ""


def _note(arguments: list) -> None:
    requirements = ""
    if "-r" in arguments:
        requirements = pathlib.Path(arguments[arguments.index("-r") + 1]).read_text("utf-8")
    line = {
        "arguments": arguments, "env": dict(os.environ), "cwd": os.getcwd(),
        "requirements": requirements,
    }
    with open(HERE / "calls.jsonl", "a", encoding="utf-8") as stream:
        stream.write(json.dumps(line) + "\n")


def _child() -> None:
    """A process of its own, which has to die with this one."""
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    (HERE / "child.pid").write_text(str(child.pid))


def _misbehave(how: str) -> None:
    if how in ("exit1", "exit2"):
        print("error: made-up failure", file=sys.stderr)
        sys.exit(int(how[-1]))
    if how == "no_space":
        print("error: failed to write: No space left on device (os error 28)", file=sys.stderr)
        sys.exit(2)
    if how == "leak":
        print(f"error: proxy {os.environ.get('HTTPS_PROXY')} refused", file=sys.stderr)
        sys.exit(2)
    if how == "hang":
        _child()
        (HERE / "hanging").write_text(str(os.getpid()))
        time.sleep(60)
    if how == "endless":
        while True:
            print("x" * 1000, flush=True)


def _venv(target: pathlib.Path) -> None:
    (target / SITE).mkdir(parents=True)
    pythons = os.environ["UV_PYTHON_INSTALL_DIR"]  # the real one says it here too
    home = pathlib.Path(pythons, "cpython-3.12.14-made-up", "bin")
    (target / "pyvenv.cfg").write_text(f"home = {home}\n", encoding="utf-8")
    (target / INTERPRETER).parent.mkdir(parents=True, exist_ok=True)
    (target / INTERPRETER).write_bytes(b"made-up interpreter")
    (target / INTERPRETER).chmod(0o755)


def _distribution(site: pathlib.Path, name: str, version: str) -> None:
    (site / f"{name.replace('-', '_')}-{version}.dist-info").mkdir(exist_ok=True)


def _install(arguments: list, how: str) -> None:
    venv = pathlib.Path(arguments[arguments.index("--python") + 1]).parents[1]
    site = venv / SITE
    requirements = pathlib.Path(arguments[arguments.index("-r") + 1]).read_text("utf-8")
    for line in requirements.splitlines():
        pin = re.match(r"([a-z0-9-]+)==([^ ]+)", line)
        if pin:
            _distribution(site, pin[1], pin[2])
            (site / f"{pin[1].replace('-', '_')}.py").write_text("VALUE = 1\n")
            continue
        import zipfile
        from urllib.parse import urlsplit
        from urllib.request import url2pathname

        address = line.split(" @ ")[1].split(" ")[0]
        with zipfile.ZipFile(url2pathname(urlsplit(address).path)) as wheel:
            wheel.extractall(site)
    if how == "extra":
        _distribution(site, "stowaway", "9.9")


def main() -> None:
    arguments = sys.argv[1:]
    _note(arguments)
    wrong = refusal(arguments, set(os.environ))
    if wrong:
        print(f"error: {wrong}", file=sys.stderr)
        sys.exit(2)
    step = arguments[0]
    plan = HERE / "behaviour.json"
    how = json.loads(plan.read_text()).get(step, "") if plan.exists() else ""
    _misbehave(how)
    if step == "venv":
        _venv(pathlib.Path(arguments[-1]))
    elif how != "nothing":
        _install(arguments, how)


if __name__ == "__main__":
    main()
