"""The packer: the same bytes everywhere, and nothing repaired."""

from __future__ import annotations

import ast
import hashlib
import io
import os
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from servonaut.connectors import packer
from servonaut.connectors.packer import PackError, pack_folder

# The bytes of "pack 1". If this changes, the format is "pack 2": an old commit
# must keep its hash.
GOLDEN = "7c37bca06077377b7a2f4d4e174415141c9ba9c1f3dfd8b481e162ec710623ed"
MANIFEST = b'''version = "0.1.0"
summary = "Servers of an example."
[runtime]
module = "acme_cloud"
python = ">=3.11"
'''
LOCK = f"examplehttp==1.2.3 \\\n    --hash=sha256:{'b' * 64}\n".encode()
FILES = {
    "src/acme_cloud/__init__.py": b"",
    "src/acme_cloud/__main__.py": b"print(1)\n",
    "src/acme_cloud/connector.toml": MANIFEST,
    "LICENSE": b"made up\n",
    "requirements.lock": LOCK,
    "README.md": b"not packed\n",
}
SCRIPT = (
    "import hashlib, pathlib, runpy, sys\n"
    "sys.path.insert(0, sys.argv[3])\n"
    "packed = runpy.run_path(sys.argv[1])['pack_folder'](pathlib.Path(sys.argv[2]))\n"
    "print(hashlib.sha256(packed.wheel).hexdigest())\n"
)


def write(folder: Path, files: dict = FILES) -> Path:
    for name, content in files.items():
        (folder / name).parent.mkdir(parents=True, exist_ok=True)
        (folder / name).write_bytes(content)
    return folder


def digest(folder: Path) -> str:
    return hashlib.sha256(pack_folder(folder).wheel).hexdigest()


def test_the_bytes_of_pack_1_are_fixed(tmp_path):
    assert digest(write(tmp_path)) == GOLDEN


def test_what_the_wheel_holds_and_how(tmp_path):
    with zipfile.ZipFile(io.BytesIO(pack_folder(write(tmp_path)).wheel)) as wheel:
        dist = "acme_cloud-0.1.0.dist-info"
        assert wheel.testzip() is None
        assert wheel.namelist() == [
            "acme_cloud/__init__.py", "acme_cloud/__main__.py",
            "acme_cloud/connector.toml", f"{dist}/licenses/LICENSE",
            f"{dist}/METADATA", f"{dist}/WHEEL", f"{dist}/RECORD",
        ]
        assert "Requires-Dist: examplehttp==1.2.3\n" in wheel.read(f"{dist}/METADATA").decode()
        for info in wheel.infolist():
            assert info.compress_type == zipfile.ZIP_STORED
            assert info.date_time == (1980, 1, 1, 0, 0, 0)
            assert info.external_attr >> 16 == 0o100644 and not info.extra


def test_another_folder_time_mode_and_locale_give_the_same_bytes(tmp_path):
    folder = write(tmp_path / "other" / "place")
    for path in folder.rglob("*.py"):
        os.utime(path, (0, 2_000_000_000))
        path.chmod(0o700)
    environment = {"LANG": "C", "LC_ALL": "C", "TZ": "Asia/Tokyo"}
    if os.name == "nt":
        environment["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
    ran = subprocess.run(
        [
            sys.executable, "-I", "-c", SCRIPT, packer.__file__, str(folder),
            str(Path(packer.__file__).parents[2]),
        ],
        env=environment, capture_output=True, text=True, timeout=60, check=True,
    )
    assert ran.stdout.strip() == GOLDEN


def test_the_packer_needs_the_standard_library_and_the_rules_only():
    tree = ast.parse(Path(packer.__file__).read_text(encoding="utf-8"))
    named = {
        alias.name for node in ast.walk(tree) if isinstance(node, ast.Import)
        for alias in node.names
    } | {node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
    fallback = [
        node for node in tree.body
        if isinstance(node, ast.If) and "version_info" in ast.unparse(node.test)
    ]
    assert [ast.unparse(line) for node in fallback for line in node.orelse] == [
        "import tomli as tomllib",
    ]
    assert {name for name in named if name.startswith("servonaut")} == {
        "servonaut.connectors",
    }
    others = {name.partition(".")[0] for name in named} - {"tomli", "tomllib", "servonaut"}
    assert others <= set(sys.stdlib_module_names)


@pytest.mark.parametrize("change, message", [
    ({"src/acme_cloud/con.py": b""}, "can't be packed"),
    ({"src/other/__init__.py": b""}, "second package"),
    ({"requirements.lock": b"examplehttp\n"}, "not a pin with hashes"),
])
def test_nothing_is_repaired(tmp_path, change, message):
    with pytest.raises(PackError, match=message):
        pack_folder(write(tmp_path, {**FILES, **change}))


@pytest.mark.skipif(os.name == "nt", reason="Links need a right of their own there.")
def test_a_link_is_refused(tmp_path):
    folder = write(tmp_path)
    (folder / "src/acme_cloud/link.py").symlink_to(folder / "README.md")
    with pytest.raises(PackError, match="link or a special file"):
        pack_folder(folder)


def packed(files: dict) -> bytes:
    return packer.pack(
        files, module="acme_cloud", version="0.1.0", summary="Servers of an example.",
        requires_python=">=3.11",
    )


@pytest.mark.parametrize("change, message", [
    ({"src/acme_cloud/a.py": b"", "src/acme_cloud/A.py": b""}, "apart from case"),
    ({"src/acme_cloud/__pycache__/a.pyc": b""}, "Remove every __pycache__ folder"),
    ({f"src/acme_cloud/m{number}.py": b"" for number in range(packer.MAX_FILES)},
     "at most 5000 files"),
    ({"src/acme_cloud/large.bin": bytes(packer.MAX_WHEEL_BYTES)}, "16777216 bytes"),
], ids=["case", "pycache", "files", "size"])
def test_what_the_format_never_packs(change, message):
    with pytest.raises(PackError, match=message):
        packed({**FILES, **change})


@pytest.mark.parametrize("name, message", [
    ("src/acme_cloud/.DS_Store", "a name may not begin with a dot"),
    ("src/acme_cloud/aux.py", "'aux.py' is a device name on Windows"),
    ("src/acme_cloud/two words.py", "Use letters, digits"),
])
def test_the_message_says_what_is_wrong_with_a_name(name, message):
    with pytest.raises(PackError, match=message):
        packed({**FILES, name: b""})
