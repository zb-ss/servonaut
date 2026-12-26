"""A package index on this computer, in the simple-index layout.

It holds the requirements of the journeys' connector as two small wheels
written here by hand. ``/simple/<name>/`` lists a project's files with their
hashes and ``/files/<file name>`` serves them.
"""

from __future__ import annotations

import hashlib
import io
import zipfile
from dataclasses import dataclass

from aiohttp import web

from e2e.harness.loopback import LoopbackServer


@dataclass(frozen=True)
class Wheel:
    name: str  # as a lock file names it
    version: str
    data: bytes

    @property
    def filename(self) -> str:
        return f"{self.name.replace('-', '_')}-{self.version}-py3-none-any.whl"

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.data).hexdigest()


def zipped(files: dict[str, bytes]) -> bytes:
    """The bytes of a wheel holding *files*."""
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        for name, content in files.items():
            entry = zipfile.ZipInfo(name, (2027, 1, 1, 0, 0, 0))
            entry.external_attr = 0o100644 << 16
            archive.writestr(entry, content)
    return stream.getvalue()


def _wheel(name: str, version: str) -> Wheel:
    module = name.replace("-", "_")
    info = f"{module}-{version}.dist-info"
    return Wheel(name, version, zipped({
        f"{module}.py": f"VERSION = {version!r}\n".encode(),
        f"{info}/METADATA": f"Name: {name}\nVersion: {version}\n".encode(),
        f"{info}/WHEEL": b"Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
        f"{info}/RECORD": b"",
    }))


#: What the connector's lock file pins, in its order.
WHEELS = (_wheel("acme-helper", "1.0.0"), _wheel("acme-units", "2.1.0"))


def lock_file() -> bytes:
    """The connector's lock file, with the hashes of these wheels."""
    return "".join(
        f"{wheel.name}=={wheel.version} \\\n    --hash=sha256:{wheel.sha256}\n"
        for wheel in WHEELS
    ).encode("ascii")


class FakePackageIndex(LoopbackServer):
    """Serves :data:`WHEELS`; ``paths`` lists what was asked for."""

    NAME = "fake-package-index"

    def __init__(self) -> None:
        super().__init__()
        self.paths: list[str] = []

    @property
    def index_url(self) -> str:
        return f"http://127.0.0.1:{self.port}/simple"

    def build_app(self) -> web.Application:
        app = web.Application()
        app.router.add_get("/simple/{name}/", self._project)
        app.router.add_get("/files/{filename}", self._file)
        return app

    async def _project(self, request: web.Request) -> web.Response:
        name = request.match_info["name"]
        self.paths.append(request.path)
        links = "".join(
            f'<a href="../../files/{w.filename}#sha256={w.sha256}">{w.filename}</a>\n'
            for w in WHEELS if w.name == name
        )
        if not links:
            raise web.HTTPNotFound()
        return web.Response(text=links, content_type="text/html")

    async def _file(self, request: web.Request) -> web.Response:
        self.paths.append(request.path)
        for wheel in WHEELS:
            if wheel.filename == request.match_info["filename"]:
                return web.Response(body=wheel.data)
        raise web.HTTPNotFound()
