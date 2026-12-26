"""Package resources loaded by the desktop application at runtime."""

from PyInstaller.utils.hooks import collect_data_files, collect_submodules

datas = collect_data_files(
    "servonaut",
    # A connector's own interpreter runs this script, so it ships as a file.
    include_py_files=True,
    includes=[
        "connectors/supervisor.py",
        # The files of a new project, read by ``connector new``.
        "connectors/kit/template/*.tmpl",
        "connectors/install/runtime-pins.json",
        "*.css",
        "*.tcss",
        "styles/**/*.tcss",
        "styles/cache.json",
        "data/*.txt",
        "locale/**/*.mo",
    ],
)

hiddenimports = [
    *collect_submodules("servonaut.screens.settings.panels"),
    *collect_submodules("servonaut.desktop"),
]
