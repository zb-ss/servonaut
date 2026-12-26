"""Package resources loaded by the console application at runtime."""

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

# Settings panels are intentionally imported lazily from the static registry so
# one unavailable panel does not prevent the settings shell from opening.
# Keep this limited to the panel package: the standalone policy excludes the
# optional voice runtime and its native dependencies.
hiddenimports = collect_submodules("servonaut.screens.settings.panels")
