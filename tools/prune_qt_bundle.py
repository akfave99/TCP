"""Retain only the Qt components used by the TCP Widgets interface.

Run on a disposable py2app build before signing. The upstream wheel contains
many optional modules and tools, including GPL-only Qt modules, that the app
does not use. The final bundle must still be audited and tested after pruning.
"""
from __future__ import annotations

import argparse
from pathlib import Path
import shutil


FRAMEWORKS = {"QtCore.framework", "QtGui.framework", "QtWidgets.framework", "QtDBus.framework"}
QT_BINDINGS = {"QtCore", "QtGui", "QtWidgets"}
PLATFORMS = {"libqcocoa.dylib", "libqoffscreen.dylib"}


def _remove(path: Path) -> None:
    if path.is_dir() and not path.is_symlink():
        shutil.rmtree(path)
    else:
        path.unlink()


def prune(app: Path) -> None:
    if app.suffix != ".app" or not (app / "Contents" / "Info.plist").is_file():
        raise ValueError("expected a built .app bundle with Contents/Info.plist")
    runtimes = list((app / "Contents/Resources/lib").glob("python3.*/PySide6"))
    if len(runtimes) != 1:
        raise ValueError(f"expected exactly one PySide6 runtime, found {len(runtimes)}")
    package = runtimes[0]
    qt = package / "Qt"
    library = qt / "lib"
    plugins = qt / "plugins"
    if not FRAMEWORKS.issubset({p.name for p in library.iterdir()}):
        raise ValueError("Qt framework layout is missing required components")
    if not PLATFORMS.issubset({p.name for p in (plugins / 'platforms').iterdir()}):
        raise ValueError("Qt platform plugin layout is missing required components")

    removed = 0
    for path in library.iterdir():
        if path.name not in FRAMEWORKS:
            _remove(path)
            removed += 1
    for path in qt.iterdir():
        if path.name not in {"lib", "plugins"}:
            _remove(path)
            removed += 1
    for path in plugins.iterdir():
        if path.name != "platforms":
            _remove(path)
            removed += 1
    for path in (plugins / "platforms").iterdir():
        if path.name not in PLATFORMS:
            _remove(path)
            removed += 1
    for path in package.iterdir():
        if path.name.startswith("Qt") and path.suffix in {".so", ".pyi"}:
            if path.name.split(".", 1)[0] not in QT_BINDINGS:
                _remove(path)
                removed += 1
    for name in ("Assistant.app", "Designer.app", "Linguist.app", "doc", "glue",
                 "include", "lib", "scripts", "typesystems", "lrelease", "lupdate",
                 "qmlformat", "qmllint", "qmlls", "svgtoqml"):
        path = package / name
        if path.exists() or path.is_symlink():
            _remove(path)
            removed += 1
    for path in package.glob("libpyside6qml*.dylib"):
        _remove(path)
        removed += 1
    print(f"Pruned {removed} unused Qt entries; kept {', '.join(sorted(FRAMEWORKS))}.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", type=Path)
    prune(parser.parse_args().app)
