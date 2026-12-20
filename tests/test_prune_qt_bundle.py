from pathlib import Path

import pytest

from tools.prune_qt_bundle import FRAMEWORKS, PLATFORMS, prune


def _fake_bundle(tmp_path: Path) -> tuple[Path, Path]:
    app = tmp_path / "TCP.app"
    (app / "Contents").mkdir(parents=True)
    (app / "Contents/Info.plist").write_text("test")
    package = app / "Contents/Resources/lib/python3.12/PySide6"
    library = package / "Qt/lib"
    platforms = package / "Qt/plugins/platforms"
    platforms.mkdir(parents=True)
    for name in FRAMEWORKS | {"QtLottie.framework", "QtQuickTimeline.framework"}:
        (library / name).mkdir(parents=True)
    for name in PLATFORMS | {"libqminimal.dylib"}:
        (platforms / name).write_text("test")
    (package / "QtCore.abi3.so").write_text("keep")
    (package / "QtWidgets.abi3.so").write_text("keep")
    (package / "QtQuick.abi3.so").write_text("remove")
    (package / "Qt/qml").mkdir()
    return app, package


def test_prunes_unused_qt_and_keeps_required_runtime(tmp_path: Path) -> None:
    app, package = _fake_bundle(tmp_path)
    prune(app)
    assert {p.name for p in (package / "Qt/lib").iterdir()} == FRAMEWORKS
    assert {p.name for p in (package / "Qt/plugins/platforms").iterdir()} == PLATFORMS
    assert (package / "QtCore.abi3.so").is_file()
    assert (package / "QtWidgets.abi3.so").is_file()
    assert not (package / "QtQuick.abi3.so").exists()
    assert not (package / "Qt/qml").exists()


def test_incomplete_layout_fails_before_pruning(tmp_path: Path) -> None:
    app, package = _fake_bundle(tmp_path)
    (package / "Qt/plugins/platforms/libqcocoa.dylib").unlink()
    with pytest.raises(ValueError, match="missing required"):
        prune(app)
    assert (package / "Qt/lib/QtLottie.framework").is_dir()
