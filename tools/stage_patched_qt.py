"""Stage the locally built QtBase libraries in the PySide6 runtime layout."""

import re
import shutil
import subprocess
import sys
from pathlib import Path


FRAMEWORKS = ("QtCore", "QtDBus", "QtGui", "QtWidgets")
PLUGINS = ("libqcocoa.dylib", "libqoffscreen.dylib")


def otool(path: Path, flag: str) -> str:
    return subprocess.check_output(
        ["/usr/bin/otool", "-arch", "arm64", flag, str(path)], text=True
    )


def rpaths(path: Path) -> list[str]:
    return re.findall(r"cmd LC_RPATH\s+cmdsize \d+\s+path (.+?) \(offset", otool(path, "-l"))


def stage(build: Path, qt: Path) -> None:
    libraries = [Path(f"lib/{name}.framework/Versions/A/{name}") for name in FRAMEWORKS]
    plugins = [Path("plugins/platforms") / name for name in PLUGINS]
    available = {f"@rpath/{path.relative_to('lib')}" for path in libraries}

    for path in (*libraries, *plugins):
        original, replacement = qt / path, build / path
        if not original.is_file() or not replacement.is_file():
            raise SystemExit(f"Missing Qt runtime component: {path}")
        ids = otool(original, "-D").splitlines()[1:]
        old_rpaths = rpaths(original)
        if any(not rpath.startswith(("@loader_path/", "@executable_path/")) for rpath in old_rpaths):
            raise SystemExit(f"Unexpected runtime search path in packaged {path}")
        new_rpaths = rpaths(replacement)
        new_ids = otool(replacement, "-D").splitlines()[1:]
        dependencies = [line.strip().split(" (compatibility version", 1)[0]
                        for line in otool(replacement, "-L").splitlines()[1:]]
        unexpected = [
            link for link in dependencies
            if link not in available and link not in new_ids
            and not link.startswith(("/System/Library/", "/usr/lib/"))
        ]
        if unexpected:
            raise SystemExit(f"Unexpected dependency in {path}: {', '.join(unexpected)}")
        options = []
        if ids:
            if len(ids) != 1 or len(new_ids) != 1:
                raise SystemExit(f"Unexpected install name in {path}")
            options.extend(("-id", ids[0]))
        for rpath in new_rpaths:
            if rpath not in old_rpaths:
                options.extend(("-delete_rpath", rpath))
        for rpath in old_rpaths:
            if rpath not in new_rpaths:
                options.extend(("-add_rpath", rpath))
        shutil.copy2(replacement, original)
        if options:
            subprocess.run(["/usr/bin/install_name_tool", *options, str(original)], check=True)
        print(f"Staged {path}")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("Usage: stage_patched_qt.py QT_BUILD_DIR TCP.app")
    qt_root = Path(sys.argv[2]) / "Contents/Resources/lib/python3.12/PySide6/Qt"
    stage(Path(sys.argv[1]), qt_root)
