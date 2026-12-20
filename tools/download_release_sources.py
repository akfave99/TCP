"""Download and verify source archives for TCP's bundled dependencies."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import tempfile
import tomllib
import urllib.request


ROOT = Path(__file__).resolve().parent.parent
DESTINATION = ROOT / "release" / "source"
QT_SOURCES = {
    "qtbase-everywhere-src-6.12.1.tar.xz": (
        "https://download.qt.io/official_releases/qt/6.12/6.12.1/submodules/qtbase-everywhere-src-6.12.1.tar.xz",
        "cd837bb9fd631e20439a04eaa0c2f252f19ad92fdf5adf10229d0fbc2fab2d53",
    ),
    "pyside-setup-everywhere-src-6.12.1.tar.xz": (
        "https://download.qt.io/official_releases/QtForPython/pyside6/PySide6-6.12.1-src/pyside-setup-everywhere-src-6.12.1.tar.xz",
        "0aa1cc6fccad1a3d326c01a793597d2c7cc9c81a9da2c2dd37e5d0bab04f2300",
    ),
}
PYTHON_SOURCES = {
    "anyio", "certifi", "et-xmlfile", "openpyxl", "pyobjc-core",
    "pyobjc-framework-cocoa", "pyobjc-framework-security",
    "pyobjc-framework-usernotifications", "setuptools", "sqlcipher3", "typing-extensions",
}


def digest(path: Path) -> str:
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def fetch(name: str, url: str, expected: str) -> None:
    target = DESTINATION / name
    if target.is_file():
        if digest(target) != expected:
            raise RuntimeError(f"Existing source archive has the wrong checksum: {target}")
        print(f"Verified {name}")
        return
    fd, temp_name = tempfile.mkstemp(prefix=".download-", dir=DESTINATION)
    temporary = Path(temp_name)
    try:
        with os.fdopen(fd, "wb") as output, urllib.request.urlopen(url, timeout=120) as response:
            while chunk := response.read(1024 * 1024):
                output.write(chunk)
        if digest(temporary) != expected:
            raise RuntimeError(f"Downloaded source archive has the wrong checksum: {name}")
        temporary.replace(target)
    finally:
        temporary.unlink(missing_ok=True)
    print(f"Downloaded and verified {name}")


def main() -> None:
    DESTINATION.mkdir(parents=True, exist_ok=True)
    for name, (url, sha256) in QT_SOURCES.items():
        fetch(name, url, sha256)
    with (ROOT / "uv.lock").open("rb") as source:
        lock = tomllib.load(source)
    versions = {p["name"]: p["version"] for p in lock["package"]}
    for name in ("pyside6-essentials", "shiboken6"):
        if versions.get(name) != "6.12.1":
            raise RuntimeError(f"Update the pinned Qt source archives for {name} {versions.get(name)}")
    found = set()
    for package in lock["package"]:
        name = package["name"]
        if name not in PYTHON_SOURCES:
            continue
        info = package.get("sdist")
        if not info or not info["hash"].startswith("sha256:"):
            raise RuntimeError(f"No pinned source archive for {name}")
        url = info["url"]
        fetch(url.rsplit("/", 1)[-1], url, info["hash"].removeprefix("sha256:"))
        found.add(name)
    if missing := PYTHON_SOURCES - found:
        raise RuntimeError(f"Source archives missing from lockfile: {sorted(missing)}")
    archives = sorted(p for p in DESTINATION.iterdir() if p.name.endswith((".tar.gz", ".tar.xz")))
    (DESTINATION / "SHA256SUMS").write_text(
        "".join(f"{digest(path)}  {path.name}\n" for path in archives), encoding="utf-8",
    )


if __name__ == "__main__":
    main()
