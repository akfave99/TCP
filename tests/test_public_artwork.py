"""Protect the distributable artwork from the retired private portrait."""

from pathlib import Path
from runpy import run_path
from unittest.mock import patch


def test_desktop_build_only_includes_public_artwork() -> None:
    project = Path(__file__).resolve().parent.parent
    with patch("setuptools.setup") as setup:
        run_path(str(project / "desktop" / "setup.py"))

    kwargs = setup.call_args.kwargs
    asset_files = [
        source
        for destination, sources in kwargs["data_files"]
        if destination.startswith("assets")
        for source in sources
    ]
    bundle_icon = kwargs["options"]["py2app"]["iconfile"]
    assert asset_files
    for source in [*asset_files, bundle_icon]:
        actual = (project / "desktop" / source).resolve()
        assert actual.is_file()
        assert actual.is_relative_to(project / "assets" / "public")
        assert "portrait" not in actual.name.lower()
    assert (project / "assets/public/TCP.icns").read_bytes()[:4] == b"icns"
