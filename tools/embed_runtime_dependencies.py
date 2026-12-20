"""Embed CLI dependencies missed by py2app's static import discovery."""
from __future__ import annotations

import importlib.metadata
import importlib.util
from pathlib import Path
import shutil
import sys


PACKAGES = {
    'click': 'click',
    'httpx': 'httpx',
    'httpcore': 'httpcore',
    'anyio': 'anyio',
    'certifi': 'certifi',
    'idna': 'idna',
    'h11': 'h11',
    'openpyxl': 'openpyxl',
    'et_xmlfile': 'et-xmlfile',
    'psutil': 'psutil',
    'typing_extensions': 'typing_extensions',
}


def main(app: Path) -> None:
    destination = app / 'Contents' / 'Resources' / 'lib' / 'python3.12'
    if not destination.is_dir():
        raise RuntimeError(f'Bundled Python runtime not found: {destination}')
    for module_name, distribution_name in PACKAGES.items():
        spec = importlib.util.find_spec(module_name)
        if spec is None or spec.origin is None:
            raise RuntimeError(f'Required dependency not found: {module_name}')
        if spec.submodule_search_locations:
            source = Path(next(iter(spec.submodule_search_locations)))
            shutil.copytree(source, destination / module_name, dirs_exist_ok=True,
                            ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
        else:
            shutil.copy2(spec.origin, destination / Path(spec.origin).name)
        metadata = Path(importlib.metadata.distribution(distribution_name)._path)
        shutil.copytree(metadata, destination / metadata.name, dirs_exist_ok=True)
    # py2app may copy an outdated host CA bundle. Use the same locked certifi
    # bundle for the GUI's default SSL configuration and the bundled CLI.
    certifi_bundle = destination / 'certifi' / 'cacert.pem'
    openssl_directory = app / 'Contents' / 'Resources' / 'openssl.ca'
    if not certifi_bundle.is_file() or not openssl_directory.is_dir():
        raise RuntimeError('Bundled CA certificate paths are unavailable')
    shutil.copy2(certifi_bundle, openssl_directory / 'cert.pem')
    print(f'Embedded {len(PACKAGES)} CLI runtime dependencies in {destination}', flush=True)


if __name__ == '__main__':
    main(Path(sys.argv[1]))
