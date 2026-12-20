from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import subprocess
import sys


def test_bundled_cli_dependencies_are_importable_without_site_packages(tmp_path):
    root = Path(__file__).resolve().parent.parent
    spec = importlib.util.spec_from_file_location('embed_dependencies', root / 'tools/embed_runtime_dependencies.py')
    module = importlib.util.module_from_spec(spec)
    assert spec.loader
    spec.loader.exec_module(module)
    runtime = tmp_path / 'TCP.app/Contents/Resources/lib/python3.12'
    runtime.mkdir(parents=True)
    ca_dir = runtime.parent.parent / 'openssl.ca'
    ca_dir.mkdir()
    (ca_dir / 'cert.pem').write_text('stale host certificate bundle')
    module.main(tmp_path / 'TCP.app')
    assert (ca_dir / 'cert.pem').read_bytes() == (runtime / 'certifi/cacert.pem').read_bytes()
    code = ('import sys; sys.path.insert(0, sys.argv[1]); '
            'import click, httpx, httpcore, anyio, certifi, idna, h11, openpyxl, et_xmlfile, psutil, typing_extensions; '
            'assert psutil.pid_exists(1); assert certifi.where()')
    proc = subprocess.run([sys.executable, '-S', '-c', code, str(runtime)],
                          capture_output=True, text=True, env={**os.environ, 'PYTHONDONTWRITEBYTECODE': '1'})
    assert proc.returncode == 0, proc.stderr
