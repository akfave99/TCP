"""Sign embedded Mach-O files under py2app Resources before sealing the app."""
import os
import subprocess
import sys
from pathlib import Path

root = Path(sys.argv[1]) / "Contents" / "Resources"
identity = os.environ.get("TCP_SIGN_IDENTITY", "-")
signature_options = ["--timestamp=none"] if identity == "-" else ["--options", "runtime", "--timestamp"]
magics = {b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca", b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca"}
files = []
for path in root.rglob("*"):
    if path.is_file() and not path.is_symlink():
        with path.open("rb") as f:
            if f.read(4) in magics:
                files.append(path)
print(f"Signing {len(files)} embedded binaries", flush=True)
for path in files:
    p = subprocess.run(
        ["/usr/bin/codesign", "--force", "--sign", identity, *signature_options, str(path)],
        capture_output=True,
        text=True,
    )
    if p.returncode:
        print(f"FAILED {path}: {p.stderr}", flush=True)
        sys.exit(p.returncode)
print("Embedded binaries signed", flush=True)
