import os
import sys
from pathlib import Path

sys.dont_write_bytecode = True
resource = os.environ.get("RESOURCEPATH")
if resource:
    sys.path.insert(0, str(Path(resource) / "tcp_source"))
    sys.path.insert(0, str(Path(resource) / "desktop_source"))

from app import main

if __name__ == "__main__":
    main()
