"""Build the experimental desktop bundle from the isolated packaging directory."""
import os
import runpy
from pathlib import Path

os.chdir(Path(__file__).resolve().parent / "desktop")
runpy.run_path("setup.py", run_name="__main__")
