"""Offline inventory gate."""
import subprocess
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[1]
subprocess.run([sys.executable, '-B', root / 'tools/generate_sbom.py'], check=True)
