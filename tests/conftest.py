"""Test path setup.

Puts the shared layer and the security_scanner package on sys.path so tests can
import them the same way the Lambda runtime does (layer at /opt/python).
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

for p in (
    ROOT / "layers" / "common" / "python",
    ROOT / "functions" / "security_scanner",
):
    sp = str(p)
    if sp not in sys.path:
        sys.path.insert(0, sp)
