#!/usr/bin/env python3
"""Static-analysis runtime (CCL, SAI, FBLG, BGPC, and SGEC). Prints Table VII."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from configghost.ae.commands import main_runtime


if __name__ == "__main__":
    sys.exit(main_runtime(repo=ROOT))
