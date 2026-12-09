#!/usr/bin/env python3
"""Exploitable LCA Analyzer (BGPC and SGEC). Prints Table V."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from configghost.ae.commands import main_lca_analyzer


if __name__ == "__main__":
    sys.exit(main_lca_analyzer(repo=ROOT))
