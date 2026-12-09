"""Stage loader for Exploitable LCA Analyzer Stage 2 (SGEC) artifacts."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, Mapping

from ..core.artifacts import stub_document


def run(
    wrappers: Mapping[str, Any],
    volatile: Mapping[str, Any],
) -> Dict[str, Any]:
    del wrappers
    source = str(volatile.get("candidates_xlsx") or "")
    if source:
        mined = Path(source).resolve().parent / "vulnerabilities.json"
        if mined.is_file():
            return json.loads(mined.read_text(encoding="utf-8"))
    return stub_document("taint", vulnerabilities=[], filtered=[])
