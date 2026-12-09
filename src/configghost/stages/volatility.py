"""Stage loader for Exploitable LCA Analyzer Stage 1 (BGPC) artifacts."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, Mapping

from ..core.artifacts import stub_document
from ..report.candidates_xlsx import load


def run(
    wrappers: Mapping[str, Any],
    candidates_xlsx: str | Path,
) -> Dict[str, Any]:
    del wrappers
    workbook = Path(candidates_xlsx).resolve()
    mined = workbook.parent / "pruning.json"
    if mined.is_file():
        return json.loads(mined.read_text(encoding="utf-8"))
    candidates = load(workbook)
    boot_model = candidates.get("boot_model") or {}
    return stub_document(
        "volatility",
        volatile_keys=[],
        results=[],
        candidates_xlsx=str(workbook),
        boot_entries=len(boot_model.get("entries") or []),
    )
