"""Stage wrapper for CAF Identifier Stage 1 (CCL)."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict

from ..firmware import extract_candidates


def run(input_path: str | Path, output_dir: str | Path, extract_tool: str) -> Dict[str, Any]:
    document = extract_candidates(input_path, output_dir, extract_tool)
    document["output_dir"] = str(Path(output_dir).resolve())
    return document
