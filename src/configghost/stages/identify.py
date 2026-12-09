"""Stage wrapper for CAF Identifier Stage 2 (SAI)."""

from __future__ import annotations

from pathlib import Path

from ..fcaf.identify import identify_from_candidates
from ..fcaf.llm import LlmCall
from ..core.config import LLMConfig
from ..report import pairs_xlsx


def run(
    candidates_xlsx: str | Path,
    llm: LLMConfig,
    output_xlsx: str | Path,
    *,
    llm_call: LlmCall | None = None,
) -> Path:
    document = identify_from_candidates(candidates_xlsx, llm, llm_call=llm_call)
    return pairs_xlsx.write(output_xlsx, document)
