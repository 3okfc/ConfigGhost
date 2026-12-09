"""CAF Identifier Stage 3 (FBLG): Phase I Witness-Guided Semantic Confirmation facade."""

from __future__ import annotations

from typing import Any, Dict, Mapping, Sequence

from .service import recover_from_summary


def recover_implementations(
    pairs: Sequence[Mapping[str, Any]],
    *,
    use_tag_trick: bool = True,
    summary: Mapping[str, Any] | None = None,
) -> Dict[str, Any]:
    if summary is None:
        return {
            "schema_version": "0.1",
            "stage": "fblg.downward",
            "status": "deferred",
            "note": "use stages.fblg.run; summaries come from IDA JSON",
            "trees": [],
        }
    document = recover_from_summary(summary, pairs, tag_assist=use_tag_trick)
    document["stage"] = "fblg.downward"
    return document
