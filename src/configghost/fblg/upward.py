"""CAF Identifier Stage 3 (FBLG): Phase II Structure-Guided Wrapper Recovery view over recovered FBLG trees."""

from __future__ import annotations

from typing import Any, Dict, Mapping


def recover_wrappers(downward: Mapping[str, Any]) -> Dict[str, Any]:
    trees = list(downward.get("trees") or [])
    return {
        "schema_version": downward.get("schema_version", "0.1"),
        "stage": "fblg.upward",
        "status": downward.get("status", "ok"),
        "note": "upward edges are already in fblg.xlsx; this dict is a view",
        "trees": trees,
        "edges": [
            edge
            for tree in trees
            for edge in tree.get("upward_edges") or []
        ],
    }
