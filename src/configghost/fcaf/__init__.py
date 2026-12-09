"""CAF Identifier Stage 2: LLM-assisted Semantic Anchor Identification (SAI, Section III-C)."""

from .config_apis import ConfigApiRegistry
from .identify import identify_from_candidates
from .pairs import (
    parse_config_anchors,
    parse_config_functions,
    parse_config_pairs,
    salvage_pairs_from_text,
)
from .symbols import extract_function_symbols, normalize_function_name

__all__ = [
    "ConfigApiRegistry",
    "extract_function_symbols",
    "identify_from_candidates",
    "normalize_function_name",
    "parse_config_anchors",
    "parse_config_functions",
    "parse_config_pairs",
    "salvage_pairs_from_text",
]
