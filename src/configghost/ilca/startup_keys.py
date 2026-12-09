"""Exploitable LCA Analyzer Stage 1 (BGPC): exact startup keys that skip post-dominance after a passing overwrite check."""

from __future__ import annotations

_EXACT_KEYS = frozenset({"wan_ifname", "lan_ifname"})


def _normalized(key: str) -> str:
    return str(key or "").strip().lower()


def is_startup_hardcoded_key(key: str) -> bool:
    lowered = _normalized(key)
    if not lowered or lowered == "unknown":
        return False
    return lowered in _EXACT_KEYS
