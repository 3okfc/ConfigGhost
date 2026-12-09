"""Exploitable LCA Analyzer Stage 1 (BGPC): resolves specialized startup dispatch targets from the CCL boot model."""

from __future__ import annotations

from pathlib import PurePosixPath
from typing import Optional, Sequence

STRSTR_FUNCS = {"strstr", "strcasestr"}
CMP_FUNCS = {"strcmp", "strncmp", "strcasecmp", "strncasecmp"}
MODE_TEST_FUNCS = STRSTR_FUNCS | CMP_FUNCS
NVRAM_MATCH_FUNCS = {"acosNvramConfig_match"}
READ_BD_TRUE_MATCHES = {("wireless_restart", "1")}
SKIP_CALLEES = MODE_TEST_FUNCS | NVRAM_MATCH_FUNCS | {"basename", "dirname"}


def normalize_callee(name: str) -> str:
    raw = (name or "").strip()
    raw = raw.lstrip(".")
    raw = raw.split("@")[0]
    return raw.lstrip("_")


def invocation_basename(value: str) -> str:
    text = (value or "").strip()
    if not text:
        return ""
    return PurePosixPath(text.replace("\\", "/")).name


def invocation_words(mode: str) -> list[str]:
    words: list[str] = []
    for part in (mode or "").split():
        name = invocation_basename(part).lower()
        if name:
            words.append(name)
    return words


def literal_matches_mode(literal: str, mode: str) -> bool:
    needle = invocation_basename(literal).lower()
    words = invocation_words(mode)
    if not needle or not words:
        return False
    return needle == words[0]


def literal_matches_argument(literal: str, mode: str) -> bool:
    needle = invocation_basename(literal).lower()
    words = invocation_words(mode)
    if not needle or not words:
        return False
    return needle in words


def nvram_match_truth(callee: str, literals: Sequence[str], mode: str) -> Optional[bool]:
    if normalize_callee(callee) not in NVRAM_MATCH_FUNCS:
        return None
    if invocation_words(mode)[:1] != ["read_bd"]:
        return None
    if len(literals) < 2:
        return None
    if (literals[0], literals[1]) in READ_BD_TRUE_MATCHES:
        return True
    return None


def call_return_truth(callee: str, literals: Sequence[str], mode: str) -> Optional[bool]:
    name = normalize_callee(callee)
    if name in STRSTR_FUNCS:
        matched = any(literal_matches_mode(item, mode) for item in literals)
        return bool(matched)
    if name in CMP_FUNCS:
        matched = any(literal_matches_argument(item, mode) for item in literals)
        return False if matched else True
    return None


def invert_truth(value: Optional[bool]) -> Optional[bool]:
    if value is None:
        return None
    return not value


def equals_zero(value: Optional[bool]) -> Optional[bool]:
    return invert_truth(value)
