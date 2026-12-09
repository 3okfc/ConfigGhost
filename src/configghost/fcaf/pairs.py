"""CAF Identifier Stage 2 (SAI): parses and validates LLM-selected read/write semantic anchor pairs against exported symbols."""

from __future__ import annotations

import re
from typing import Any, Dict, List, Mapping, Sequence, Set

from .symbols import normalize_function_name

PAIR_GET_SET = re.compile(
    r'"get"\s*:\s*"([^"]+)"\s*,\s*"set"\s*:\s*"([^"]+)"',
    re.IGNORECASE,
)
PAIR_SET_GET = re.compile(
    r'"set"\s*:\s*"([^"]+)"\s*,\s*"get"\s*:\s*"([^"]+)"',
    re.IGNORECASE,
)
FUNCTION_NAME_OP = re.compile(
    r'"name"\s*:\s*"([^"]+)"\s*,\s*"operation"\s*:\s*"(get|set)"',
    re.IGNORECASE,
)
FUNCTION_OP_NAME = re.compile(
    r'"operation"\s*:\s*"(get|set)"\s*,\s*"name"\s*:\s*"([^"]+)"',
    re.IGNORECASE,
)


def parse_config_pairs(llm_json: Dict[str, Any], symbol_set: Set[str]) -> List[Dict[str, str]]:
    raw = llm_json.get("config_pairs") or []
    pairs: List[Dict[str, str]] = []
    if not isinstance(raw, list):
        return pairs
    seen: Set[str] = set()
    for item in raw:
        if not isinstance(item, dict):
            continue
        getter = normalize_function_name(item.get("get") or item.get("getter") or "")
        setter = normalize_function_name(item.get("set") or item.get("setter") or "")
        _add(pairs, seen, getter, setter, symbol_set)
    return pairs


def parse_config_anchors(llm_json: Dict[str, Any], symbol_set: Set[str]) -> List[Dict[str, Any]]:
    anchors: List[Dict[str, Any]] = []
    seen: Set[str] = set()
    for pair in parse_config_pairs(llm_json, symbol_set):
        for operation in ("get", "set"):
            _add_function(
                anchors,
                seen,
                pair[operation],
                operation,
                symbol_set,
                origin="llm_pair",
            )
    return anchors


def parse_config_functions(
    llm_json: Dict[str, Any], symbol_set: Set[str]
) -> List[Dict[str, Any]]:
    anchors: List[Dict[str, Any]] = []
    seen: Set[str] = set()
    raw = llm_json.get("config_functions") or llm_json.get("functions") or []
    if isinstance(raw, list):
        for item in raw:
            if not isinstance(item, dict):
                continue
            _add_function(
                anchors,
                seen,
                item.get("name") or item.get("function") or "",
                item.get("operation") or item.get("op") or "",
                symbol_set,
                origin="llm_function",
            )
    raw_pairs = llm_json.get("config_pairs") or []
    if isinstance(raw_pairs, list):
        for item in raw_pairs:
            if not isinstance(item, dict):
                continue
            getter = item.get("get") or item.get("getter") or ""
            setter = item.get("set") or item.get("setter") or ""
            if getter:
                _add_function(
                    anchors, seen, getter, "get", symbol_set, origin="llm_function"
                )
            if setter:
                _add_function(
                    anchors, seen, setter, "set", symbol_set, origin="llm_function"
                )
    return anchors


def salvage_pairs_from_text(text: str, symbol_set: Set[str]) -> List[Dict[str, str]]:
    if not text:
        return []
    found: List[Dict[str, str]] = []
    seen: Set[str] = set()
    for getter, setter in PAIR_GET_SET.findall(text):
        _add(found, seen, getter, setter, symbol_set)
    for setter, getter in PAIR_SET_GET.findall(text):
        _add(found, seen, getter, setter, symbol_set)
    return found


def salvage_anchors_from_text(text: str, symbol_set: Set[str]) -> List[Dict[str, Any]]:
    return parse_config_anchors({"config_pairs": salvage_pairs_from_text(text, symbol_set)}, symbol_set)


def salvage_functions_from_text(text: str, symbol_set: Set[str]) -> List[Dict[str, Any]]:
    if not text:
        return []
    found: List[Dict[str, Any]] = []
    seen: Set[str] = set()
    for name, operation in FUNCTION_NAME_OP.findall(text):
        _add_function(found, seen, name, operation, symbol_set, origin="llm_function")
    for operation, name in FUNCTION_OP_NAME.findall(text):
        _add_function(found, seen, name, operation, symbol_set, origin="llm_function")
    for pair in salvage_pairs_from_text(text, symbol_set):
        _add_function(found, seen, pair["get"], "get", symbol_set, origin="llm_function")
        _add_function(found, seen, pair["set"], "set", symbol_set, origin="llm_function")
    return found


def merge_anchors(
    *groups: Sequence[Mapping[str, Any]],
) -> List[Dict[str, Any]]:
    merged: List[Dict[str, Any]] = []
    seen: Set[str] = set()
    for group in groups:
        for item in group:
            name = normalize_function_name(item.get("name") or "")
            operation = str(item.get("operation") or "").lower()
            if not name or operation not in {"get", "set"}:
                continue
            marker = f"{operation}|{name}"
            if marker in seen:
                continue
            seen.add(marker)
            merged.append(
                {
                    "name": name,
                    "operation": operation,
                    "origin": str(item.get("origin") or "unknown"),
                    "defined": bool(item.get("defined", True)),
                    "confidence": str(item.get("confidence") or item.get("origin") or ""),
                }
            )
    return merged


def anchors_from_pairs(
    pairs: Sequence[Mapping[str, Any]], *, origin: str = "pair"
) -> List[Dict[str, Any]]:
    anchors: List[Dict[str, Any]] = []
    seen: Set[str] = set()
    for pair in pairs:
        for operation in ("get", "set"):
            name = normalize_function_name(pair.get(operation) or "")
            if not name:
                continue
            marker = f"{operation}|{name}"
            if marker in seen:
                continue
            seen.add(marker)
            anchors.append(
                {
                    "name": name,
                    "operation": operation,
                    "origin": str(pair.get("origin") or origin),
                    "defined": True,
                    "confidence": str(pair.get("confidence") or origin),
                }
            )
    return anchors


def _add_function(
    found: List[Dict[str, Any]],
    seen: Set[str],
    name: Any,
    operation: Any,
    symbol_set: Set[str],
    *,
    origin: str,
) -> None:
    cleaned = normalize_function_name(name or "")
    op = str(operation or "").strip().lower()
    if op in {"read", "getter"}:
        op = "get"
    elif op in {"write", "setter"}:
        op = "set"
    if not cleaned or op not in {"get", "set"}:
        return
    if cleaned not in symbol_set:
        return
    marker = f"{op}|{cleaned}"
    if marker in seen:
        return
    seen.add(marker)
    found.append(
        {
            "name": cleaned,
            "operation": op,
            "origin": origin,
            "defined": True,
            "confidence": "llm",
        }
    )


def _add(
    found: List[Dict[str, str]],
    seen: Set[str],
    getter: str,
    setter: str,
    symbol_set: Set[str],
) -> None:
    getter = normalize_function_name(getter)
    setter = normalize_function_name(setter)
    if not getter or not setter or getter == setter:
        return
    if getter not in symbol_set or setter not in symbol_set:
        return
    key = f"{getter}|{setter}"
    if key in seen:
        return
    seen.add(key)
    found.append({"get": getter, "set": setter})
