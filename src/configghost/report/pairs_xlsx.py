"""Workbook serializer for SAI semantic anchor pairs (config_pairs.xlsx)."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Mapping, Sequence

from openpyxl import load_workbook

from .xlsx import write_workbook

SUMMARY_HEADERS = (
    "candidates_xlsx",
    "filesystem_root",
    "model",
    "status",
    "binaries",
    "with_symbols",
    "analyzed",
    "pair_count",
    "anchor_count",
    "imported_api_count",
    "skipped_no_symbols",
    "skipped_no_key",
    "skipped_blacklisted",
    "skipped_uses_fblg_lib",
    "salvaged_binaries",
)

PAIR_HEADERS = (
    "binary",
    "rel_path",
    "category",
    "origin",
    "get",
    "set",
    "path",
)

ANCHOR_HEADERS = (
    "binary",
    "rel_path",
    "category",
    "origin",
    "name",
    "operation",
    "anchor_origin",
    "defined",
    "confidence",
    "path",
)

IMPORTED_HEADERS = (
    "binary",
    "rel_path",
    "category",
    "name",
    "operation",
    "provider",
    "key_param",
    "value_param",
    "result_channel",
    "budget",
    "path",
)

BINARY_HEADERS = (
    "binary",
    "rel_path",
    "category",
    "origin",
    "symbol_count",
    "defined_count",
    "imported_count",
    "llm_analyzed",
    "pair_count",
    "anchor_count",
    "imported_api_count",
    "salvaged",
    "error",
    "path",
)

STAT_KEYS = (
    "binaries",
    "with_symbols",
    "analyzed",
    "pair_count",
    "anchor_count",
    "imported_api_count",
    "skipped_no_symbols",
    "skipped_no_key",
    "skipped_blacklisted",
    "skipped_uses_fblg_lib",
    "salvaged_binaries",
)


def _cell(value: Any) -> str:
    if value is None:
        return ""
    return str(value)


def _bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return _cell(value).strip().lower() in {"true", "1", "yes"}


def _int(value: Any, default: int = 0) -> int:
    if value is None or value == "":
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _sheet_maps(workbook, title: str, headers: Sequence[str]) -> List[Dict[str, Any]]:
    if title not in workbook.sheetnames:
        return []
    sheet = workbook[title]
    rows = list(sheet.iter_rows(values_only=True))
    if not rows:
        return []
    names = [_cell(name) for name in rows[0]]
    maps: List[Dict[str, Any]] = []
    for row in rows[1:]:
        record = {
            header: (row[index] if index < len(row) else None)
            for index, header in enumerate(names)
        }
        if not any(record.get(header) not in (None, "") for header in headers):
            continue
        maps.append(record)
    return maps


def write(path: str | Path, document: Mapping[str, Any]) -> Path:
    stats = document.get("stats") or {}
    sheets: Sequence[tuple[str, Sequence[str], List[List[Any]]]] = (
        (
            "summary",
            SUMMARY_HEADERS,
            [
                [
                    document.get("candidates_xlsx", ""),
                    document.get("filesystem_root", ""),
                    document.get("model", ""),
                    document.get("status", ""),
                    *[stats.get(key, 0) for key in STAT_KEYS],
                ]
            ],
        ),
        (
            "pairs",
            PAIR_HEADERS,
            [
                [item.get(header, "") for header in PAIR_HEADERS]
                for item in document.get("config_pairs") or []
            ],
        ),
        (
            "anchors",
            ANCHOR_HEADERS,
            [
                [item.get(header, "") for header in ANCHOR_HEADERS]
                for item in document.get("config_anchors") or []
            ],
        ),
        (
            "imported_apis",
            IMPORTED_HEADERS,
            [
                [item.get(header, "") for header in IMPORTED_HEADERS]
                for item in document.get("imported_config_apis") or []
            ],
        ),
        (
            "binaries",
            BINARY_HEADERS,
            [
                [item.get(header, "") for header in BINARY_HEADERS]
                for item in document.get("binaries") or []
            ],
        ),
    )
    return write_workbook(path, sheets)


def load(path: str | Path) -> Dict[str, Any]:
    source = Path(path)
    workbook = load_workbook(source, read_only=True, data_only=True)
    try:
        summary_rows = _sheet_maps(workbook, "summary", SUMMARY_HEADERS)
        pair_rows = _sheet_maps(workbook, "pairs", PAIR_HEADERS)
        anchor_rows = _sheet_maps(workbook, "anchors", ANCHOR_HEADERS)
        imported_rows = _sheet_maps(workbook, "imported_apis", IMPORTED_HEADERS)
        binary_rows = _sheet_maps(workbook, "binaries", BINARY_HEADERS)
    finally:
        workbook.close()
    summary = summary_rows[0] if summary_rows else {}
    pairs = [
        {
            "binary": _cell(row.get("binary")),
            "rel_path": _cell(row.get("rel_path")),
            "category": _cell(row.get("category")),
            "origin": _cell(row.get("origin")),
            "get": _cell(row.get("get")),
            "set": _cell(row.get("set")),
            "path": _cell(row.get("path")),
        }
        for row in pair_rows
        if _cell(row.get("get")) or _cell(row.get("set"))
    ]
    anchors = [
        {
            "binary": _cell(row.get("binary")),
            "rel_path": _cell(row.get("rel_path")),
            "category": _cell(row.get("category")),
            "origin": _cell(row.get("origin")),
            "name": _cell(row.get("name")),
            "operation": _cell(row.get("operation")),
            "anchor_origin": _cell(row.get("anchor_origin")),
            "defined": _bool(row.get("defined")) if row.get("defined") not in (None, "") else True,
            "confidence": _cell(row.get("confidence")),
            "path": _cell(row.get("path")),
        }
        for row in anchor_rows
        if _cell(row.get("name")) and _cell(row.get("operation"))
    ]
    if not anchors:
        for pair in pairs:
            for operation in ("get", "set"):
                name = pair.get(operation) or ""
                if not name:
                    continue
                anchors.append(
                    {
                        "binary": pair["binary"],
                        "rel_path": pair["rel_path"],
                        "category": pair["category"],
                        "origin": pair["origin"],
                        "name": name,
                        "operation": operation,
                        "anchor_origin": "pair",
                        "defined": True,
                        "confidence": "pair",
                        "path": pair["path"],
                    }
                )
    imported = [
        {
            "binary": _cell(row.get("binary")),
            "rel_path": _cell(row.get("rel_path")),
            "category": _cell(row.get("category")),
            "name": _cell(row.get("name")),
            "operation": _cell(row.get("operation")),
            "provider": _cell(row.get("provider")),
            "key_param": _int(row.get("key_param")),
            "value_param": _int(row.get("value_param")),
            "result_channel": _cell(row.get("result_channel")),
            "budget": _int(row.get("budget")),
            "path": _cell(row.get("path")),
        }
        for row in imported_rows
        if _cell(row.get("name"))
    ]
    binaries = [
        {
            "binary": _cell(row.get("binary")),
            "rel_path": _cell(row.get("rel_path")),
            "category": _cell(row.get("category")),
            "origin": _cell(row.get("origin")),
            "symbol_count": _int(row.get("symbol_count")),
            "defined_count": _int(row.get("defined_count"), _int(row.get("symbol_count"))),
            "imported_count": _int(row.get("imported_count")),
            "llm_analyzed": _bool(row.get("llm_analyzed")),
            "pair_count": _int(row.get("pair_count")),
            "anchor_count": _int(row.get("anchor_count")),
            "imported_api_count": _int(row.get("imported_api_count")),
            "salvaged": _bool(row.get("salvaged")),
            "error": _cell(row.get("error")),
            "path": _cell(row.get("path")),
        }
        for row in binary_rows
    ]
    stats = {key: _int(summary.get(key)) for key in STAT_KEYS}
    if not stats.get("anchor_count"):
        stats["anchor_count"] = len(anchors)
    if not stats.get("imported_api_count"):
        stats["imported_api_count"] = len(imported)
    return {
        "schema_version": "0.2",
        "stage": "identify",
        "status": _cell(summary.get("status")) or "ok",
        "candidates_xlsx": _cell(summary.get("candidates_xlsx")),
        "filesystem_root": _cell(summary.get("filesystem_root")),
        "model": _cell(summary.get("model")),
        "config_pairs": pairs,
        "config_anchors": anchors,
        "imported_config_apis": imported,
        "binaries": binaries,
        "stats": stats,
        "source_xlsx": str(source.resolve()),
    }
