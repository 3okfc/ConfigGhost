"""Workbook serializer for recovered FBLG trees, members, and edges (fblg.xlsx)."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Mapping, Sequence

from openpyxl import load_workbook

from .xlsx import write_workbook

SUMMARY_HEADERS = (
    "candidates_xlsx",
    "pairs_xlsx",
    "status",
    "binaries",
    "with_pairs",
    "analyzed",
    "trees",
    "confirmed_trees",
    "members",
    "downward_edges",
    "upward_edges",
    "skipped_no_pairs",
    "skipped_no_file",
    "skipped_no_ida",
    "skipped_blacklisted",
)

TREE_HEADERS = (
    "binary",
    "rel_path",
    "operation",
    "anchor",
    "root",
    "root_addr",
    "inherited_kappa",
    "confirmed",
    "members",
    "downward_edges",
    "upward_edges",
    "path",
)

MEMBER_HEADERS = (
    "binary",
    "operation",
    "anchor",
    "name",
    "addr",
    "kind",
    "atomic_tag",
    "inherited_tag",
    "kappa",
    "inherited_kappa",
    "is_root",
)

EDGE_HEADERS = (
    "binary",
    "operation",
    "anchor",
    "phase",
    "caller",
    "callee",
    "caller_kappa",
    "callee_kappa",
    "inherited_kappa",
)

BINARY_HEADERS = (
    "binary",
    "rel_path",
    "category",
    "pair_count",
    "tree_count",
    "status",
    "error",
    "path",
)

STAT_KEYS = (
    "binaries",
    "with_pairs",
    "analyzed",
    "trees",
    "confirmed_trees",
    "members",
    "downward_edges",
    "upward_edges",
    "skipped_no_pairs",
    "skipped_no_file",
    "skipped_no_ida",
    "skipped_blacklisted",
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
    tree_rows: List[List[Any]] = []
    member_rows: List[List[Any]] = []
    edge_rows: List[List[Any]] = []
    for tree in document.get("trees") or []:
        tree_rows.append(
            [
                tree.get("binary", ""),
                tree.get("rel_path", ""),
                tree.get("operation", ""),
                tree.get("anchor_name", ""),
                tree.get("root_name", ""),
                tree.get("root_addr", ""),
                tree.get("inherited_kappa", ""),
                bool(tree.get("implementation_confirmed")),
                tree.get("size", 0),
                len(tree.get("downward_edges") or []),
                len(tree.get("upward_edges") or []),
                tree.get("path", ""),
            ]
        )
        for member in tree.get("members") or []:
            member_rows.append(
                [
                    tree.get("binary", ""),
                    tree.get("operation", ""),
                    tree.get("anchor_name", ""),
                    member.get("name", ""),
                    member.get("addr", ""),
                    member.get("kind", ""),
                    member.get("atomic_tag", ""),
                    member.get("inherited_tag", ""),
                    member.get("kappa", ""),
                    member.get("inherited_kappa", ""),
                    bool(member.get("is_root")),
                ]
            )
        for edge in tree.get("edges") or []:
            edge_rows.append(
                [
                    tree.get("binary", ""),
                    tree.get("operation", ""),
                    tree.get("anchor_name", ""),
                    edge.get("phase", ""),
                    edge.get("caller_name", ""),
                    edge.get("callee_name", ""),
                    edge.get("caller_complexity", ""),
                    edge.get("callee_complexity", ""),
                    edge.get("inherited_kappa", ""),
                ]
            )
    sheets: Sequence[tuple[str, Sequence[str], List[List[Any]]]] = (
        (
            "summary",
            SUMMARY_HEADERS,
            [
                [
                    document.get("candidates_xlsx", ""),
                    document.get("pairs_xlsx", ""),
                    document.get("status", ""),
                    *[stats.get(key, 0) for key in STAT_KEYS],
                ]
            ],
        ),
        ("trees", TREE_HEADERS, tree_rows),
        ("members", MEMBER_HEADERS, member_rows),
        ("edges", EDGE_HEADERS, edge_rows),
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
        tree_rows = _sheet_maps(workbook, "trees", TREE_HEADERS)
        member_rows = _sheet_maps(workbook, "members", MEMBER_HEADERS)
        edge_rows = _sheet_maps(workbook, "edges", EDGE_HEADERS)
        binary_rows = _sheet_maps(workbook, "binaries", BINARY_HEADERS)
    finally:
        workbook.close()
    summary = summary_rows[0] if summary_rows else {}
    return {
        "schema_version": "0.1",
        "stage": "fblg",
        "status": _cell(summary.get("status")) or "ok",
        "candidates_xlsx": _cell(summary.get("candidates_xlsx")),
        "pairs_xlsx": _cell(summary.get("pairs_xlsx")),
        "trees": [
            {
                "binary": _cell(row.get("binary")),
                "rel_path": _cell(row.get("rel_path")),
                "operation": _cell(row.get("operation")),
                "anchor_name": _cell(row.get("anchor")),
                "root_name": _cell(row.get("root")),
                "root_addr": _cell(row.get("root_addr")),
                "inherited_kappa": _int(row.get("inherited_kappa"), 1),
                "implementation_confirmed": _bool(row.get("confirmed")),
                "size": _int(row.get("members")),
                "path": _cell(row.get("path")),
            }
            for row in tree_rows
        ],
        "members": [
            {
                "binary": _cell(row.get("binary")),
                "operation": _cell(row.get("operation")),
                "anchor": _cell(row.get("anchor")),
                "name": _cell(row.get("name")),
                "addr": _cell(row.get("addr")),
                "kind": _cell(row.get("kind")),
                "atomic_tag": _cell(row.get("atomic_tag")),
                "inherited_tag": _cell(row.get("inherited_tag")),
                "kappa": _int(row.get("kappa"), 1),
                "inherited_kappa": _int(row.get("inherited_kappa"), 1),
                "is_root": _bool(row.get("is_root")),
            }
            for row in member_rows
        ],
        "edges": [
            {
                "binary": _cell(row.get("binary")),
                "operation": _cell(row.get("operation")),
                "anchor": _cell(row.get("anchor")),
                "phase": _cell(row.get("phase")),
                "caller": _cell(row.get("caller")),
                "callee": _cell(row.get("callee")),
                "caller_kappa": _int(row.get("caller_kappa"), 1),
                "callee_kappa": _int(row.get("callee_kappa"), 1),
                "inherited_kappa": _int(row.get("inherited_kappa"), 1),
            }
            for row in edge_rows
        ],
        "binaries": [
            {
                "binary": _cell(row.get("binary")),
                "rel_path": _cell(row.get("rel_path")),
                "category": _cell(row.get("category")),
                "pair_count": _int(row.get("pair_count")),
                "tree_count": _int(row.get("tree_count")),
                "status": _cell(row.get("status")),
                "error": _cell(row.get("error")),
                "path": _cell(row.get("path")),
            }
            for row in binary_rows
        ],
        "stats": {key: _int(summary.get(key)) for key in STAT_KEYS},
        "source_xlsx": str(source.resolve()),
    }
