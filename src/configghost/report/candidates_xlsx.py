"""Workbook serializer for CCL outputs (candidates.xlsx)."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Mapping, Sequence

from openpyxl import load_workbook

from .xlsx import write_workbook

SUMMARY_HEADERS = (
    "firmware",
    "filesystem_root",
    "extract_tool",
    "status",
    "note",
    "kernel_init",
    "inittab",
    "sysinit_commands",
    "components",
    "http_services",
    "cgi_files",
    "libraries",
    "startup",
    "config_libraries",
    "libraries_scan_only",
    "dependency_edges",
    "dependency_edges_excluded",
    "unresolved_dependencies",
    "boot_entries",
    "boot_entries_specialized",
)

COMPONENT_HEADERS = (
    "rel_path",
    "name",
    "category",
    "origin",
    "alias",
    "arch",
    "elf_type",
    "size",
    "is_config_lib",
    "path",
)

DEPENDENCY_HEADERS = ("from", "needed", "resolved_rel", "depth", "excluded")

BOOT_HEADERS = (
    "name",
    "rel_path",
    "kind",
    "mode",
    "needs_specialization",
    "target_rel",
    "source",
    "script_binaries",
)

STAT_KEYS = (
    "components",
    "http_services",
    "cgi_files",
    "libraries",
    "startup",
    "config_libraries",
    "libraries_scan_only",
    "dependency_edges",
    "dependency_edges_excluded",
    "unresolved_dependencies",
    "boot_entries",
    "boot_entries_specialized",
)

CATEGORY_TO_GROUP = {
    "http_service": "http_services",
    "cgi": "cgi_files",
    "library": "libraries",
    "startup": "startup",
}


def _relative(path: str, root: str) -> str:
    if not path:
        return ""
    if not root:
        return path
    try:
        return str(Path(path).relative_to(root))
    except ValueError:
        return path


def _join(root: str, relative: str) -> str:
    if not relative:
        return ""
    as_path = Path(relative)
    if as_path.is_absolute():
        return str(as_path)
    if not root:
        return relative
    return str(Path(root) / relative)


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


def _split_list(value: Any) -> List[str]:
    text = _cell(value).strip()
    if not text:
        return []
    return [item.strip() for item in text.split(",") if item.strip()]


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


def _summary_rows(document: Mapping[str, Any]) -> List[List[Any]]:
    stats = document.get("stats") or {}
    boot = document.get("boot_model") or {}
    return [
        [
            document.get("input", ""),
            document.get("filesystem_root", ""),
            document.get("extract_tool_used", document.get("extract_tool", "")),
            document.get("status", ""),
            document.get("note", ""),
            boot.get("kernel_init") or "",
            boot.get("inittab") or "",
            ", ".join(boot.get("sysinit_commands") or []),
            *[stats.get(key, 0) for key in STAT_KEYS],
        ]
    ]


def _component_rows(document: Mapping[str, Any]) -> List[List[Any]]:
    return [
        [row.get(header, "") for header in COMPONENT_HEADERS]
        for row in document.get("components") or []
    ]


def _dependency_rows(document: Mapping[str, Any]) -> List[List[Any]]:
    return [
        [
            edge.get("from_rel", edge.get("from", "")),
            edge.get("needed", ""),
            edge.get("resolved_rel", ""),
            edge.get("depth", ""),
            bool(edge.get("excluded")),
        ]
        for edge in document.get("dependencies") or []
    ]


def _boot_rows(document: Mapping[str, Any]) -> List[List[Any]]:
    root = str(document.get("filesystem_root") or "")
    boot_model: Dict[str, Any] = document.get("boot_model") or {}
    rows: List[List[Any]] = []
    for entry in boot_model.get("entries") or []:
        rows.append(
            [
                entry.get("name", ""),
                _relative(str(entry.get("path") or ""), root),
                entry.get("kind", ""),
                entry.get("mode") or "",
                bool(entry.get("needs_specialization")),
                _relative(str(entry.get("target") or ""), root),
                entry.get("source", ""),
                ", ".join(
                    _relative(str(item), root)
                    for item in entry.get("script_binaries") or []
                ),
            ]
        )
    return rows


def write(path: str | Path, document: Mapping[str, Any]) -> Path:
    sheets: Sequence[tuple[str, Sequence[str], List[List[Any]]]] = (
        ("summary", SUMMARY_HEADERS, _summary_rows(document)),
        ("components", COMPONENT_HEADERS, _component_rows(document)),
        ("dependencies", DEPENDENCY_HEADERS, _dependency_rows(document)),
        ("boot_model", BOOT_HEADERS, _boot_rows(document)),
    )
    return write_workbook(path, sheets)


def load(path: str | Path) -> Dict[str, Any]:
    source = Path(path)
    workbook = load_workbook(source, read_only=True, data_only=True)
    try:
        summary_rows = _sheet_maps(workbook, "summary", SUMMARY_HEADERS)
        component_rows = _sheet_maps(workbook, "components", COMPONENT_HEADERS)
        dependency_rows = _sheet_maps(workbook, "dependencies", DEPENDENCY_HEADERS)
        boot_rows = _sheet_maps(workbook, "boot_model", BOOT_HEADERS)
    finally:
        workbook.close()

    summary = summary_rows[0] if summary_rows else {}
    root = _cell(summary.get("filesystem_root"))
    components = [
        {
            "rel_path": _cell(row.get("rel_path")),
            "name": _cell(row.get("name")),
            "category": _cell(row.get("category")),
            "origin": _cell(row.get("origin")),
            "alias": _cell(row.get("alias")),
            "arch": _cell(row.get("arch")),
            "elf_type": _cell(row.get("elf_type")),
            "size": _int(row.get("size")),
            "is_config_lib": _bool(row.get("is_config_lib")),
            "path": _cell(row.get("path")) or _join(root, _cell(row.get("rel_path"))),
        }
        for row in component_rows
    ]
    files: Dict[str, List[str]] = {
        "http_services": [],
        "cgi_files": [],
        "libraries": [],
        "startup": [],
        "config_libraries": [],
    }
    for row in components:
        group = CATEGORY_TO_GROUP.get(row["category"])
        if group:
            files[group].append(row["path"])
        if row["is_config_lib"]:
            files["config_libraries"].append(row["path"])

    dependencies = [
        {
            "from_rel": _cell(row.get("from")),
            "from": _join(root, _cell(row.get("from"))),
            "needed": _cell(row.get("needed")),
            "resolved_rel": _cell(row.get("resolved_rel")),
            "resolved": _join(root, _cell(row.get("resolved_rel")))
            if row.get("resolved_rel")
            else None,
            "depth": _int(row.get("depth"), 1),
            "excluded": _bool(row.get("excluded")),
        }
        for row in dependency_rows
    ]

    boot_model = {
        "schema_version": "0.1",
        "kernel_init": _cell(summary.get("kernel_init")) or None,
        "inittab": _cell(summary.get("inittab")) or None,
        "sysinit_commands": _split_list(summary.get("sysinit_commands")),
        "entries": [
            {
                "name": _cell(row.get("name")),
                "path": _join(root, _cell(row.get("rel_path"))),
                "kind": _cell(row.get("kind")),
                "target": _join(root, _cell(row.get("target_rel"))),
                "mode": _cell(row.get("mode")) or None,
                "needs_specialization": _bool(row.get("needs_specialization")),
                "script_binaries": [
                    _join(root, item) for item in _split_list(row.get("script_binaries"))
                ],
                "source": _cell(row.get("source")),
            }
            for row in boot_rows
        ],
    }

    return {
        "schema_version": "0.1",
        "stage": "extract",
        "status": _cell(summary.get("status")) or "ok",
        "note": _cell(summary.get("note")),
        "input": _cell(summary.get("firmware")),
        "extract_tool": _cell(summary.get("extract_tool")),
        "extract_tool_used": _cell(summary.get("extract_tool")),
        "filesystem_root": root,
        "components": components,
        "dependencies": dependencies,
        "files": files,
        "boot_model": boot_model,
        "stats": {key: _int(summary.get(key)) for key in STAT_KEYS},
        "source_xlsx": str(source.resolve()),
    }


def component_paths(document: Mapping[str, Any]) -> List[str]:
    return [row["path"] for row in document.get("components") or [] if row.get("path")]
