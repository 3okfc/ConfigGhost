"""Workbook serializer for recovered read/write CAF families (config_functions.xlsx)."""

from __future__ import annotations

import json
import re
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Sequence, Tuple

from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

from ..fblg.import_boundary import (
    canonical_name,
    is_member_eligible,
    is_stripped_local_name,
    looks_like_import_name,
)
from .xlsx import write_workbook

HEADERS = (
    "Index",
    "Dataset",
    "Device/Model",
    "Operation",
    "Binary Name",
    "Binary Path",
    "Function Name",
    "Function Address",
    "Return/Parameter Mechanism",
    "Annotation Source",
    "Needs Human Review",
    "Member Type",
    "Is Seed",
    "Is Root",
    "Is Wrapper",
    "Is Implementation",
    "Atomic Tag",
    "Inherited Tag",
    "Complexity Kappa",
    "Inherited Kappa",
    "Budget",
    "Role Confirmed",
    "Key Parameter",
    "Output Parameter",
    "Result Channel",
    "Tree Hit Count",
    "Tree ID",
    "Anchor Function",
    "Anchor Address",
    "Root Function",
    "Root Address",
    "Tree Implementation Confirmed",
    "Is Anonymous",
    "Is Shared Library",
    "Source FBLG File",
)

SUB_RE = re.compile(r"^(j_)?sub_[0-9A-Fa-f]+$", re.IGNORECASE)
MAX_COLUMN_WIDTH = 70


def _yes(value: Any) -> str:
    return "Yes" if value else "No"


def _is_lib(binary: str, category: str = "") -> bool:
    name = str(binary or "")
    return category == "library" or name.endswith(".so") or ".so." in name


def _is_anonymous(name: str) -> bool:
    cleaned = canonical_name(name)
    return bool(SUB_RE.match(cleaned)) or is_stripped_local_name(name)


def _keep_member(binary: str, name: str, category: str = "") -> bool:
    if not is_member_eligible(name) or looks_like_import_name(name):
        return False
    if _is_anonymous(name) and _is_lib(binary, category):
        return False
    return True


def _operation_label(operation: str) -> str:
    text = str(operation or "").strip().lower()
    if text in {"get", "read"}:
        return "read"
    if text in {"set", "write"}:
        return "write"
    return text


def _mechanism(role: Mapping[str, Any] | None) -> str:
    if not role:
        return ""
    channel = str(role.get("result_channel") or "")
    if channel == "return":
        return "return value"
    if channel == "out_param":
        out = role.get("out_param")
        return f"out parameter:{out}" if out not in (None, "") else "out parameter"
    if role.get("value_param"):
        return "parameter write"
    return channel


def _safe_name(name: str, rel_path: str) -> str:
    raw = rel_path or name or "binary"
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", raw).strip("_")
    return cleaned or "binary"


def rows_from_document(
    document: Mapping[str, Any],
    *,
    dataset: str,
    device_model: str,
    source_fblg: str | Path,
) -> List[Dict[str, Any]]:
    source = str(Path(source_fblg).resolve()) if source_fblg else ""
    category_by_binary = {
        str(item.get("binary") or ""): str(item.get("category") or "")
        for item in document.get("binaries") or []
    }
    rows: List[Dict[str, Any]] = []
    for tree in document.get("trees") or []:
        binary = str(tree.get("binary") or "")
        rel_path = str(tree.get("rel_path") or "")
        category = str(tree.get("category") or category_by_binary.get(binary) or "")
        per_binary = Path(source).parent / "fblg" / _safe_name(binary, rel_path) / "fblg.json"
        tree_source = str(per_binary) if per_binary.is_file() else source
        operation = _operation_label(tree.get("operation"))
        for member in tree.get("members") or []:
            name = str(member.get("name") or "")
            if not _keep_member(binary, name, category):
                continue
            role = member.get("confirmed_role") or {}
            rows.append(
                {
                    "dataset": dataset,
                    "device_model": device_model,
                    "operation": operation,
                    "binary_name": binary,
                    "binary_path": str(tree.get("path") or ""),
                    "function_name": name,
                    "function_address": str(member.get("addr") or ""),
                    "mechanism": _mechanism(role if isinstance(role, Mapping) else {}),
                    "annotation_source": "FBLG",
                    "needs_human_review": "No",
                    "member_type": str(member.get("kind") or ""),
                    "is_seed": bool(member.get("is_seed")),
                    "is_root": bool(member.get("is_root")),
                    "is_wrapper": bool(member.get("is_wrapper")),
                    "is_implementation": bool(member.get("is_implementation")),
                    "atomic_tag": str(member.get("atomic_tag") or ""),
                    "inherited_tag": str(member.get("inherited_tag") or ""),
                    "kappa": member.get("kappa"),
                    "inherited_kappa": member.get("inherited_kappa"),
                    "budget": (role or {}).get("budget", member.get("budget")),
                    "role_confirmed": bool((role or {}).get("confirmed")),
                    "key_parameter": (role or {}).get("key_param", 0),
                    "output_parameter": (role or {}).get("out_param"),
                    "result_channel": (role or {}).get("result_channel"),
                    "tree_id": tree.get("tree_id"),
                    "anchor_function": str(tree.get("anchor_name") or ""),
                    "anchor_address": str(tree.get("anchor_addr") or ""),
                    "root_function": str(tree.get("root_name") or ""),
                    "root_address": str(tree.get("root_addr") or ""),
                    "tree_confirmed": bool(tree.get("implementation_confirmed")),
                    "is_anonymous": _is_anonymous(name),
                    "is_shared_library": _is_lib(binary, category),
                    "source_fblg_file": tree_source,
                }
            )
    return rows


def rows_from_fblg_json(
    path: str | Path,
    *,
    dataset: str,
    device_model: str,
) -> List[Dict[str, Any]]:
    source = Path(path)
    if not source.is_file():
        return []
    document = json.loads(source.read_text(encoding="utf-8"))
    return rows_from_document(
        document,
        dataset=dataset,
        device_model=device_model,
        source_fblg=source,
    )


def dedup(rows: Sequence[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    grouped: Dict[Tuple[str, str, str, str, str], List[Mapping[str, Any]]] = defaultdict(list)
    for row in rows:
        key = (
            str(row.get("dataset") or ""),
            str(row.get("device_model") or ""),
            str(row.get("binary_path") or row.get("binary_name") or ""),
            str(row.get("function_address") or "").lower(),
            str(row.get("operation") or ""),
        )
        grouped[key].append(row)
    merged: List[Dict[str, Any]] = []
    for items in grouped.values():
        first = dict(items[0])
        first["tree_hit_count"] = len(items)
        merged.append(first)
    merged.sort(
        key=lambda row: (
            str(row.get("dataset") or ""),
            str(row.get("device_model") or ""),
            str(row.get("operation") or ""),
            str(row.get("binary_name") or ""),
            str(row.get("function_name") or ""),
            str(row.get("function_address") or ""),
        )
    )
    return merged


def _record_row(index: int, row: Mapping[str, Any]) -> List[Any]:
    return [
        index,
        row.get("dataset", ""),
        row.get("device_model", ""),
        row.get("operation", ""),
        row.get("binary_name", ""),
        row.get("binary_path", ""),
        row.get("function_name", ""),
        row.get("function_address", ""),
        row.get("mechanism", ""),
        row.get("annotation_source", "FBLG"),
        row.get("needs_human_review", "No"),
        row.get("member_type", ""),
        _yes(row.get("is_seed")),
        _yes(row.get("is_root")),
        _yes(row.get("is_wrapper")),
        _yes(row.get("is_implementation")),
        row.get("atomic_tag", ""),
        row.get("inherited_tag", ""),
        row.get("kappa"),
        row.get("inherited_kappa"),
        row.get("budget"),
        _yes(row.get("role_confirmed")),
        row.get("key_parameter"),
        row.get("output_parameter"),
        row.get("result_channel"),
        row.get("tree_hit_count", 1),
        row.get("tree_id"),
        row.get("anchor_function", ""),
        row.get("anchor_address", ""),
        row.get("root_function", ""),
        row.get("root_address", ""),
        _yes(row.get("tree_confirmed")),
        _yes(row.get("is_anonymous")),
        _yes(row.get("is_shared_library")),
        row.get("source_fblg_file", ""),
    ]


def _style_sheet(sheet: Any, row_count: int) -> None:
    fill = PatternFill("solid", fgColor="1F4E79")
    font = Font(color="FFFFFF", bold=True)
    for cell in sheet[1]:
        cell.fill = fill
        cell.font = font
        cell.alignment = Alignment(vertical="center")
    sheet.freeze_panes = "A2"
    last = get_column_letter(len(HEADERS))
    sheet.auto_filter.ref = f"A1:{last}{max(1, row_count + 1)}"
    for index, column in enumerate(sheet.iter_cols(), start=1):
        widest = max((len(str(cell.value)) for cell in column if cell.value), default=0)
        sheet.column_dimensions[get_column_letter(index)].width = min(
            max(widest + 2, 12), MAX_COLUMN_WIDTH
        )


def write(path: str | Path, rows: Iterable[Mapping[str, Any]]) -> Path:
    merged = dedup(list(rows))
    write_rows = [row for row in merged if row.get("operation") == "write"]
    read_rows = [row for row in merged if row.get("operation") == "read"]
    destination = write_workbook(
        path,
        [
            ("write", HEADERS, [_record_row(index, row) for index, row in enumerate(write_rows, 1)]),
            ("read", HEADERS, [_record_row(index, row) for index, row in enumerate(read_rows, 1)]),
        ],
    )
    from openpyxl import load_workbook

    workbook = load_workbook(destination)
    try:
        _style_sheet(workbook["write"], len(write_rows))
        _style_sheet(workbook["read"], len(read_rows))
        workbook.save(destination)
    finally:
        workbook.close()
    return destination
