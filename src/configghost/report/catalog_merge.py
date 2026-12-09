"""Merges FBLG-recovered CAFs with the base catalog workbook, preserving base entries on duplicate names."""

from __future__ import annotations

import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Sequence, Tuple

from openpyxl import load_workbook

from ..fblg.import_boundary import is_member_eligible, looks_like_import_name

READ_SHEET = "read"
WRITE_SHEET = "write"
_REASON = "FBLG"


@dataclass(frozen=True)
class CatalogMergeStats:
    kept_read: int
    kept_write: int
    added_read: int
    added_write: int
    skipped_duplicate_read: int
    skipped_duplicate_write: int


def _cell(value: object) -> str:
    return "" if value is None else str(value).strip()


def _header_index(header: Sequence[object], name: str) -> int:
    for index, item in enumerate(header):
        if _cell(item) == name:
            return index
    raise ValueError(f"catalog sheet is missing a {name} column")


def _existing_names(sheet) -> Tuple[set[str], int]:
    rows = list(sheet.iter_rows(values_only=True))
    if not rows:
        return set(), 0
    name_col = _header_index(rows[0], "Function")
    names = {
        _cell(row[name_col])
        for row in rows[1:]
        if row and name_col < len(row) and _cell(row[name_col])
    }
    return names, max(0, len(rows) - 1)


def _usable_role(operation: str, role: Mapping[str, Any]) -> Tuple[str, int, int] | None:
    if not role.get("confirmed"):
        return None
    try:
        key_param = int(role.get("key_param") or 0)
    except (TypeError, ValueError):
        return None
    if key_param < 1:
        return None
    if operation == "read":
        channel = str(role.get("result_channel") or "")
        if channel == "return":
            return "return value", key_param, 0
        if channel == "out_param":
            try:
                out_param = int(role.get("out_param") or 0)
            except (TypeError, ValueError):
                return None
            if out_param < 1:
                return None
            return f"out parameter:{out_param}", key_param, 0
        return None
    if operation != "write":
        return None
    try:
        value_param = int(role.get("value_param") or 0)
    except (TypeError, ValueError):
        return None
    if value_param < 1:
        return None
    return "", key_param, value_param


def catalog_rows_from_fblg(
    document: Mapping[str, Any],
    *,
    firmware: str,
) -> List[Dict[str, Any]]:
    seen: set[Tuple[str, str, str, str, int, int]] = set()
    rows: List[Dict[str, Any]] = []
    for tree in document.get("trees") or []:
        operation = str(tree.get("operation") or "").strip().lower()
        if operation in {"get", "read"}:
            operation = "read"
        elif operation in {"set", "write"}:
            operation = "write"
        else:
            continue
        binary = _cell(tree.get("binary"))
        for member in tree.get("members") or []:
            name = _cell(member.get("name"))
            if not name or looks_like_import_name(name) or not is_member_eligible(name):
                continue
            parsed = _usable_role(operation, member.get("confirmed_role") or {})
            if parsed is None:
                continue
            mechanism, key_param, value_param = parsed
            key = (operation, firmware, binary, name, key_param, value_param)
            if key in seen:
                continue
            seen.add(key)
            rows.append(
                {
                    "operation": operation,
                    "firmware": firmware,
                    "binary": binary,
                    "function": name,
                    "mechanism": mechanism,
                    "key_param": key_param,
                    "value_param": value_param,
                }
            )
    return rows


def merge_catalog_with_fblg(
    catalog: str | Path,
    documents: Iterable[tuple[str, Mapping[str, Any]]],
    output: str | Path,
) -> CatalogMergeStats:
    """Append confirmed FBLG read/write CAFs to the base catalog while keeping original rows on duplicate names."""
    source = Path(catalog).resolve()
    destination = Path(output).resolve()
    destination.parent.mkdir(parents=True, exist_ok=True)
    if source != destination:
        shutil.copy2(source, destination)

    extras: List[Dict[str, Any]] = []
    for firmware, document in documents:
        extras.extend(catalog_rows_from_fblg(document, firmware=firmware))

    workbook = load_workbook(destination)
    try:
        read_sheet = workbook[READ_SHEET]
        write_sheet = workbook[WRITE_SHEET]
        read_names, kept_read = _existing_names(read_sheet)
        write_names, kept_write = _existing_names(write_sheet)
        added_read = added_write = 0
        skipped_read = skipped_write = 0
        for row in extras:
            if row["operation"] == "read":
                if row["function"] in read_names:
                    skipped_read += 1
                    continue
                read_sheet.append(
                    [
                        row["firmware"],
                        row["binary"],
                        row["function"],
                        "YES",
                        row["mechanism"],
                        row["key_param"],
                        _REASON,
                    ]
                )
                added_read += 1
                continue
            if row["function"] in write_names:
                skipped_write += 1
                continue
            write_sheet.append(
                [
                    row["firmware"],
                    row["binary"],
                    row["function"],
                    "YES",
                    row["key_param"],
                    row["value_param"],
                    _REASON,
                ]
            )
            added_write += 1
        workbook.save(destination)
    finally:
        workbook.close()
    return CatalogMergeStats(
        kept_read=kept_read,
        kept_write=kept_write,
        added_read=added_read,
        added_write=added_write,
        skipped_duplicate_read=skipped_read,
        skipped_duplicate_write=skipped_write,
    )


def prepare_firmware_catalog(
    base_catalog: str | Path | None,
    fblg_document: Mapping[str, Any] | None,
    *,
    firmware: str,
    output_dir: str | Path,
) -> Path | None:
    """Build a per-firmware merged CAF catalog workbook for Exploitable LCA Analyzer."""
    if base_catalog is None:
        return None
    source = Path(base_catalog).resolve()
    if not source.is_file():
        return None
    if not fblg_document or not (fblg_document.get("trees") or []):
        return source
    destination = Path(output_dir).resolve() / "merged_catalog.xlsx"
    merge_catalog_with_fblg(source, [(firmware, fblg_document)], destination)
    return destination
