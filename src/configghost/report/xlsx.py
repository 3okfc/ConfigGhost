"""Shared openpyxl workbook formatting and serialization utilities."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Sequence

from openpyxl import Workbook
from openpyxl.styles import Font
from openpyxl.utils import get_column_letter

from ..core.artifacts import SCHEMA_VERSION

MAX_COLUMN_WIDTH = 70


def _style_header(sheet) -> None:
    for cell in sheet[1]:
        cell.font = Font(bold=True)
    sheet.freeze_panes = "A2"
    if sheet.max_column:
        sheet.auto_filter.ref = sheet.dimensions


def _size_columns(sheet) -> None:
    for index, column in enumerate(sheet.iter_cols(), start=1):
        widest = max((len(str(cell.value)) for cell in column if cell.value), default=0)
        sheet.column_dimensions[get_column_letter(index)].width = min(
            max(widest + 2, 10), MAX_COLUMN_WIDTH
        )


def _write_sheet(
    workbook: Workbook,
    title: str,
    headers: Sequence[str],
    rows: Iterable[Sequence[Any]],
    *,
    active: bool = False,
) -> None:
    sheet = workbook.active if active else workbook.create_sheet(title)
    if active:
        sheet.title = title
    sheet.append(list(headers))
    for row in rows:
        sheet.append(list(row))
    _style_header(sheet)
    _size_columns(sheet)


def _meta_rows(document: Mapping[str, Any]) -> List[List[Any]]:
    return [
        ["schema_version", document.get("schema_version", SCHEMA_VERSION)],
        ["stage", document.get("stage", "")],
        ["status", document.get("status", "")],
        ["note", document.get("note", "")],
    ]


def write_workbook(
    path: str | Path,
    sheets: Sequence[tuple[str, Sequence[str], Iterable[Sequence[Any]]]],
) -> Path:
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    workbook = Workbook()
    first = True
    for title, headers, rows in sheets:
        _write_sheet(workbook, title, headers, rows, active=first)
        first = False
    workbook.save(destination)
    return destination


def write_all(output_dir: str | Path, artifacts: Dict[str, Mapping[str, Any]]) -> List[Path]:
    root = Path(output_dir)
    written: List[Path] = []

    volatile = artifacts["volatile"]
    written.append(
        write_workbook(
            root / "volatile_attributes.xlsx",
            [
                ("meta", ["key", "value"], _meta_rows(volatile)),
                (
                    "keys",
                    ["key", "binary", "reason"],
                    [
                        [item.get("key", item), item.get("binary", ""), item.get("reason", "")]
                        if isinstance(item, dict)
                        else [item, "", ""]
                        for item in volatile.get("volatile_keys") or []
                    ],
                ),
            ],
        )
    )

    taint = artifacts["taint"]
    written.append(
        write_workbook(
            root / "vulnerabilities.xlsx",
            [
                ("meta", ["key", "value"], _meta_rows(taint)),
                (
                    "alerts",
                    [
                        "binary",
                        "source_key",
                        "source_function",
                        "sink_function",
                        "type",
                        "vulnerable",
                    ],
                    [
                        [
                            item.get("binary", ""),
                            item.get("source_key", ""),
                            item.get("source_function", ""),
                            item.get("sink_function", ""),
                            item.get("type", ""),
                            item.get("vulnerable", ""),
                        ]
                        for item in (taint.get("vulnerabilities") or [])
                        + (taint.get("filtered") or [])
                    ],
                ),
            ],
        )
    )

    return written
