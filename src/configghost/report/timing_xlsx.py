"""Workbook serializer for per-stage runtime measurements (timing.xlsx)."""

from __future__ import annotations

from pathlib import Path
from typing import Mapping, Sequence

from .xlsx import write_workbook

HEADERS = (
    "Index",
    "Dataset",
    "Device/Model",
    "Input",
    "Status",
    "Extract (s)",
    "Identify/LLM (s)",
    "IDA (s)",
    "FBLG (s)",
    "Volatility (s)",
    "Taint (s)",
    "Export (s)",
    "Total (s)",
    "Note",
)


def write(path: str | Path, rows: Sequence[Mapping[str, object]]) -> Path:
    body = [
        [
            index,
            row.get("dataset", ""),
            row.get("device_model", ""),
            row.get("input_path", ""),
            row.get("status", ""),
            row.get("extract_seconds", 0),
            row.get("identify_seconds", 0),
            row.get("ida_seconds", 0),
            row.get("fblg_seconds", 0),
            row.get("volatility_seconds", 0),
            row.get("taint_seconds", 0),
            row.get("export_seconds", 0),
            row.get("total_seconds", 0),
            row.get("note", ""),
        ]
        for index, row in enumerate(rows, 1)
    ]
    return write_workbook(path, [("firmware", HEADERS, body)])
