"""Dataset-level workbook aggregator for surviving flows and BGPC-pruned flows."""

from __future__ import annotations

from pathlib import Path
from typing import Iterable

from openpyxl import load_workbook

from .vuln_xlsx import ALERT_HEADERS
from .xlsx import write_workbook

VULN_SHEET = "Alerts"
PRUNED_SHEET = "Pruned"


def _text(value: object) -> str:
    return str(value or "").strip()


def _is_true(value: object) -> bool:
    return _text(value).lower() in {"true", "1", "yes"}


def _is_pruned_reason(value: object) -> bool:
    return _text(value).startswith("Volatile attribute")


def iter_vulnerability_workbooks(source: str | Path) -> list[Path]:
    root = Path(source)
    if root.is_file():
        return [root]
    return [path for path in sorted(root.rglob("vulnerabilities.xlsx")) if path.is_file()]


def _alert_rows(path: Path) -> Iterable[list[object]]:
    workbook = load_workbook(path, read_only=True, data_only=True)
    try:
        if "alerts" not in workbook.sheetnames:
            return
        sheet = workbook["alerts"]
        rows = sheet.iter_rows(values_only=True)
        header = None
        for row in rows:
            if row and _text(row[0]) == "Index":
                header = [_text(cell) for cell in row]
                break
        if not header:
            return
        index = {name: position for position, name in enumerate(header)}
        missing = [name for name in ALERT_HEADERS if name not in index]
        if missing:
            return
        for row in rows:
            if not row or all(cell is None for cell in row):
                continue
            yield [row[index[name]] if index[name] < len(row) else "" for name in ALERT_HEADERS]
    finally:
        workbook.close()


def write_dataset_summary(source: str | Path, destination: str | Path) -> Path:
    vulnerabilities: list[list[object]] = []
    pruned: list[list[object]] = []
    for workbook in iter_vulnerability_workbooks(source):
        for row in _alert_rows(workbook):
            if _is_true(row[5]):
                vulnerabilities.append(row)
            elif _is_pruned_reason(row[12]):
                pruned.append(row)
    for index, row in enumerate(vulnerabilities, 1):
        row[0] = index
    for index, row in enumerate(pruned, 1):
        row[0] = index
    return write_workbook(
        destination,
        [
            (VULN_SHEET, ALERT_HEADERS, vulnerabilities),
            (PRUNED_SHEET, ALERT_HEADERS, pruned),
        ],
    )
