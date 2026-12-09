"""Exploitable LCA Analyzer Stage 2 (SGEC): loads read/write CAF calling conventions from the merged catalog workbook inside IDA."""

from __future__ import annotations

import dataclasses

import os
import re
import zipfile
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple
from collections import Counter, defaultdict


_NS = {
    "a": "http://schemas.openxmlformats.org/spreadsheetml/2006/main",
    "r": "http://schemas.openxmlformats.org/officeDocument/2006/relationships",
    "rel": "http://schemas.openxmlformats.org/package/2006/relationships",
}


@dataclass(frozen=True)
class ExcelSourceFunction:
    name: str
    returns_value: bool
    tainted_param: int = 0
    key_param: int = 1
    firmware: str = ""
    binary: str = ""
    buf_fill: bool = False
    matched: bool = True


@dataclass(frozen=True)
class ExcelSetterFunction:
    name: str
    key_param: int = 1
    value_param: int = 2
    firmware: str = ""
    binary: str = ""


def _project_root() -> Path:
    return Path(__file__).resolve().parent.parent


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[3]


def _env_paths(*names: str) -> str:
    for name in names:
        value = os.environ.get(name, "")
        if value:
            return value
    return ""


def _default_reader_paths() -> List[Path]:
    value = _env_paths("CONFIGGHOST_SOURCE_CONFIG_XLSX")
    if value:
        return [Path(p).expanduser() for p in value.split(os.pathsep) if p.strip()]
    catalogs = _repo_root() / "catalogs"
    return [
        catalogs / "config_functions.xlsx",
        _project_root() / "config_functions.xlsx",
    ]


def _default_setter_path() -> Path:
    value = _env_paths("CONFIGGHOST_SETTER_CONFIG_XLSX")
    if value:
        return Path(value).expanduser()
    catalogs = _repo_root() / "catalogs"
    for candidate in (
        catalogs / "config_functions.xlsx",
        _project_root() / "config_functions.xlsx",
    ):
        if candidate.is_file():
            return candidate
    return catalogs / "config_functions.xlsx"


def load_source_functions(paths: Optional[Iterable[os.PathLike]] = None) -> List[ExcelSourceFunction]:
    records: List[ExcelSourceFunction] = []
    for path in paths or _default_reader_paths():
        p = Path(path)
        if not p.exists():
            continue
        for sheet_name, rows in _iter_sheets(p):
            if str(sheet_name).strip().lower() in {"write", "set", "config setter review"}:
                continue
            header_idx, header = _find_header(
                rows,
                (
                    "Function",
                    "Function Name",
                    "Return/Parameter Mechanism",
                ),
            )
            if header_idx is None:
                continue
            cols = _header_map(header)
            firmware_col = _first_col(cols, "Firmware", "Device/Model")
            binary_col = _first_col(cols, "Binary", "Binary Name")
            name_col = _first_col(cols, "Function", "Function Name")
            ret_col = _first_col(
                cols,
                "Return/Parameter Mechanism",
                "Result Channel",
            )
            key_col = _first_col(cols, "Key Parameter", "Key_Param")
            status_col = _first_col(
                cols,
                "Is_Config_Reader",
                "Core_Is_Config_Reader",
            )
            if name_col is None or ret_col is None:
                continue

            for row in rows[header_idx + 1:]:
                name = _cell(row, name_col)
                if not name:
                    continue
                status = _cell(row, status_col) if status_col is not None else "YES"
                if _is_negative_or_na(status):
                    continue
                ret = _normalize_return_mechanism(_cell(row, ret_col))
                if ret is None:
                    continue
                key_param = _first_param_number(_cell(row, key_col)) if key_col is not None else 1
                if ret == "return":
                    records.append(ExcelSourceFunction(
                        name=name,
                        returns_value=True,
                        key_param=key_param if key_param else 1,
                        firmware=_cell(row, firmware_col),
                        binary=_cell(row, binary_col),
                    ))
                elif ret == "buf":
                    records.append(ExcelSourceFunction(
                        name=name,
                        returns_value=False,
                        tainted_param=1,
                        key_param=0,
                        firmware=_cell(row, firmware_col),
                        binary=_cell(row, binary_col),
                        buf_fill=True,
                    ))
                else:
                    records.append(ExcelSourceFunction(
                        name=name,
                        returns_value=False,
                        tainted_param=ret,
                        key_param=key_param if key_param else 1,
                        firmware=_cell(row, firmware_col),
                        binary=_cell(row, binary_col),
                    ))
    return _select_source_records(records)


def load_setter_functions(path: Optional[os.PathLike] = None) -> List[ExcelSetterFunction]:
    p = Path(path) if path else _default_setter_path()
    if not p.exists():
        return []

    records: List[ExcelSetterFunction] = []
    for sheet_name, rows in _iter_sheets(p):
        if str(sheet_name).strip().lower() in {"read", "get", "config_function_review"}:
            continue
        header_idx, header = _find_header(
            rows,
            (
                "Is_Config_Setter",
                "Value Parameter",
                "Function",
            ),
        )
        if header_idx is None:
            continue
        cols = _header_map(header)
        firmware_col = _first_col(cols, "Firmware", "Device/Model")
        binary_col = _first_col(cols, "Binary", "Binary Name")
        name_col = _first_col(cols, "Function", "Function Name")
        status_col = _first_col(cols, "Is_Config_Setter")
        key_col = _first_col(cols, "Key Parameter", "Key_Param")
        value_col = _first_col(cols, "Value Parameter", "Value_Param")
        if name_col is None:
            continue

        for row in rows[header_idx + 1:]:
            name = _cell(row, name_col)
            if not name:
                continue
            status = _cell(row, status_col) if status_col is not None else "YES"
            if _is_negative_or_na(status):
                continue
            key_param = _first_param_number(_cell(row, key_col)) if key_col is not None else 1
            value_param = _first_param_number(_cell(row, value_col)) if value_col is not None else 2
            records.append(ExcelSetterFunction(
                name=name,
                key_param=key_param or 1,
                value_param=value_param or 2,
                firmware=_cell(row, firmware_col),
                binary=_cell(row, binary_col),
            ))
    return _select_setter_records(records)


def _iter_sheets(path: Path) -> Iterable[Tuple[str, List[List[object]]]]:
    with zipfile.ZipFile(path) as zf:
        shared = _read_shared_strings(zf)
        workbook = ET.fromstring(zf.read("xl/workbook.xml"))
        rels = ET.fromstring(zf.read("xl/_rels/workbook.xml.rels"))
        rel_targets = {
            rel.attrib["Id"]: rel.attrib["Target"]
            for rel in rels.findall("rel:Relationship", _NS)
        }
        for sheet in workbook.findall("a:sheets/a:sheet", _NS):
            name = sheet.attrib.get("name", "")
            rid = sheet.attrib.get(f"{{{_NS['r']}}}id")
            target = rel_targets.get(rid or "")
            if not target:
                continue
            sheet_path = "xl/" + target.lstrip("/")
            if sheet_path not in zf.namelist():
                sheet_path = "xl/worksheets/" + os.path.basename(target)
            if sheet_path not in zf.namelist():
                continue
            yield name, _read_sheet(zf, sheet_path, shared)


def _read_shared_strings(zf: zipfile.ZipFile) -> List[str]:
    if "xl/sharedStrings.xml" not in zf.namelist():
        return []
    root = ET.fromstring(zf.read("xl/sharedStrings.xml"))
    strings = []
    for si in root.findall("a:si", _NS):
        parts = [t.text or "" for t in si.findall(".//a:t", _NS)]
        strings.append("".join(parts))
    return strings


def _read_sheet(zf: zipfile.ZipFile, sheet_path: str, shared: List[str]) -> List[List[object]]:
    root = ET.fromstring(zf.read(sheet_path))
    rows: List[List[object]] = []
    for row in root.findall("a:sheetData/a:row", _NS):
        values: List[object] = []
        for cell in row.findall("a:c", _NS):
            ref = cell.attrib.get("r", "")
            col_idx = _column_index(ref)
            while len(values) < col_idx:
                values.append("")
            values.append(_cell_value(cell, shared))
        rows.append(values)
    return rows


def _cell_value(cell: ET.Element, shared: List[str]) -> object:
    typ = cell.attrib.get("t")
    if typ == "inlineStr":
        return "".join(t.text or "" for t in cell.findall(".//a:t", _NS)).strip()
    value = cell.find("a:v", _NS)
    if value is None or value.text is None:
        return ""
    text = value.text
    if typ == "s":
        try:
            return shared[int(text)].strip()
        except (ValueError, IndexError):
            return ""
    if typ == "str":
        return text.strip()
    try:
        num = float(text)
    except ValueError:
        return text.strip()
    return int(num) if num.is_integer() else num


def _column_index(ref: str) -> int:
    letters = re.match(r"([A-Z]+)", ref or "")
    if not letters:
        return 0
    idx = 0
    for ch in letters.group(1):
        idx = idx * 26 + ord(ch) - ord("A") + 1
    return idx - 1


def _find_header(rows: List[List[object]], required_any: Tuple[str, ...]) -> Tuple[Optional[int], List[object]]:
    for idx, row in enumerate(rows):
        labels = {str(v).strip() for v in row if str(v).strip()}
        if any(label in labels for label in required_any):
            return idx, row
    return None, []


def _header_map(header: List[object]) -> Dict[str, int]:
    return {str(v).strip(): idx for idx, v in enumerate(header) if str(v).strip()}


def _first_col(cols: Dict[str, int], *names: str) -> Optional[int]:
    for name in names:
        if name in cols:
            return cols[name]
    return None


def _cell(row: List[object], idx: Optional[int]) -> str:
    if idx is None or idx >= len(row):
        return ""
    return str(row[idx]).strip()


def _current_firmware() -> str:
    return os.environ.get("CONFIGGHOST_CURRENT_FIRMWARE", "")


def _current_binary() -> str:
    return os.environ.get("CONFIGGHOST_CURRENT_BINARY", "")


def _normalize_name(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", (text or "").lower())


def _binary_matches(record_binary: str, current_binary: str) -> bool:
    if not record_binary or not current_binary:
        return False
    rb = os.path.basename(record_binary).lower()
    cb = os.path.basename(current_binary).lower()
    return rb == cb


def _firmware_matches(record_firmware: str, current_firmware: str) -> bool:
    if not record_firmware or not current_firmware:
        return False
    rf = _normalize_name(record_firmware)
    cf = _normalize_name(Path(current_firmware).stem)
    if not rf or not cf:
        return False
    return rf == cf or rf in cf or cf in rf


def _select_source_records(records: List[ExcelSourceFunction]) -> List[ExcelSourceFunction]:
    current_binary = _current_binary()
    current_firmware = _current_firmware()

    grouped = defaultdict(list)
    for rec in records:
        grouped[rec.name].append(rec)

    selected = []
    for name, recs in grouped.items():
        rec, matched = _choose_record(
            recs,
            signature=lambda r: (
                ("buf", r.tainted_param, 0) if r.buf_fill
                else ("return", 0, r.key_param) if r.returns_value
                else ("param", r.tainted_param, r.key_param)
            ),
            current_binary=current_binary,
            current_firmware=current_firmware,
        )
        selected.append(dataclasses.replace(rec, matched=matched))
    return selected


def _select_setter_records(records: List[ExcelSetterFunction]) -> List[ExcelSetterFunction]:
    current_binary = _current_binary()
    current_firmware = _current_firmware()

    grouped = defaultdict(list)
    for rec in records:
        grouped[rec.name].append(rec)

    selected = []
    for name, recs in grouped.items():
        rec, _matched = _choose_record(
            recs,
            signature=lambda r: (r.key_param, r.value_param),
            current_binary=current_binary,
            current_firmware=current_firmware,
        )
        selected.append(rec)
    return selected


def _choose_record(records, signature, current_binary: str, current_firmware: str):
    def _context_matched(recs) -> bool:
        return any(
            _binary_matches(getattr(r, "binary", ""), current_binary)
            or _firmware_matches(getattr(r, "firmware", ""), current_firmware)
            for r in recs
        )

    if len(records) == 1:
        return records[0], _context_matched(records)

    candidates = records
    matched = False
    binary_matches = [r for r in candidates if _binary_matches(getattr(r, "binary", ""), current_binary)]
    if binary_matches:
        candidates = binary_matches
        matched = True

    firmware_matches = [r for r in candidates if _firmware_matches(getattr(r, "firmware", ""), current_firmware)]
    if firmware_matches:
        candidates = firmware_matches
        matched = True

    if len(candidates) == 1:
        return candidates[0], matched

    counts = Counter(signature(r) for r in candidates)
    majority_sig, _count = counts.most_common(1)[0]
    for rec in candidates:
        if signature(rec) == majority_sig:
            return rec, matched

    return candidates[0], matched


def _is_negative_or_na(text: str) -> bool:
    t = (text or "").strip()
    return t in {"NO", "No", "no", "N/A", "NA", "n/a"} or t.startswith("N/A")


def _normalize_return_mechanism(text: str) -> Optional[object]:
    t = (text or "").strip()
    if not t or _is_negative_or_na(t):
        return None
    if t.lower() == "buf":
        return "buf"

    match = re.search(r"param\s*(\d+)", t, re.I)
    if match:
        return int(match.group(1))
    match = re.search(r"out parameter:(\d+)", t, re.I)
    if match:
        return int(match.group(1))
    if t.isdigit():
        return int(t)

    out_param_hints = (
        "out_param", "out param",
        "output buffer", "output param",
    )
    t_lower = t.lower()
    if any(h in t_lower for h in out_param_hints):
        return None

    if t.lower() in {"return", "return value"}:
        return "return"
    if t.lower().startswith("return"):
        return "return"
    return None


def _first_param_number(text: str) -> Optional[int]:
    t = (text or "").strip()
    if not t or _is_negative_or_na(t):
        return None
    if t.isdigit():
        return int(t)
    match = re.search(r"param\s*(\d+)", t, re.I)
    if match:
        return int(match.group(1))
    match = re.search(r"(\d+)", t)
    if match:
        return int(match.group(1))
    return None
