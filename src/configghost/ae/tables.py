"""Paper Tables III-VII without columns that require manual validation."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, List, Sequence, Tuple

from openpyxl import Workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter

from . import style
from .metadata import (
    CROSS_VENDOR_LABEL,
    SATC_LABEL,
    group_key_for_summary,
    is_satc_dataset,
    ordered_datasets,
    satc_series_for_vendor,
    summary_group_sort_key,
)
from .models import FirmwareState, Step2Result, Step5Result
from .step2_fcaf_ablation1 import (
    VARIANT_FULL,
    VARIANT_PAIRED,
    VARIANT_UNPAIRED,
    VARIANT_WO_GUARD,
)

TABLE3_NOTE = (
    "TP and Prec. (%) are omitted. Both require manual validation."
)
TABLE4_NOTE = (
    "TP (Anon.), FP, and Prec. (%) are omitted. They require manual validation."
)
TABLE5_NOTE = (
    "TP, Prec. (%), LCA, and Share (%) are omitted. They require manual validation."
)
TABLE6_NOTE = (
    "FP w/o Stage 1, FP w/ Stage 1, Removed FP, Removed TP, and both Prec. (%) "
    "columns are omitted. They require manual validation. "
    "Alerts w/o Stage 1, Alerts w/ Stage 1, and Removed are the alert counts "
    "produced by the analyzer."
)
TABLE7_NOTE = (
    "Same columns as Table VII. "
    "The paper reports this measurement on the cross-vendor dataset. "
    "CCL time includes firmware unpacking. "
    "CCL, SAI, and FBLG are the three stages of CAF Identifier. "
    "BGPC and SGEC are the two stages of the Exploitable LCA Analyzer."
)

_BOLD = Font(name="Calibri", size=10, bold=True)
_DATA = Font(name="Calibri", size=10)
_NOTE = Font(name="Calibri", size=9, italic=True)
_DETAIL_HDR_FILL = PatternFill("solid", fgColor="1F4E79")
_DETAIL_HDR_FONT = Font(name="Calibri", size=10, bold=True, color="FFFFFF")
_THIN = Border(
    left=Side(style="thin", color="666666"),
    right=Side(style="thin", color="666666"),
    top=Side(style="thin", color="666666"),
    bottom=Side(style="thin", color="666666"),
)
_LEFT = Alignment(horizontal="left", vertical="center")
_RIGHT = Alignment(horizontal="right", vertical="center")


@dataclass
class TableBlock:
    caption: str
    headers: List[str]
    rows: List[List[Any]]
    note: str = ""


@dataclass
class DetailSheet:
    sheet: str
    headers: List[str]
    rows: List[List[Any]]


@dataclass
class PaperTable:
    sheet: str
    blocks: List[TableBlock] = field(default_factory=list)
    detail_sheets: List[DetailSheet] = field(default_factory=list)

    def text(self) -> str:
        parts: List[str] = []
        for block in self.blocks:
            parts.append(block.caption)
            parts.append(_render(block.headers, block.rows))
            parts.append("")
        return "\n".join(parts).rstrip() + "\n"


def table_iii(states: Sequence[FirmwareState]) -> PaperTable:
    headers = ["Dataset", "Vendor", "Model / Series", "Read Det.", "Write Det."]
    rows: List[List[Any]] = []
    for dataset, groups in _grouped(states):
        read_total = 0
        write_total = 0
        images = 0
        for vendor, model, members in groups:
            read_det, write_det = _interface_counts(members)
            read_total += read_det
            write_total += write_det
            images += len(members)
            rows.append([dataset, vendor, model, read_det, write_det])
        label = _dataset_total_label(dataset, groups, images)
        rows.append([dataset, "Total", label, read_total, write_total])
    return PaperTable(
        sheet="Table III",
        blocks=[
            TableBlock(
                caption=(
                    "Table III. Configuration-read/write interfaces identified "
                    "by CAF Identifier."
                ),
                headers=headers,
                rows=rows,
                note=TABLE3_NOTE,
            )
        ],
        detail_sheets=[_table_iii_details(states)],
    )


def table_iv(step2: Step2Result) -> PaperTable:
    headers = ["Method", "Det."]
    rows = [
        [name, int((step2.method_stats.get(name) or {}).get("det") or 0)]
        for name in (
            VARIANT_UNPAIRED,
            VARIANT_PAIRED,
            VARIANT_WO_GUARD,
            VARIANT_FULL,
        )
    ]
    return PaperTable(
        sheet="Table IV",
        blocks=[
            TableBlock(
                caption=(
                    "Table IV. Ablation of semantic pairing, FBLG recovery, "
                    "and the structural guard."
                ),
                headers=headers,
                rows=rows,
                note=TABLE4_NOTE,
            )
        ],
        detail_sheets=[_table_iv_details(step2)],
    )


def table_v(states: Sequence[FirmwareState]) -> PaperTable:
    headers = ["Dataset", "Vendor", "Model / Series", "Alerts"]
    rows: List[List[Any]] = []
    for dataset, groups in _grouped(states):
        alert_total = 0
        images = 0
        for vendor, model, members in groups:
            alerts = _alert_count(members)
            alert_total += alerts
            images += len(members)
            rows.append([dataset, vendor, model, alerts])
        label = _dataset_total_label(dataset, groups, images)
        rows.append([dataset, "Total", label, alert_total])
    return PaperTable(
        sheet="Table V",
        blocks=[
            TableBlock(
                caption=(
                    "Table V. Source-to-sink flows identified by the "
                    "Exploitable LCA Analyzer."
                ),
                headers=headers,
                rows=rows,
                note=TABLE5_NOTE,
            )
        ],
        detail_sheets=[_table_v_details(states)],
    )


def table_vi(states: Sequence[FirmwareState], step5: Step5Result) -> PaperTable:
    headers = ["Dataset", "Alerts w/o Stage 1", "Alerts w/ Stage 1", "Removed"]
    present = []
    for dataset, _groups in _grouped(states):
        if dataset not in present:
            present.append(dataset)
    rank = {SATC_LABEL: 0, CROSS_VENDOR_LABEL: 1}
    present.sort(key=lambda name: (rank.get(name, 2), name.lower()))
    rows: List[List[Any]] = []
    for dataset in present:
        stats = step5.per_dataset.get(dataset) or {}
        rows.append(
            [
                dataset,
                int(stats.get("alerts_wo_stage1") or 0),
                int(stats.get("alerts_w_stage1") or 0),
                int(stats.get("removed_alerts") or 0),
            ]
        )
    return PaperTable(
        sheet="Table VI",
        blocks=[
            TableBlock(
                caption=(
                    "Table VI. Ablation of Stage 1: Boot-Guided Persistence Confirmation."
                ),
                headers=headers,
                rows=rows,
                note=TABLE6_NOTE,
            )
        ],
        detail_sheets=[_table_vi_details(step5)],
    )


def table_vii(states: Sequence[FirmwareState]) -> PaperTable:
    headers = [
        "Vendor",
        "Device",
        "#Bin",
        "CCL (s)",
        "SAI (s)",
        "FBLG (s)",
        "BGPC (s)",
        "SGEC (s)",
        "Total (s)",
    ]
    blocks: List[TableBlock] = []
    by_dataset: dict[str, List[FirmwareState]] = defaultdict(list)
    for state in states:
        by_dataset[state.meta.dataset].append(state)
    datasets = ordered_datasets(state.meta for state in states)
    cross_name = CROSS_VENDOR_LABEL
    if cross_name in by_dataset:
        blocks.append(
            TableBlock(
                caption=(
                    "Table VII. Static-analysis runtime on the cross-vendor dataset."
                ),
                headers=headers,
                rows=_runtime_rows(by_dataset[cross_name]),
                note=TABLE7_NOTE,
            )
        )
    for dataset in datasets:
        if dataset == cross_name:
            continue
        blocks.append(
            TableBlock(
                caption=f"Table VII ({dataset}). Static-analysis runtime.",
                headers=headers,
                rows=_runtime_rows(by_dataset[dataset]),
                note=TABLE7_NOTE,
            )
        )
    if not blocks:
        blocks.append(
            TableBlock(
                caption="Table VII. Static-analysis runtime.",
                headers=headers,
                rows=[],
                note=TABLE7_NOTE,
            )
        )
    return PaperTable(
        sheet="Table VII",
        blocks=blocks,
        detail_sheets=[_table_vii_details(states)],
    )


def print_table(table: PaperTable) -> None:
    if not style.color_enabled():
        print(table.text(), flush=True)
        return
    parts: List[str] = [""]
    for block in table.blocks:
        parts.append(style.bold(style.cyan(block.caption)))
        parts.append(_render_styled(block.headers, block.rows))
        parts.append("")
    print("\n".join(parts).rstrip() + "\n", flush=True)


def write_table(path: str | Path, table: PaperTable) -> Path:
    return write_workbook(path, [table])


def write_workbook(path: str | Path, tables: Sequence[PaperTable]) -> Path:
    destination = Path(path).resolve()
    destination.parent.mkdir(parents=True, exist_ok=True)
    workbook = Workbook()
    first = True
    for table in tables:
        if first:
            sheet = workbook.active
            sheet.title = table.sheet[:31]
            first = False
        else:
            sheet = workbook.create_sheet(table.sheet[:31])
        _write_sheet(sheet, table)
    for table in tables:
        for detail in table.detail_sheets:
            sheet = workbook.create_sheet(detail.sheet[:31])
            _write_detail_sheet(sheet, detail)
    workbook.save(destination)
    return destination


def _write_detail_sheet(sheet, detail: DetailSheet) -> None:
    for col, header in enumerate(detail.headers, 1):
        cell = sheet.cell(row=1, column=col, value=header)
        cell.font = _DETAIL_HDR_FONT
        cell.fill = _DETAIL_HDR_FILL
        cell.border = _THIN
        cell.alignment = _LEFT
    for row_idx, values in enumerate(detail.rows, 2):
        for col, value in enumerate(values, 1):
            cell = sheet.cell(row=row_idx, column=col, value=value)
            cell.font = _DATA
            cell.border = _THIN
            if isinstance(value, bool):
                cell.value = "Yes" if value else "No"
                cell.alignment = _LEFT
            elif isinstance(value, float):
                cell.number_format = "0.00"
                cell.alignment = _RIGHT
            elif isinstance(value, int):
                cell.number_format = "#,##0"
                cell.alignment = _RIGHT
            else:
                cell.alignment = _LEFT
    sheet.freeze_panes = "A2"
    if detail.headers:
        last_col = get_column_letter(len(detail.headers))
        sheet.auto_filter.ref = f"A1:{last_col}{max(1, len(detail.rows) + 1)}"
    for col in range(1, len(detail.headers) + 1):
        letter = get_column_letter(col)
        longest = 12
        for cell in sheet[letter]:
            if cell.value is None:
                continue
            longest = max(longest, min(len(str(cell.value)) + 2, 72))
        sheet.column_dimensions[letter].width = longest


def _write_sheet(sheet, table: PaperTable) -> None:
    row_idx = 1
    width = 1
    for block in table.blocks:
        width = max(width, len(block.headers))
        sheet.cell(row=row_idx, column=1, value=block.caption).font = _BOLD
        if len(block.headers) > 1:
            sheet.merge_cells(
                start_row=row_idx,
                start_column=1,
                end_row=row_idx,
                end_column=len(block.headers),
            )
        row_idx += 1
        for col, header in enumerate(block.headers, 1):
            cell = sheet.cell(row=row_idx, column=col, value=header)
            cell.font = _BOLD
            cell.border = _THIN
            cell.alignment = _LEFT if col <= 2 else _RIGHT
        row_idx += 1
        for values in block.rows:
            bold = _is_summary_row(values)
            for col, value in enumerate(values, 1):
                cell = sheet.cell(row=row_idx, column=col, value=value)
                cell.font = _BOLD if bold else _DATA
                cell.border = _THIN
                cell.alignment = _LEFT if col <= 2 else _RIGHT
                if isinstance(value, float):
                    cell.number_format = "0.00"
                elif isinstance(value, int):
                    cell.number_format = "#,##0"
            row_idx += 1
        if block.note:
            sheet.cell(row=row_idx, column=1, value=block.note).font = _NOTE
            if len(block.headers) > 1:
                sheet.merge_cells(
                    start_row=row_idx,
                    start_column=1,
                    end_row=row_idx,
                    end_column=len(block.headers),
                )
            row_idx += 2
    for col in range(1, width + 1):
        letter = get_column_letter(col)
        longest = 12
        for cell in sheet[letter]:
            if cell.value is None:
                continue
            longest = max(longest, min(len(str(cell.value)) + 2, 72))
        sheet.column_dimensions[letter].width = longest


def _is_summary_row(values: Sequence[Any]) -> bool:
    for value in values[:2]:
        text = str(value or "")
        if text in {"Total", "Average"}:
            return True
    return False


def _render(headers: Sequence[str], rows: Sequence[Sequence[Any]]) -> str:
    text_rows = [[_text(value) for value in row] for row in rows]
    widths = [len(header) for header in headers]
    for row in text_rows:
        for index, value in enumerate(row):
            widths[index] = max(widths[index], len(value))

    def line(cells: Sequence[str]) -> str:
        return "  ".join(cell.ljust(widths[index]) for index, cell in enumerate(cells))

    body = [line(list(headers)), line(["-" * width for width in widths])]
    body.extend(line(row) for row in text_rows)
    return "\n".join(body)


def _render_styled(headers: Sequence[str], rows: Sequence[Sequence[Any]]) -> str:
    text_rows = [[_text(value) for value in row] for row in rows]
    widths = [len(header) for header in headers]
    for row in text_rows:
        for index, value in enumerate(row):
            widths[index] = max(widths[index], len(value))

    def line(cells: Sequence[str]) -> str:
        return "  ".join(cell.ljust(widths[index]) for index, cell in enumerate(cells))

    body = [
        style.bold(line(list(headers))),
        style.dim(line(["-" * width for width in widths])),
    ]
    for raw_row, text_row in zip(rows, text_rows):
        rendered = line(text_row)
        if _is_summary_row(raw_row):
            rendered = style.bold(style.green(rendered))
        body.append(rendered)
    return "\n".join(body)


def _text(value: Any) -> str:
    if isinstance(value, float):
        return f"{value:,.2f}"
    if isinstance(value, int):
        return f"{value:,}"
    return str(value)


def _grouped(
    states: Sequence[FirmwareState],
) -> List[Tuple[str, List[Tuple[str, str, List[FirmwareState]]]]]:
    by_dataset: dict[str, List[FirmwareState]] = defaultdict(list)
    for state in states:
        by_dataset[state.meta.dataset].append(state)
    grouped_sets = []
    for dataset in ordered_datasets(state.meta for state in states):
        buckets: dict[Tuple[str, str, str], List[FirmwareState]] = defaultdict(list)
        sort_keys = {}
        for state in by_dataset[dataset]:
            key = group_key_for_summary(state.meta)
            buckets[key].append(state)
            sort_key = summary_group_sort_key(state.meta)
            if key not in sort_keys or sort_key < sort_keys[key]:
                sort_keys[key] = sort_key
        groups: List[Tuple[str, str, List[FirmwareState]]] = []
        for key in sorted(buckets, key=lambda item: sort_keys[item]):
            _dataset, vendor, model = key
            members = sorted(buckets[key], key=lambda state: state.meta.sort_key)
            if is_satc_dataset(dataset):
                model = satc_series_for_vendor(
                    vendor, [member.job.device_model for member in members]
                )
            groups.append((vendor, model, members))
        grouped_sets.append((dataset, groups))
    return grouped_sets


def _dataset_total_label(
    dataset: str,
    groups: Sequence[Tuple[str, str, List[FirmwareState]]],
    images: int,
) -> str:
    if is_satc_dataset(dataset):
        noun = "image" if images == 1 else "images"
        return f"{images} {noun}"
    models = len(groups)
    noun = "model" if models == 1 else "models"
    return f"{models} {noun}"


def _interface_counts(members: Sequence[FirmwareState]) -> Tuple[int, int]:
    read_det = 0
    write_det = 0
    for state in members:
        for row in state.caf_rows:
            operation = str(row.get("operation") or "").lower()
            if operation == "read":
                read_det += 1
            elif operation == "write":
                write_det += 1
    return read_det, write_det


def _truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value or "").strip().lower() in {"true", "1", "yes"}


def _alert_count(members: Sequence[FirmwareState]) -> int:
    count = 0
    for state in members:
        for alert in (state.vuln_document or {}).get("alerts") or []:
            if _truthy(alert.get("vulnerable")):
                count += 1
    return count


def _runtime_rows(states: Sequence[FirmwareState]) -> List[List[Any]]:
    rows: List[List[Any]] = []
    totals = [0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]
    devices = 0
    for state in sorted(states, key=lambda item: item.meta.sort_key):
        timing = state.timing
        bins = int(timing.candidate_bins)
        ccl = round(float(timing.extract_seconds), 2)
        sai = round(float(timing.identify_seconds), 2)
        fblg = round(float(timing.fblg_total_seconds), 2)
        bgpc = round(float(timing.volatility_seconds), 2)
        sgec = round(float(timing.taint_seconds), 2)
        total = round(ccl + sai + fblg + bgpc + sgec, 2)
        device = state.job.device_model if state.meta.is_satc else state.meta.model
        rows.append(
            [state.meta.vendor, device, bins, ccl, sai, fblg, bgpc, sgec, total]
        )
        totals[0] += bins
        totals[1] += ccl
        totals[2] += sai
        totals[3] += fblg
        totals[4] += bgpc
        totals[5] += sgec
        totals[6] += total
        devices += 1
    if devices:
        average = [round(value / devices, 2) for value in totals]
        rows.append(
            [
                "Average",
                "-",
                average[0],
                average[1],
                average[2],
                average[3],
                average[4],
                average[5],
                average[6],
            ]
        )
        rows.append(["Total", "-", totals[0], *[round(value, 2) for value in totals[1:]]])
    return rows


def _ordered_states(states: Sequence[FirmwareState]) -> List[FirmwareState]:
    ordered: List[FirmwareState] = []
    for _dataset, groups in _grouped(states):
        for _vendor, _model, members in groups:
            ordered.extend(members)
    return ordered


def _table_iii_details(states: Sequence[FirmwareState]) -> DetailSheet:
    headers = [
        "Index",
        "Dataset",
        "Vendor",
        "Model",
        "Device",
        "Operation",
        "Binary",
        "Function",
        "Address",
        "Member Type",
        "Mechanism",
        "Kappa",
        "Budget",
        "Anchor",
        "Root",
        "Anonymous",
        "Binary Path",
    ]
    rows: List[List[Any]] = []
    idx = 0
    for state in _ordered_states(states):
        for row in state.caf_rows:
            idx += 1
            rows.append(
                [
                    idx,
                    state.meta.dataset,
                    state.meta.vendor,
                    state.meta.model,
                    state.job.device_model,
                    str(row.get("operation") or ""),
                    str(row.get("binary_name") or ""),
                    str(row.get("function_name") or ""),
                    str(row.get("function_address") or ""),
                    str(row.get("member_type") or ""),
                    str(row.get("mechanism") or ""),
                    row.get("kappa"),
                    row.get("budget"),
                    str(row.get("anchor_function") or ""),
                    str(row.get("root_function") or ""),
                    bool(row.get("is_anonymous")),
                    str(row.get("binary_path") or ""),
                ]
            )
    return DetailSheet(sheet="Table III Details", headers=headers, rows=rows)


def _table_iv_details(step2: Step2Result) -> DetailSheet:
    headers = [
        "Index",
        "Method",
        "Dataset",
        "Vendor",
        "Model",
        "Device",
        "Operation",
        "Binary",
        "Function",
        "Address",
        "Member Type",
        "Kappa",
        "Budget",
        "Anonymous",
        "In LLM-paired",
        "Removed by Guard",
        "Binary Path",
    ]
    rows: List[List[Any]] = []
    for idx, row in enumerate(step2.rows, 1):
        rows.append(
            [
                idx,
                str(row.get("variant") or ""),
                str(row.get("dataset") or ""),
                str(row.get("vendor") or ""),
                str(row.get("display_model") or ""),
                str(row.get("device_model") or ""),
                str(row.get("operation") or ""),
                str(row.get("binary_name") or ""),
                str(row.get("function_name") or ""),
                str(row.get("function_address") or ""),
                str(row.get("member_type") or ""),
                row.get("kappa"),
                row.get("budget"),
                bool(row.get("is_anonymous")),
                row.get("in_llm_paired"),
                row.get("removed_by_guard"),
                str(row.get("binary_path") or ""),
            ]
        )
    return DetailSheet(sheet="Table IV Details", headers=headers, rows=rows)


def _table_v_details(states: Sequence[FirmwareState]) -> DetailSheet:
    headers = [
        "Index",
        "Dataset",
        "Vendor",
        "Model",
        "Device",
        "Binary",
        "Type",
        "Function",
        "Address",
        "Source Function",
        "Source Key",
        "Sink Function",
        "Execution Path",
        "Binary Path",
    ]
    rows: List[List[Any]] = []
    idx = 0
    for state in _ordered_states(states):
        for alert in (state.vuln_document or {}).get("alerts") or []:
            if not _truthy(alert.get("vulnerable")):
                continue
            idx += 1
            rows.append(
                [
                    idx,
                    state.meta.dataset,
                    state.meta.vendor,
                    state.meta.model,
                    state.job.device_model,
                    str(alert.get("binary") or ""),
                    str(alert.get("type") or ""),
                    str(alert.get("function") or ""),
                    str(alert.get("address") or ""),
                    str(alert.get("source_function") or ""),
                    str(alert.get("source_key") or ""),
                    str(alert.get("sink_function") or ""),
                    str(alert.get("path_str") or ""),
                    str(alert.get("path") or ""),
                ]
            )
    return DetailSheet(sheet="Table V Details", headers=headers, rows=rows)


def _table_vi_details(step5: Step5Result) -> DetailSheet:
    headers = [
        "Index",
        "Dataset",
        "Vendor",
        "Model",
        "Device",
        "Binary",
        "Type",
        "Function",
        "Address",
        "Source Function",
        "Source Key",
        "Sink Function",
        "Prune Reason",
        "Execution Path",
        "Binary Path",
    ]
    rows: List[List[Any]] = []
    for idx, alert in enumerate(step5.pruned_alerts, 1):
        rows.append(
            [
                idx,
                str(alert.get("dataset") or ""),
                str(alert.get("vendor") or ""),
                str(alert.get("display_model") or ""),
                str(alert.get("device_model") or ""),
                str(alert.get("binary") or ""),
                str(alert.get("type") or ""),
                str(alert.get("function") or ""),
                str(alert.get("address") or ""),
                str(alert.get("source_function") or ""),
                str(alert.get("source_key") or ""),
                str(alert.get("sink_function") or ""),
                str(alert.get("fp_reason") or ""),
                str(alert.get("path_str") or ""),
                str(alert.get("path") or ""),
            ]
        )
    return DetailSheet(sheet="Table VI Details", headers=headers, rows=rows)


def _table_vii_details(states: Sequence[FirmwareState]) -> DetailSheet:
    headers = [
        "Index",
        "Dataset",
        "Vendor",
        "Model",
        "Device",
        "#Bin",
        "CCL (s)",
        "SAI (s)",
        "IDA (s)",
        "FBLG Engine (s)",
        "FBLG Total (s)",
        "BGPC (s)",
        "SGEC (s)",
        "Total (s)",
        "Export (s)",
        "Status",
        "Note",
        "Input Path",
    ]
    rows: List[List[Any]] = []
    for idx, state in enumerate(_ordered_states(states), 1):
        t = state.timing
        ccl = round(float(t.extract_seconds), 2)
        sai = round(float(t.identify_seconds), 2)
        ida_s = round(float(t.ida_seconds), 2)
        fblg_e = round(float(t.fblg_seconds), 2)
        fblg_t = round(float(t.fblg_total_seconds), 2)
        bgpc = round(float(t.volatility_seconds), 2)
        sgec = round(float(t.taint_seconds), 2)
        total = round(ccl + sai + fblg_t + bgpc + sgec, 2)
        rows.append(
            [
                idx,
                state.meta.dataset,
                state.meta.vendor,
                state.meta.model,
                state.job.device_model,
                int(t.candidate_bins),
                ccl,
                sai,
                ida_s,
                fblg_e,
                fblg_t,
                bgpc,
                sgec,
                total,
                round(float(t.export_seconds), 2),
                str(t.status or ""),
                str(t.note or ""),
                str(t.input_path or ""),
            ]
        )
    return DetailSheet(sheet="Table VII Details", headers=headers, rows=rows)

