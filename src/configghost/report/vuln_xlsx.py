"""Workbook serializer for SGEC candidate source-to-sink flows (vulnerabilities.xlsx)."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Mapping, Sequence

from .xlsx import write_workbook

SUMMARY_HEADERS = (
    "Index",
    "Dataset",
    "Device/Model",
    "Binary Name",
    "Binary Path",
    "Status",
    "Alerts",
    "Confirmed",
    "Filtered",
    "Pruned by BGPC",
    "Note",
)

ALERT_HEADERS = (
    "Index",
    "Dataset",
    "Device/Model",
    "Binary Name",
    "Binary Path",
    "Vulnerable",
    "Type",
    "Function",
    "Address",
    "Source Key",
    "Source Function",
    "Sink Function",
    "FP Reason",
    "Execution Path",
    "Source JSON",
)


def _text(value: object) -> str:
    return str(value or "").strip()


def _is_true(value: object) -> bool:
    return _text(value).lower() in {"true", "1", "yes"}


def _is_pruned(item: Mapping[str, Any]) -> bool:
    reason = _text(item.get("fp_reason")).lower()
    return "bgpc" in reason or "ilca" in reason or "volatile" in reason


def _item_dataset(item: Mapping[str, Any], document: Mapping[str, Any]) -> str:
    return _text(item.get("dataset")) or _text(document.get("dataset"))


def _item_device(item: Mapping[str, Any], document: Mapping[str, Any]) -> str:
    return _text(item.get("device_model")) or _text(document.get("device_model"))


def summary_rows(document: Mapping[str, Any]) -> list[dict[str, Any]]:
    preset = document.get("summary_rows")
    if preset:
        return [dict(row) for row in preset]

    groups: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    for item in document.get("alerts") or []:
        key = (
            _item_dataset(item, document),
            _item_device(item, document),
            _text(item.get("binary")),
            _text(item.get("path")),
        )
        row = groups.setdefault(
            key,
            {
                "dataset": key[0],
                "device_model": key[1],
                "binary": key[2],
                "path": key[3],
                "status": _text(document.get("status")) or "ok",
                "alerts": 0,
                "confirmed": 0,
                "filtered": 0,
                "pruned_by_ilca": 0,
                "note": "",
            },
        )
        row["alerts"] += 1
        if _is_true(item.get("vulnerable")):
            row["confirmed"] += 1
        else:
            row["filtered"] += 1
        if _is_pruned(item):
            row["pruned_by_ilca"] += 1

    device = _text(document.get("device_model"))
    if not groups and device and device != "(merged)":
        summary = document.get("summary") or {}
        return [
            {
                "dataset": _text(document.get("dataset")),
                "device_model": device,
                "binary": "",
                "path": "",
                "status": _text(document.get("status")) or "ok",
                "alerts": 0,
                "confirmed": int(summary.get("confirmed") or 0),
                "filtered": int(summary.get("filtered") or 0),
                "pruned_by_ilca": int(summary.get("pruned_by_ilca") or 0),
                "note": _text(document.get("note")),
            }
        ]
    return [groups[key] for key in sorted(groups)]


def write(path: str | Path, document: Mapping[str, Any]) -> Path:
    rows = list(document.get("alerts") or [])
    body = []
    for index, item in enumerate(summary_rows(document), 1):
        body.append(
            [
                index,
                item.get("dataset", ""),
                item.get("device_model", ""),
                item.get("binary", ""),
                item.get("path", ""),
                item.get("status", ""),
                item.get("alerts", 0),
                item.get("confirmed", 0),
                item.get("filtered", 0),
                item.get("pruned_by_ilca", 0),
                item.get("note", ""),
            ]
        )
    return write_workbook(
        path,
        [
            ("summary", SUMMARY_HEADERS, body),
            (
                "alerts",
                ALERT_HEADERS,
                [
                    [
                        index,
                        _item_dataset(item, document),
                        _item_device(item, document),
                        item.get("binary", ""),
                        item.get("path", ""),
                        item.get("vulnerable", ""),
                        item.get("type", ""),
                        item.get("function", ""),
                        item.get("address", ""),
                        item.get("source_key", ""),
                        item.get("source_function", ""),
                        item.get("sink_function", ""),
                        item.get("fp_reason", ""),
                        item.get("path_str", ""),
                        item.get("source", ""),
                    ]
                    for index, item in enumerate(rows, 1)
                ],
            ),
        ],
    )


def merge_documents(documents: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    alerts: list[dict[str, Any]] = []
    rows: list[dict[str, Any]] = []
    notes = []
    confirmed = 0
    filtered = 0
    pruned = 0
    binaries = 0
    for document in documents:
        dataset = _text(document.get("dataset"))
        device = _text(document.get("device_model"))
        summary = document.get("summary") or {}
        binaries += int(summary.get("binaries") or 0)
        confirmed += int(summary.get("confirmed") or 0)
        filtered += int(summary.get("filtered") or 0)
        pruned += int(summary.get("pruned_by_ilca") or 0)
        local = []
        for item in document.get("alerts") or []:
            row = dict(item)
            row.setdefault("dataset", dataset)
            row.setdefault("device_model", device)
            local.append(row)
            alerts.append(row)
        rows.extend(
            summary_rows(
                {
                    **dict(document),
                    "dataset": dataset,
                    "device_model": device,
                    "alerts": local,
                    "summary_rows": None,
                }
            )
        )
        if document.get("note"):
            notes.append(str(document["note"]))
    return {
        "dataset": "",
        "device_model": "",
        "status": "ok",
        "note": "; ".join(notes),
        "summary": {
            "binaries": binaries,
            "confirmed": confirmed,
            "filtered": filtered,
            "pruned_by_ilca": pruned,
        },
        "summary_rows": rows,
        "alerts": alerts,
    }
