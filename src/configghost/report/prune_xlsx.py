"""Workbook serializer for BGPC persistence confirmation results (pruning.xlsx)."""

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
    "Analyzed Writes",
    "Confirmed Volatile Keys",
    "Note",
)

KEYS_HEADERS = (
    "Index",
    "Dataset",
    "Device/Model",
    "Binary Name",
    "Binary Path",
    "Key",
    "Value",
    "API",
    "Address",
    "Function",
    "Step1 Immutable",
    "Step1 Detail",
    "Step3 Must Reach",
    "Step3 Detail",
    "Confirmed Volatile",
    "Source JSON",
)


def _text(value: object) -> str:
    return str(value or "").strip()


def _is_true(value: object) -> bool:
    return _text(value).lower() in {"true", "1", "yes"}


def _item_dataset(item: Mapping[str, Any], document: Mapping[str, Any]) -> str:
    return _text(item.get("dataset")) or _text(document.get("dataset"))


def _item_device(item: Mapping[str, Any], document: Mapping[str, Any]) -> str:
    return _text(item.get("device_model")) or _text(document.get("device_model"))


def summary_rows(document: Mapping[str, Any]) -> list[dict[str, Any]]:
    preset = document.get("summary_rows")
    if preset:
        return [dict(row) for row in preset]

    groups: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    for item in document.get("results") or []:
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
                "analyzed": 0,
                "confirmed": 0,
                "note": "",
            },
        )
        row["analyzed"] += 1
        if _is_true(item.get("confirmed_volatile")):
            row["confirmed"] += 1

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
                "analyzed": int(summary.get("analyzed") or 0),
                "confirmed": int(summary.get("confirmed") or 0),
                "note": _text(document.get("note")),
            }
        ]
    return [groups[key] for key in sorted(groups)]


def write(path: str | Path, document: Mapping[str, Any]) -> Path:
    rows = list(document.get("results") or [])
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
                item.get("analyzed", 0),
                item.get("confirmed", 0),
                item.get("note", ""),
            ]
        )
    return write_workbook(
        path,
        [
            ("summary", SUMMARY_HEADERS, body),
            (
                "volatile_keys",
                KEYS_HEADERS,
                [
                    [
                        index,
                        _item_dataset(item, document),
                        _item_device(item, document),
                        item.get("binary", ""),
                        item.get("path", ""),
                        item.get("key", ""),
                        item.get("value", ""),
                        item.get("api", ""),
                        item.get("address", ""),
                        item.get("function", ""),
                        item.get("step1_passed", ""),
                        item.get("step1_detail", ""),
                        item.get("step3_passed", ""),
                        item.get("step3_detail", ""),
                        item.get("confirmed_volatile", ""),
                        item.get("source", ""),
                    ]
                    for index, item in enumerate(rows, 1)
                ],
            ),
        ],
    )


def merge_documents(documents: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    results: list[dict[str, Any]] = []
    rows: list[dict[str, Any]] = []
    notes = []
    binaries = 0
    analyzed = 0
    confirmed = 0
    for document in documents:
        dataset = _text(document.get("dataset"))
        device = _text(document.get("device_model"))
        summary = document.get("summary") or {}
        binaries += int(summary.get("binaries") or 0)
        analyzed += int(summary.get("analyzed") or 0)
        confirmed += int(summary.get("confirmed") or 0)
        local = []
        for item in document.get("results") or []:
            row = dict(item)
            row.setdefault("dataset", dataset)
            row.setdefault("device_model", device)
            local.append(row)
            results.append(row)
        rows.extend(
            summary_rows(
                {
                    **dict(document),
                    "dataset": dataset,
                    "device_model": device,
                    "results": local,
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
            "analyzed": analyzed,
            "confirmed": confirmed,
        },
        "summary_rows": rows,
        "results": results,
    }
