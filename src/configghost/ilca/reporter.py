"""Exploitable LCA Analyzer Stage 1 (BGPC): serializes confirmed non-surviving attributes and per-site audit records."""

import csv
import json
import os

from .utils import log


_INTERNAL_FIELDS = {"caller_ea"}


def _clean(record: dict) -> dict:
    return {k: v for k, v in record.items() if k not in _INTERNAL_FIELDS}


def save_results(results: list, output_dir: str):
    os.makedirs(output_dir, exist_ok=True)
    _save_csv(results, output_dir)
    _save_json(results, output_dir)
    _save_step_reports(results, output_dir)


def _save_csv(results: list, output_dir: str):
    csv_path = os.path.join(output_dir, "volatile_fields.csv")
    fieldnames = [
        "Field_Key", "Value", "API", "Address", "Function",
        "Step1_Immutable", "Step1_Detail",
        "Step2_PostDom", "Step2_Detail",
        "Step3_MustReach", "Step3_Detail",
        "Confirmed_Volatile",
    ]
    try:
        with open(csv_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            for r in results:
                writer.writerow({
                    "Field_Key": r["key"],
                    "Value": r["value"],
                    "API": r["api"],
                    "Address": r["address"],
                    "Function": r["function"],
                    "Step1_Immutable": r["step1_passed"],
                    "Step1_Detail": r.get("step1_detail", ""),
                    "Step2_PostDom": r["step2_passed"],
                    "Step2_Detail": r.get("step2_detail", ""),
                    "Step3_MustReach": r["step3_passed"],
                    "Step3_Detail": r.get("step3_detail", ""),
                    "Confirmed_Volatile": r["confirmed_volatile"],
                })
        log(f"CSV report saved: {csv_path}")
    except Exception as e:
        log(f"failed to save CSV: {e}", "ERROR")


def _save_json(results: list, output_dir: str):
    json_path = os.path.join(output_dir, "volatility_result.json")
    try:
        volatile_keys = sorted({
            r["key"] for r in results
            if r["confirmed_volatile"] and r["key"] != "unknown"
        })
        output = {
            "summary": {
                "total_analyzed": len(results),
                "confirmed_volatile": sum(1 for r in results if r["confirmed_volatile"]),
                "step1_passed": sum(1 for r in results if r["step1_passed"]),
                "step2_passed": sum(1 for r in results if r.get("step2_passed") is True),
                "step3_passed": sum(1 for r in results if r["step3_passed"]),
            },
            "volatile_keys": volatile_keys,
            "volatile_attributes": [
                _clean(r) for r in results if r["confirmed_volatile"]
            ],
            "all_analyzed_calls": [_clean(r) for r in results],
        }
        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(output, f, indent=2, ensure_ascii=False)
        log(f"JSON report saved: {json_path}")
    except Exception as e:
        log(f"failed to save JSON: {e}", "ERROR")


def _save_step_reports(results: list, output_dir: str):
    step1_path = os.path.join(output_dir, "step1_constant_value.json")
    step1_data = [
        {
            "key": r["key"],
            "value": r["value"],
            "api": r["api"],
            "address": r["address"],
            "function": r["function"],
            "is_constant": r["step1_passed"],
            "detail": r.get("step1_detail", ""),
        }
        for r in results
    ]

    step3_path = os.path.join(output_dir, "step3_must_reachable.json")
    step3_data = [
        {
            "key": r["key"],
            "api": r["api"],
            "address": r["address"],
            "function": r["function"],
            "is_must_reachable": r["step3_passed"],
            "detail": r.get("step3_detail", ""),
        }
        for r in results
        if r["step1_passed"]
    ]

    try:
        with open(step1_path, "w", encoding="utf-8") as f:
            json.dump(step1_data, f, indent=2, ensure_ascii=False)
        log(f"Step 1 report saved: {step1_path}")

        with open(step3_path, "w", encoding="utf-8") as f:
            json.dump(step3_data, f, indent=2, ensure_ascii=False)
        log(f"Step 3 report saved: {step3_path}")
    except Exception as e:
        log(f"failed to save step reports: {e}", "ERROR")
