"""Exploitable LCA Analyzer orchestrator: runs BGPC (Stage 1) and SGEC (Stage 2), pruning flows on non-surviving attributes N."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..core.artifacts import save_json, write_manifest
from ..core.config import AppConfig
from ..ida.mine_runner import analyze_for_mine
from ..ida.runner import find_ida
from ..report import prune_xlsx, vuln_xlsx
from .targets import TargetBinary, is_ilca_only, load_targets


def default_catalog_path() -> Path:
    candidates = [
        Path(__file__).resolve().parents[3] / "catalogs" / "config_functions.xlsx",
        Path.cwd() / "catalogs" / "config_functions.xlsx",
    ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return candidates[0]


def _safe_name(name: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("_")
    return cleaned or "binary"


def _existing_ida_database(
    target: TargetBinary,
    work_root: Path | None = None,
    reuse_root: Path | None = None,
) -> Optional[Path]:
    name = f"{target.path.name}.i64"
    roots: List[Path] = []
    for candidate in (work_root,):
        if candidate is not None:
            roots.append(Path(candidate))
    for extra in os.environ.get("CONFIGGHOST_IDA_CACHE", "").split(os.pathsep):
        extra = extra.strip()
        if extra:
            path = Path(extra)
            if path not in roots:
                roots.append(path)
    if reuse_root is not None:
        path = Path(reuse_root)
        if path not in roots:
            roots.append(path)
    for root in roots:
        for sub in ("mine", "fblg"):
            folder = root / sub
            if not folder.is_dir():
                continue
            matches = list(folder.rglob(name))
            if matches:
                return matches[0]
    return None


def _collect_prune_rows(
    output: Path,
    target: TargetBinary,
    *,
    dataset: str,
    device_model: str,
) -> List[Dict[str, Any]]:
    document = {}
    source = output / "volatility_result.json"
    if source.is_file():
        document = json.loads(source.read_text(encoding="utf-8"))
    rows = []
    for item in document.get("all_analyzed_calls") or document.get("volatile_attributes") or []:
        rows.append(
            {
                "binary": target.name,
                "path": str(target.path),
                "key": item.get("key", ""),
                "value": item.get("value", ""),
                "api": item.get("api", ""),
                "address": item.get("address", ""),
                "function": item.get("function", ""),
                "step1_passed": item.get("step1_passed", ""),
                "step1_detail": item.get("step1_detail", ""),
                "step2_passed": item.get("step2_passed", ""),
                "step2_detail": item.get("step2_detail", ""),
                "step3_passed": item.get("step3_passed", ""),
                "step3_detail": item.get("step3_detail", ""),
                "confirmed_volatile": item.get("confirmed_volatile", ""),
                "source": str(source),
                "dataset": dataset,
                "device_model": device_model,
            }
        )
    return rows


def _collect_alerts(
    output: Path,
    target: TargetBinary,
    *,
    dataset: str,
    device_model: str,
) -> tuple[List[Dict[str, Any]], Dict[str, int]]:
    source = output / "vuln_report.json"
    if not source.is_file():
        return [], {"confirmed": 0, "filtered": 0, "pruned_by_ilca": 0}
    document = json.loads(source.read_text(encoding="utf-8"))
    stats = document.get("statistics") or {}
    alerts: List[Dict[str, Any]] = []
    for entry in (document.get("vulnerabilities") or []) + (document.get("filtered") or []):
        alerts.append(
            {
                "binary": target.name,
                "path": str(target.path),
                "vulnerable": entry.get("vulnerable"),
                "type": entry.get("type", ""),
                "function": entry.get("function", ""),
                "address": entry.get("sink_address") or entry.get("address") or "",
                "source_key": entry.get("source_key", ""),
                "source_function": entry.get("source_function", ""),
                "sink_function": entry.get("sink_function", ""),
                "fp_reason": entry.get("fp_reason", ""),
                "path_str": " -> ".join(entry.get("path") or []),
                "source": str(source),
                "dataset": dataset,
                "device_model": device_model,
            }
        )
    return alerts, {
        "confirmed": int(stats.get("vulnerabilities_confirmed") or 0),
        "filtered": int(stats.get("false_positives_filtered") or 0),
        "pruned_by_ilca": int(stats.get("vulns_pruned_by_ilca") or 0),
    }


def _run_target(
    target: TargetBinary,
    *,
    work_root: Path,
    catalog: Path,
    config: AppConfig,
    firmware: str,
    enable_ilca: bool,
    enable_taint: bool,
    external_keys: Path | None,
    reuse_root: Path | None,
) -> Path:
    output = work_root / "mine" / _safe_name(target.rel_path or target.name)
    output.mkdir(parents=True, exist_ok=True)
    analyze_for_mine(
        target.path,
        output,
        catalog_xlsx=catalog,
        ida_path=config.ida_path,
        firmware=firmware,
        boot_mode=target.boot_mode or "",
        enable_ilca=enable_ilca,
        enable_taint=enable_taint,
        skip_step2=config.ilca.skip_step2,
        root_function=config.ilca.root_function,
        auto_root=config.ilca.auto_root,
        external_volatile_keys=external_keys,
        existing_database=_existing_ida_database(
            target,
            work_root=work_root,
            reuse_root=Path(reuse_root) if reuse_root else None,
        ),
    )
    return output


def _is_true(value: object) -> bool:
    return str(value or "").strip().lower() in {"true", "1", "yes"}


def _volatile_key_set(rows: List[Dict[str, Any]]) -> set[str]:
    return {
        str(row.get("key") or "")
        for row in rows
        if _is_true(row.get("confirmed_volatile")) and str(row.get("key") or "")
    }


def separate_volatile_alerts(
    alerts: List[Dict[str, Any]],
    volatile_keys: set[str],
) -> tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Prune flows whose source attributes belong to the BGPC non-surviving set N."""
    kept: List[Dict[str, Any]] = []
    removed: List[Dict[str, Any]] = []
    for alert in alerts:
        if not _is_true(alert.get("vulnerable")):
            kept.append(alert)
            continue
        parts = [part for part in str(alert.get("source_key") or "").split("/") if part]
        if not parts or not any(part in volatile_keys for part in parts):
            kept.append(alert)
            continue
        surviving = [part for part in parts if part not in volatile_keys]
        if surviving:
            narrowed = dict(alert)
            narrowed["source_key"] = "/".join(surviving)
            kept.append(narrowed)
            continue
        removed.append(dict(alert))
    return kept, removed


def _is_buf_source(name: str) -> bool:
    from ..taint.config import SOURCE_MAP

    cfg = SOURCE_MAP.get(name or "")
    return bool(cfg and getattr(cfg, "buf_fill", False))


def drop_empty_source_keys(alerts: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Drop alerts with no source key. A buf-fill read has no key, so those alerts stay."""
    kept: List[Dict[str, Any]] = []
    for alert in alerts:
        if any(part.strip() for part in str(alert.get("source_key") or "").split("/")):
            kept.append(alert)
            continue
        if _is_buf_source(str(alert.get("source_function") or "")):
            kept.append(alert)
    return kept


def run_mine(
    targets_xlsx: str | Path,
    catalog_xlsx: str | Path | None,
    output_dir: str | Path,
    config: AppConfig,
    *,
    dataset: str = "",
    device_model: str = "",
    reuse_work_dir: str | Path | None = None,
) -> Dict[str, str]:
    """Execute Exploitable LCA Analyzer (BGPC Stage 1 then SGEC Stage 2) across a firmware's target binaries."""
    output = Path(output_dir).resolve()
    output.mkdir(parents=True, exist_ok=True)
    catalog = Path(catalog_xlsx).resolve() if catalog_xlsx else default_catalog_path()
    if not catalog.is_file():
        raise FileNotFoundError(f"catalog workbook not found: {catalog}")
    targets = load_targets(targets_xlsx)
    dataset = dataset or Path(targets_xlsx).parent.name
    device_model = device_model or Path(targets_xlsx).parent.name
    write_manifest(
        output,
        command="mine",
        input_path=targets_xlsx,
        config=config.to_dict(),
    )

    prune_rows: List[Dict[str, Any]] = []
    alerts: List[Dict[str, Any]] = []
    confirmed = 0
    filtered = 0
    pruned = 0
    note = ""
    analyzed = 0

    active_targets = [
        item
        for item in targets
        if item.run_taint
        or (config.ilca.enabled and (item.is_prune_target or is_ilca_only(item)))
    ]
    missing = [item for item in active_targets if not item.path.is_file()]
    runnable = [item for item in active_targets if item.path.is_file()]
    if missing:
        note = f"skipped {len(missing)} missing binaries"

    if find_ida(config.ida_path) is None:
        note = (note + "; " if note else "") + "IDA not found; pruning and taint were skipped"
    else:
        prune_targets = [
            item
            for item in runnable
            if config.ilca.enabled and (item.is_prune_target or is_ilca_only(item) or item.boot_mode)
        ]
        taint_targets = [item for item in runnable if item.run_taint]
        reuse = Path(reuse_work_dir) if reuse_work_dir else output

        for target in prune_targets:
            directory = _run_target(
                target,
                work_root=output,
                catalog=catalog,
                config=config,
                firmware=device_model,
                enable_ilca=True,
                enable_taint=False,
                external_keys=None,
                reuse_root=reuse,
            )
            prune_rows.extend(
                _collect_prune_rows(directory, target, dataset=dataset, device_model=device_model)
            )
            analyzed += 1

        for target in taint_targets:
            directory = _run_target(
                target,
                work_root=output,
                catalog=catalog,
                config=config,
                firmware=device_model,
                enable_ilca=False,
                enable_taint=True,
                external_keys=None,
                reuse_root=reuse,
            )
            local_alerts, stats = _collect_alerts(
                directory, target, dataset=dataset, device_model=device_model
            )
            alerts.extend(local_alerts)
            confirmed += stats["confirmed"]
            filtered += stats["filtered"]

    volatile_keys = _volatile_key_set(prune_rows)
    alerts, removed_alerts = separate_volatile_alerts(alerts, volatile_keys)
    alerts = drop_empty_source_keys(alerts)
    pruned = len(removed_alerts)
    confirmed = sum(1 for alert in alerts if _is_true(alert.get("vulnerable")))
    filtered = sum(1 for alert in alerts if not _is_true(alert.get("vulnerable")))

    confirmed_rows = [row for row in prune_rows if _is_true(row.get("confirmed_volatile"))]
    prune_document = {
        "dataset": dataset,
        "device_model": device_model,
        "status": "ok" if not note else "skipped",
        "note": note,
        "summary": {
            "binaries": sum(1 for item in targets if item.is_prune_target),
            "analyzed": analyzed,
            "confirmed": sum(1 for row in prune_rows if row.get("confirmed_volatile")),
        },
        "results": prune_rows,
    }
    vuln_document = {
        "dataset": dataset,
        "device_model": device_model,
        "status": "ok" if not note else "skipped",
        "note": note,
        "summary": {
            "binaries": sum(1 for item in targets if item.run_taint),
            "confirmed": confirmed,
            "filtered": filtered,
            "pruned_by_ilca": pruned,
        },
        "alerts": alerts,
    }
    volatile_document = {
        **prune_document,
        "summary": {
            **prune_document["summary"],
            "confirmed": len(confirmed_rows),
        },
        "results": confirmed_rows,
    }
    removed_document = {
        "dataset": dataset,
        "device_model": device_model,
        "status": "ok" if not note else "skipped",
        "note": "vulnerable alerts whose source keys are all volatile",
        "summary": {
            "binaries": sum(1 for item in targets if item.run_taint),
            "confirmed": len(removed_alerts),
            "filtered": 0,
            "pruned_by_ilca": len(removed_alerts),
        },
        "alerts": removed_alerts,
    }
    save_json(
        output / "firmware_volatile_keys.json",
        {
            "schema_version": "0.1",
            "volatile_keys": sorted(volatile_keys),
            "confirmed_count": len(volatile_keys),
        },
    )
    prune_path = prune_xlsx.write(output / "pruning.xlsx", prune_document)
    volatile_path = prune_xlsx.write(output / "volatile_attributes.xlsx", volatile_document)
    vuln_path = vuln_xlsx.write(output / "vulnerabilities.xlsx", vuln_document)
    removed_path = vuln_xlsx.write(output / "volatile_pruned.xlsx", removed_document)
    save_json(output / "pruning.json", prune_document)
    save_json(output / "volatile_attributes.json", volatile_document)
    save_json(output / "vulnerabilities.json", vuln_document)
    save_json(output / "volatile_pruned.json", removed_document)
    index = {
        "pruning.xlsx": str(prune_path),
        "volatile_attributes.xlsx": str(volatile_path),
        "vulnerabilities.xlsx": str(vuln_path),
        "volatile_pruned.xlsx": str(removed_path),
        "catalog.xlsx": str(catalog),
        "targets.xlsx": str(Path(targets_xlsx).resolve()),
    }
    save_json(output / "mine_results.json", index)
    return index
