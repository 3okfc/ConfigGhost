"""AE Step 5: BGPC Stage 1 persistence-confirmation ablation (Section IV-C, Table VI)."""

from __future__ import annotations

import copy
import json
from collections import defaultdict
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Sequence, Tuple

from ..core.artifacts import save_json
from ..core.config import AppConfig
from ..core.timing import Stopwatch
from ..pipeline.mine import run_mine
from ..report.catalog_merge import prepare_firmware_catalog
from .models import FirmwareState, Step3Result, Step5Result
from .step3_vuln_mining import resolve_catalog


def _is_truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value or "").strip().lower() in {"true", "1", "yes"}


def _volatile_prune_reason(alert: Mapping[str, Any]) -> str:
    key = str(alert.get("source_key") or "").strip()
    if key:
        return f"Volatile attribute: '{key}'"
    return "Volatile attribute: source key confirmed volatile"


def load_separated_volatile_alerts(work: Path) -> List[Dict[str, Any]]:
    path = Path(work) / "volatile_pruned.json"
    if not path.is_file():
        return []
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    loaded: List[Dict[str, Any]] = []
    for alert in document.get("alerts") or []:
        if not isinstance(alert, Mapping):
            continue
        item = dict(alert)
        if not str(item.get("fp_reason") or "").strip():
            item["fp_reason"] = _volatile_prune_reason(item)
        loaded.append(item)
    return loaded


def collect_pruned_alerts(
    step3_alerts: Sequence[Mapping[str, Any]],
    work: Path,
) -> List[Dict[str, Any]]:
    pruned: List[Dict[str, Any]] = []
    seen: set[Tuple[str, ...]] = set()
    for alert in list(step3_alerts):
        if not is_bgpc_pruned_alert(alert):
            continue
        item = dict(alert)
        identity = _alert_identity(item)
        if identity in seen:
            continue
        seen.add(identity)
        pruned.append(item)
    for alert in load_separated_volatile_alerts(work):
        identity = _alert_identity(alert)
        if identity in seen:
            continue
        seen.add(identity)
        pruned.append(alert)
    return pruned


def _alert_identity(alert: Mapping[str, Any]) -> Tuple[str, ...]:
    return _alert_signature(alert) + (
        str(alert.get("source_key") or ""),
        str(alert.get("path_str") or ""),
    )


def is_bgpc_pruned_alert(alert: Mapping[str, Any]) -> bool:
    if _is_truthy(alert.get("vulnerable")):
        return False
    reason = str(alert.get("fp_reason") or "").strip().lower()
    if not reason:
        return False
    return (
        reason.startswith("volatile attribute")
        or "bgpc" in reason
        or "ilca" in reason
        or "volatile" in reason
    )


def _alert_signature(alert: Mapping[str, Any]) -> Tuple[str, str, str, str, str]:
    return (
        str(alert.get("binary") or ""),
        str(alert.get("type") or ""),
        str(alert.get("function") or ""),
        str(alert.get("address") or "").lower(),
        str(alert.get("sink_function") or ""),
    )


def _prune_key_stats(prune_doc: Mapping[str, Any]) -> Tuple[int, int, int]:
    rows = list(prune_doc.get("results") or [])
    analyzed = len(rows)
    confirmed_writes = 0
    unique_keys: set[str] = set()
    for row in rows:
        if _is_truthy(row.get("confirmed_volatile")):
            confirmed_writes += 1
            key = str(row.get("key") or "").strip()
            if key:
                unique_keys.add(key)
    return analyzed, confirmed_writes, len(unique_keys)


def run(
    states: Sequence[FirmwareState],
    step3: Step3Result,
    config: AppConfig,
    output_dir: Path,
    *,
    catalog_override: Path | None = None,
    rerun_without_bgpc: bool = False,
    emit: Callable[[str], None] = print,
    on_progress: Callable[..., None] | None = None,
) -> Step5Result:
    del step3
    step_watch = Stopwatch()
    pruned_alerts: List[Dict[str, Any]] = []
    per_device: Dict[str, Dict[str, int]] = {}
    per_dataset: Dict[str, Dict[str, int]] = defaultdict(
        lambda: {
            "alerts_wo_stage1": 0,
            "alerts_w_stage1": 0,
            "removed_alerts": 0,
            "analyzed_writes": 0,
            "confirmed_writes": 0,
            "unique_volatile_keys": 0,
        }
    )

    catalog = resolve_catalog(config, catalog_override)
    mode = "rerun_ilca_disabled" if rerun_without_bgpc else "exact_diff_from_step3"
    notes: List[str] = []

    with step_watch:
        total = len(states)
        for idx, state in enumerate(states, 1):
            fw_label = (
                f"{state.meta.dataset} / {state.meta.vendor} {state.meta.model} "
                f"({state.job.device_model})"
            )
            if on_progress is not None:
                on_progress(completed=idx - 1, total=total, label=fw_label, status="running")
            else:
                emit(f"  [{idx}/{total}] BGPC ablation: {fw_label}")
            fw_watch = Stopwatch()
            with fw_watch:
                vdoc = state.vuln_document or {}
                pdoc = state.prune_document or {}
                step3_alerts = list(vdoc.get("alerts") or [])
                confirmed_w = [a for a in step3_alerts if _is_truthy(a.get("vulnerable"))]
                pruned_local: List[Dict[str, Any]] = []

                if (
                    rerun_without_bgpc
                    and state.candidates_workbook is not None
                    and state.candidates_workbook.is_file()
                ):
                    ablation_cfg = copy.deepcopy(config)
                    ablation_cfg.ilca.enabled = False
                    ablation_dir = state.work / "ablation_no_bgpc"
                    try:
                        firmware_catalog = prepare_firmware_catalog(
                            catalog,
                            state.fblg_document,
                            firmware=state.job.device_model,
                            output_dir=state.work,
                        )
                        run_mine(
                            state.candidates_workbook,
                            firmware_catalog,
                            ablation_dir,
                            ablation_cfg,
                            dataset=state.meta.dataset,
                            device_model=state.job.device_model,
                            reuse_work_dir=state.work,
                        )
                        no_bgpc_json = ablation_dir / "vulnerabilities.json"
                        no_bgpc_doc = (
                            json.loads(no_bgpc_json.read_text(encoding="utf-8"))
                            if no_bgpc_json.is_file()
                            else {}
                        )
                        no_bgpc_confirmed = [
                            a
                            for a in (no_bgpc_doc.get("alerts") or [])
                            if _is_truthy(a.get("vulnerable"))
                        ]
                        kept_sigs = {_alert_signature(a) for a in confirmed_w}
                        for alert in no_bgpc_confirmed:
                            if _alert_signature(alert) not in kept_sigs:
                                item = dict(alert)
                                item["fp_reason"] = (
                                    item.get("fp_reason")
                                    or "Removed by BGPC Stage 1 (rerun diff)"
                                )
                                pruned_local.append(item)
                        alerts_wo = len(no_bgpc_confirmed)
                        alerts_w = len(confirmed_w)
                        removed_count = len(pruned_local)
                    except Exception as error:
                        notes.append(f"{state.job.device_model}: rerun failed ({error}); fell back to exact diff")
                        pruned_local = collect_pruned_alerts(step3_alerts, state.work)
                        alerts_w = len(confirmed_w)
                        removed_count = len(pruned_local)
                        alerts_wo = alerts_w + removed_count
                else:
                    pruned_local = collect_pruned_alerts(step3_alerts, state.work)
                    alerts_w = len(confirmed_w)
                    removed_count = len(pruned_local)
                    alerts_wo = alerts_w + removed_count

                for item in pruned_local:
                    item["dataset"] = state.meta.dataset
                    item["vendor"] = state.meta.vendor
                    item["device_model"] = state.job.device_model
                    item["display_model"] = state.meta.model
                    pruned_alerts.append(item)

                analyzed_writes, confirmed_writes, unique_keys = _prune_key_stats(pdoc)
                dev_key = f"{state.meta.dataset}::{state.job.device_model}"
                dev_stats = {
                    "alerts_wo_stage1": alerts_wo,
                    "alerts_w_stage1": alerts_w,
                    "removed_alerts": removed_count,
                    "analyzed_writes": analyzed_writes,
                    "confirmed_writes": confirmed_writes,
                    "unique_volatile_keys": unique_keys,
                }
                per_device[dev_key] = dev_stats
                ds_bucket = per_dataset[state.meta.dataset]
                for k, v in dev_stats.items():
                    ds_bucket[k] += v

            state.pruning_ablation_seconds = fw_watch.elapsed
            if on_progress is not None:
                on_progress(
                    completed=idx,
                    total=total,
                    label=fw_label,
                    detail=(
                        f"w/o Stage1={alerts_wo}, w/ Stage1={alerts_w}, "
                        f"removed={removed_count} ({fw_watch.elapsed:.2f}s)"
                    ),
                    status="done",
                )

        save_json(
            output_dir / "steps" / "step5_pruning_ablation.json",
            {
                "mode": mode,
                "per_dataset": dict(per_dataset),
                "per_device": per_device,
                "removed_total": len(pruned_alerts),
            },
        )

    return Step5Result(
        pruned_alerts=pruned_alerts,
        per_device=per_device,
        per_dataset=dict(per_dataset),
        mode=mode,
        status="ok",
        note="; ".join(notes),
        elapsed_seconds=step_watch.elapsed,
    )
