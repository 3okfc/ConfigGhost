"""AE Step 3: Exploitable LCA Analyzer evaluation using FBLG-merged CAF catalogs (Section IV-C, Table V)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable, Dict, List, Sequence

from ..core.artifacts import save_json
from ..core.config import AppConfig
from ..core.timing import Stopwatch
from ..pipeline.mine import default_catalog_path, run_mine
from ..report import prune_xlsx, vuln_xlsx
from ..report.catalog_merge import prepare_firmware_catalog
from ..stages import taint, volatility
from .models import FirmwareState, Step3Result
from .workspace import persist_firmware


def _is_truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value or "").strip().lower() in {"true", "1", "yes"}


def resolve_catalog(config: AppConfig, catalog_override: Path | None = None) -> Path:
    if catalog_override is not None:
        return catalog_override.resolve()
    if config.catalog.path:
        return Path(config.catalog.path).expanduser().resolve()
    return default_catalog_path()


def run(
    states: Sequence[FirmwareState],
    config: AppConfig,
    output_dir: Path,
    *,
    catalog_override: Path | None = None,
    emit: Callable[[str], None] = print,
    on_progress: Callable[..., None] | None = None,
) -> Step3Result:
    step_watch = Stopwatch()
    catalog = resolve_catalog(config, catalog_override)
    prune_docs: List[Dict[str, Any]] = []
    vuln_docs: List[Dict[str, Any]] = []
    confirmed_alerts: List[Dict[str, Any]] = []
    all_alerts: List[Dict[str, Any]] = []

    with step_watch:
        total = len(states)
        for idx, state in enumerate(states, 1):
            fw_label = (
                f"{state.meta.dataset} / {state.meta.vendor} {state.meta.model} "
                f"({state.job.device_model})"
            )
            if state.candidates_workbook is None or not state.candidates_workbook.is_file():
                if on_progress is not None:
                    on_progress(
                        completed=idx,
                        total=total,
                        label=fw_label,
                        detail="skipped (candidates.xlsx is missing)",
                        status="warn",
                    )
                else:
                    emit(
                        f"  [{idx}/{total}] skip {state.job.device_model} "
                        "(candidates.xlsx is missing)"
                    )
                persist_firmware(state)
                continue

            if on_progress is not None:
                on_progress(completed=idx - 1, total=total, label=fw_label, status="running")
            else:
                emit(f"  [{idx}/{total}] Exploitable LCA Analyzer: {fw_label}")
            local_confirmed = 0
            try:
                firmware_catalog = prepare_firmware_catalog(
                    catalog,
                    state.fblg_document,
                    firmware=state.job.device_model,
                    output_dir=state.work,
                )
                with Stopwatch() as watch:
                    run_mine(
                        state.candidates_workbook,
                        firmware_catalog,
                        state.work,
                        config,
                        dataset=state.meta.dataset,
                        device_model=state.job.device_model,
                        reuse_work_dir=state.work,
                    )

                mine_ilca = 0.0
                mine_taint = 0.0
                mine_dir = state.work / "mine"
                if mine_dir.is_dir():
                    for timing_path in mine_dir.rglob("timing.json"):
                        payload = json.loads(timing_path.read_text(encoding="utf-8"))
                        mine_ilca += float(payload.get("ilca_time") or 0.0)
                        mine_taint += float(payload.get("vuln_mining_time") or 0.0)

                if mine_ilca or mine_taint:
                    state.timing.volatility_seconds = mine_ilca
                    state.timing.taint_seconds = mine_taint
                else:
                    state.timing.volatility_seconds = watch.elapsed
                    state.timing.taint_seconds = 0.0

                volatile = volatility.run(state.fblg_document, state.candidates_workbook)
                findings = taint.run(
                    state.fblg_document,
                    {**volatile, "candidates_xlsx": str(state.candidates_workbook)},
                )
                save_json(state.work / "volatile_keys.json", volatile)
                save_json(state.work / "vuln_report.json", findings)

                prune_json = state.work / "pruning.json"
                vuln_json = state.work / "vulnerabilities.json"
                if prune_json.is_file():
                    pdoc = json.loads(prune_json.read_text(encoding="utf-8"))
                    state.prune_document = pdoc
                    prune_docs.append(pdoc)
                if vuln_json.is_file():
                    vdoc = json.loads(vuln_json.read_text(encoding="utf-8"))
                    state.vuln_document = vdoc
                    vuln_docs.append(vdoc)
                    for item in vdoc.get("alerts") or []:
                        enriched = dict(item)
                        enriched["dataset"] = state.meta.dataset
                        enriched["vendor"] = state.meta.vendor
                        enriched["device_model"] = state.job.device_model
                        enriched["display_model"] = state.meta.model
                        all_alerts.append(enriched)
                        if _is_truthy(enriched.get("vulnerable")):
                            confirmed_alerts.append(enriched)
                            local_confirmed += 1
                if on_progress is not None:
                    on_progress(
                        completed=idx,
                        total=total,
                        label=fw_label,
                        detail=f"Alerts={local_confirmed} ({watch.elapsed:.2f}s)",
                        status="done",
                    )
            except Exception as error:
                state.timing.status = "error"
                state.timing.note = (
                    f"{state.timing.note}; {error}" if state.timing.note else str(error)
                )
                if on_progress is not None:
                    on_progress(
                        completed=idx,
                        total=total,
                        label=fw_label,
                        detail=f"error: {error}",
                        status="warn",
                    )
                else:
                    emit(f"    warning: {state.job.device_model}: {error}")
            persist_firmware(state)

        steps_dir = output_dir / "steps"
        steps_dir.mkdir(parents=True, exist_ok=True)
        prune_path = prune_xlsx.write(
            steps_dir / "pruning.xlsx",
            prune_xlsx.merge_documents(prune_docs)
            if prune_docs
            else {
                "status": "skipped",
                "note": "no pruning results",
                "summary": {},
                "results": [],
            },
        )
        vuln_path = vuln_xlsx.write(
            steps_dir / "vulnerabilities.xlsx",
            vuln_xlsx.merge_documents(vuln_docs)
            if vuln_docs
            else {
                "status": "skipped",
                "note": "no taint results",
                "summary": {},
                "alerts": [],
            },
        )

    return Step3Result(
        confirmed_alerts=confirmed_alerts,
        all_alerts=all_alerts,
        prune_docs=prune_docs,
        vuln_docs=vuln_docs,
        vuln_workbook_path=vuln_path,
        prune_workbook_path=prune_path,
        elapsed_seconds=step_watch.elapsed,
    )
