"""AE Step 1: CAF Identifier evaluation (CCL + SAI + FBLG — Section IV-B, Table III)."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence

from ..core.artifacts import save_json, write_manifest
from ..core.config import AppConfig
from ..core.timing import Stopwatch
from ..fcaf.llm import LlmCall
from ..pipeline.firmware import _load_fblg_document
from ..report import candidates_xlsx, members_xlsx
from ..stages import extract, fblg
from .models import FirmwareState, Step1Result
from .workspace import persist_firmware

SummariesProvider = Callable[[FirmwareState], Optional[Mapping[str, Mapping[str, Any]]]]
ProgressCallback = Callable[..., None]


def run(
    states: Sequence[FirmwareState],
    config: AppConfig,
    output_dir: Path,
    *,
    llm_call: LlmCall | None = None,
    summaries_provider: SummariesProvider | None = None,
    emit: Callable[[str], None] = print,
    on_progress: ProgressCallback | None = None,
) -> Step1Result:
    step_watch = Stopwatch()
    all_rows: List[Dict[str, Any]] = []

    with step_watch:
        total = len(states)
        for idx, state in enumerate(states, 1):
            state.work.mkdir(parents=True, exist_ok=True)
            write_manifest(
                state.work,
                command="analyze",
                input_path=state.job.input_path,
                config=config.to_dict(),
            )
            fw_label = (
                f"{state.meta.dataset} / {state.meta.vendor} {state.meta.model} "
                f"({state.job.device_model})"
            )
            if on_progress is not None:
                on_progress(completed=idx - 1, total=total, label=fw_label, status="running")
            else:
                emit(f"  [{idx}/{total}] CAF Identifier: {fw_label}")
            fw_watch = Stopwatch()
            try:
                with fw_watch:
                    with Stopwatch() as watch:
                        extracted = extract.run(
                            state.job.input_path,
                            state.work,
                            config.extract_tool,
                        )
                        candidates_wb = candidates_xlsx.write(
                            state.work / "candidates.xlsx",
                            extracted,
                        )
                    state.timing.extract_seconds = watch.elapsed
                    state.timing.candidate_bins = len(extracted.get("components") or [])
                    state.candidates_workbook = candidates_wb
                    if extracted.get("status") != "ok":
                        state.timing.status = "error"
                        state.timing.note = str(extracted.get("note") or "extract failed")

                    summaries = summaries_provider(state) if summaries_provider is not None else None
                    pairs_wb, fblg_wb = fblg.run_phased(
                        candidates_wb,
                        state.work,
                        config,
                        summaries_by_binary=summaries,
                        llm_call=llm_call,
                    )
                    document = _load_fblg_document(state.work, fblg_wb)
                    state.timing.apply_stage_times(dict(document.get("timing") or {}))
                    state.pairs_workbook = pairs_wb
                    state.fblg_workbook = fblg_wb
                    state.fblg_document = dict(document)

                    with Stopwatch() as watch:
                        raw_rows = members_xlsx.rows_from_document(
                            document,
                            dataset=state.meta.dataset,
                            device_model=state.job.device_model,
                            source_fblg=state.work / "fblg.json",
                        )
                        deduped = members_xlsx.dedup(raw_rows)
                        for row in deduped:
                            row["vendor"] = state.meta.vendor
                            row["display_model"] = state.meta.model
                    state.timing.export_seconds = watch.elapsed
                    state.caf_rows = deduped
                    all_rows.extend(deduped)

                    save_json(
                        state.work / "analysis_results.json",
                        {
                            "candidates.xlsx": str(candidates_wb),
                            "config_pairs.xlsx": str(pairs_wb),
                            "fblg.xlsx": str(fblg_wb),
                        },
                    )
                if on_progress is not None:
                    r_cnt = sum(1 for r in state.caf_rows if r.get("operation") == "read")
                    w_cnt = sum(1 for r in state.caf_rows if r.get("operation") == "write")
                    on_progress(
                        completed=idx,
                        total=total,
                        label=fw_label,
                        detail=f"Read={r_cnt}, Write={w_cnt}, #Bin={state.timing.candidate_bins} ({fw_watch.elapsed:.2f}s)",
                        status="done",
                    )
            except Exception as error:
                state.timing.status = "error"
                state.timing.note = str(error)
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
        workbook_path = members_xlsx.write(steps_dir / "config_functions.xlsx", all_rows)

    merged_rows = members_xlsx.dedup(all_rows)
    meta_by_key = {(s.meta.dataset, s.job.device_model): s.meta for s in states}
    for row in merged_rows:
        meta = meta_by_key.get((str(row.get("dataset") or ""), str(row.get("device_model") or "")))
        if meta is not None:
            row["vendor"] = meta.vendor
            row["display_model"] = meta.model

    return Step1Result(
        rows=merged_rows,
        workbook_path=workbook_path,
        elapsed_seconds=step_watch.elapsed,
    )
