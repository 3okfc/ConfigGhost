"""AE Step 6: Static-analysis runtime breakdown across CCL, SAI, FBLG, BGPC, and SGEC (Section IV-E, Table VII)."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, Dict, List, Sequence

from ..core.timing import Stopwatch
from ..report import timing_xlsx
from .models import FirmwareState, Step6Result


def run(
    states: Sequence[FirmwareState],
    output_dir: Path,
    *,
    emit: Callable[[str], None] = print,
    on_progress: Callable[..., None] | None = None,
) -> Step6Result:
    step_watch = Stopwatch()
    rows: List[Dict[str, Any]] = []

    with step_watch:
        if on_progress is None:
            emit(f"  Collecting static-analysis runtime for {len(states)} firmware image(s)...")
        total = len(states)
        for idx, state in enumerate(states, 1):
            t = state.timing
            ccl = round(float(t.extract_seconds), 2)
            sai = round(float(t.identify_seconds), 2)
            ida_s = round(float(t.ida_seconds), 2)
            fblg_engine = round(float(t.fblg_seconds), 2)
            fblg_total = round(float(t.fblg_total_seconds), 2)
            bgpc = round(float(t.volatility_seconds), 2)
            sgec = round(float(t.taint_seconds), 2)
            pipeline_total = round(float(t.pipeline_total_seconds), 2)
            export_s = round(float(t.export_seconds), 2)
            rows.append(
                {
                    "dataset": state.meta.dataset,
                    "vendor": state.meta.vendor,
                    "device_model": state.job.device_model,
                    "display_model": state.meta.model,
                    "candidate_bins": int(t.candidate_bins),
                    "status": t.status,
                    "ccl_seconds": ccl,
                    "sai_seconds": sai,
                    "ida_seconds": ida_s,
                    "fblg_engine_seconds": fblg_engine,
                    "fblg_seconds": fblg_total,
                    "bgpc_seconds": bgpc,
                    "sgec_seconds": sgec,
                    "total_seconds": pipeline_total,
                    "export_seconds": export_s,
                    "ablation1_seconds": round(float(state.ablation1_seconds), 2),
                    "fblg_ablation_seconds": round(float(state.fblg_ablation_seconds), 2),
                    "pruning_ablation_seconds": round(float(state.pruning_ablation_seconds), 2),
                    "input_path": t.input_path,
                    "note": t.note,
                }
            )
            if on_progress is not None:
                fw_label = (
                    f"{state.meta.dataset} / {state.meta.vendor} {state.meta.model} "
                    f"({state.job.device_model})"
                )
                on_progress(
                    completed=idx,
                    total=total,
                    label=fw_label,
                    detail=f"#Bin={int(t.candidate_bins)}, total={pipeline_total:.2f}s",
                    status="done",
                )

        steps_dir = output_dir / "steps"
        steps_dir.mkdir(parents=True, exist_ok=True)
        timing_path = timing_xlsx.write(
            steps_dir / "timing.xlsx",
            [state.timing.to_row() for state in states],
        )

    return Step6Result(
        rows=rows,
        timing_workbook_path=timing_path,
        elapsed_seconds=step_watch.elapsed,
    )
