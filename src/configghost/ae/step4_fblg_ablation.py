"""AE Step 4: End-to-end CAF source-set ablation (hard-coded prior works vs. LLM anchors vs. LLM+FBLG)."""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Sequence, Set, Tuple

from openpyxl import load_workbook

from ..core.artifacts import save_json
from ..core.timing import Stopwatch
from ..report import pairs_xlsx
from ..taint.names import normalize_imported_name
from .metadata import is_satc_dataset, ordered_datasets
from .models import FirmwareState, Step3Result, Step4Result

SOURCE_SET_HARDCODED = "Hard-coded (9 prior works)"
SOURCE_SET_LLM = "LLM-identified anchors"
SOURCE_SET_CONFIGGHOST = "ConfigGhost (LLM + FBLG)"

PRIOR_WORK_CAF_GETTERS: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    ("KARONTE", ("nvram_get",)),
    ("SaTC", ("getenv", "nvram_bufget", "nvram_safe_get")),
    ("ESRFuzzer", ("GetValue", "get_config", "nvram_get")),
    ("EmTaint", ("acosNvramConfig_get", "config_get")),
    ("HermeScan", ("cmsObj_get", "nvram_get", "nvram_safe_get")),
    ("OctopusTaint", ("acosNvramConfig_get", "nvram_get", "sysNvRamGet")),
    (
        "Operation Mango",
        (
            "GetValue",
            "PTI_nvram_get",
            "acosNvramConfig_get",
            "acosNvramConfig_read",
            "bcm_nvram_get",
            "dni_nvram_get",
            "envram_get",
            "nvram_get",
            "nvram_safe_get",
            "wlcsm_nvram_get",
        ),
    ),
    (
        "Bridge",
        (
            "GetValue",
            "WRSConfigGet",
            "acosNvramConfig_get",
            "acosNvramConfig_read",
            "apcli_nvram_get",
            "apmib_get",
            "config_get",
            "nvram_bufget",
            "nvram_get",
            "nvram_get_int",
            "nvram_safe_get",
            "nvram_wlan_get",
        ),
    ),
)

HARDCODED_PRIOR_WORK_GETTERS: Tuple[str, ...] = tuple(
    sorted(
        {name for _, names in PRIOR_WORK_CAF_GETTERS for name in names},
        key=lambda s: (s.lower(), s),
    )
)


def _norm_func_name(name: Any) -> str:
    raw = str(name or "").strip()
    if not raw:
        return ""
    return raw


def _matches_function_set(source_func: str, allowed: Set[str]) -> bool:
    if not source_func or not allowed:
        return False
    if source_func in allowed:
        return True
    normalized = normalize_imported_name(source_func)
    return bool(normalized and normalized in allowed)


def load_function_list_xlsx(path: str | Path) -> List[str]:
    source = Path(path).resolve()
    if not source.is_file():
        raise FileNotFoundError(f"function list workbook not found: {source}")
    wb = load_workbook(source, read_only=True, data_only=True)
    try:
        ws = wb[wb.sheetnames[0]]
        rows = list(ws.iter_rows(values_only=True))
    finally:
        wb.close()
    if not rows:
        return []
    header = [str(cell or "").strip() for cell in rows[0]]
    name_col = 0
    for idx, col in enumerate(header):
        low = col.lower()
        if low in {"function", "function name", "name", "source function"}:
            name_col = idx
            break
    seen: Set[str] = set()
    names: List[str] = []
    for row in rows[1:]:
        if not row or name_col >= len(row):
            continue
        val = _norm_func_name(row[name_col])
        if val and val not in {"-", "—"} and val not in seen:
            seen.add(val)
            names.append(val)
    return names


def collect_step1_llm_read_functions(states: Sequence[FirmwareState]) -> List[str]:
    found: Set[str] = set()
    for state in states:
        if state.pairs_workbook is None or not state.pairs_workbook.is_file():
            continue
        try:
            doc = pairs_xlsx.load(state.pairs_workbook)
        except Exception:
            continue
        for pair in doc.get("config_pairs") or []:
            getter = _norm_func_name(pair.get("get"))
            if getter:
                found.add(getter)
        for anchor in doc.get("config_anchors") or []:
            op = str(anchor.get("operation") or "").strip().lower()
            if op in {"get", "read"}:
                name = _norm_func_name(anchor.get("name"))
                if name:
                    found.add(name)
    return sorted(found, key=lambda s: (s.lower(), s))


def _format_delta(cg_count: int, base_count: int) -> Tuple[int, float | None, str]:
    diff = cg_count - base_count
    if base_count <= 0:
        if diff == 0:
            return 0, 0.0, "+0 (0.0%)"
        return diff, None, f"+{diff} (N/A)"
    pct = round(diff / base_count * 100.0, 1)
    return diff, pct, f"+{diff} ({pct:.1f}%)"


def _dataset_source_stats(
    alerts: Sequence[Mapping[str, Any]],
    matched_fn: Callable[[Mapping[str, Any]], bool],
    total_cg: int,
    *,
    is_configghost: bool = False,
) -> Dict[str, Any]:
    matched = [a for a in alerts if matched_fn(a)]
    count = len(matched)
    cafs = {
        _norm_func_name(a.get("source_function"))
        for a in matched
        if _norm_func_name(a.get("source_function"))
    }
    devices = {
        str(a.get("device_model") or "")
        for a in matched
        if str(a.get("device_model") or "")
    }
    if is_configghost:
        diff, pct, delta_str = 0, None, "—"
    else:
        diff, pct, delta_str = _format_delta(total_cg, count)
    return {
        "alerts": count,
        "additional_alerts": diff,
        "additional_pct": pct,
        "additional_str": delta_str,
        "matched_cafs": len(cafs),
        "vuln_devices": len(devices),
    }


def run(
    states: Sequence[FirmwareState],
    step3: Step3Result,
    output_dir: Path,
    *,
    hardcoded_cafs_xlsx: Path | None = None,
    llm_anchors_xlsx: Path | None = None,
    emit: Callable[[str], None] = print,
    on_progress: Callable[..., None] | None = None,
) -> Step4Result:
    step_watch = Stopwatch()
    notes: List[str] = []

    with step_watch:
        if hardcoded_cafs_xlsx is not None and Path(hardcoded_cafs_xlsx).is_file():
            hardcoded_list = load_function_list_xlsx(hardcoded_cafs_xlsx)
            notes.append(f"Hard-coded CAFs loaded from {Path(hardcoded_cafs_xlsx).name} ({len(hardcoded_list)})")
        else:
            hardcoded_list = list(HARDCODED_PRIOR_WORK_GETTERS)
        hardcoded_set = set(hardcoded_list)

        if llm_anchors_xlsx is not None and Path(llm_anchors_xlsx).is_file():
            llm_read_list = load_function_list_xlsx(llm_anchors_xlsx)
            llm_source_mode = f"external_xlsx:{Path(llm_anchors_xlsx).name}"
        else:
            llm_read_list = collect_step1_llm_read_functions(states)
            llm_source_mode = "step1_pairs"
        llm_read_set = set(llm_read_list)

        if on_progress is None:
            emit(
                f"  Filtering {len(step3.confirmed_alerts)} alerts by source function "
                f"(hard-coded={len(hardcoded_list)}, LLM-identified={len(llm_read_list)})..."
            )

        annotated_rows: List[Dict[str, Any]] = []
        per_device: Dict[str, Dict[str, int]] = {}
        for st in states:
            dev_key = f"{st.meta.dataset}::{st.job.device_model}"
            per_device[dev_key] = {
                "hardcoded_alerts": 0,
                "llm_alerts": 0,
                "configghost_alerts": 0,
                "additional_vs_hardcoded": 0,
                "additional_vs_llm": 0,
                "fblg_only_alerts": 0,
            }

        prior_work_sets = [(paper, set(names)) for paper, names in PRIOR_WORK_CAF_GETTERS]
        alerts_by_dataset: Dict[str, List[Dict[str, Any]]] = defaultdict(list)

        for alert in step3.confirmed_alerts:
            src_func = _norm_func_name(alert.get("source_function"))
            matched_papers = [
                paper
                for paper, pset in prior_work_sets
                if _matches_function_set(src_func, pset)
            ]
            matched_hc = _matches_function_set(src_func, hardcoded_set) or bool(matched_papers)
            matched_llm = _matches_function_set(src_func, llm_read_set)
            add_vs_hc = not matched_hc
            add_vs_llm = not matched_llm
            fblg_only = add_vs_hc and add_vs_llm

            enriched = dict(alert)
            enriched["matched_hardcoded"] = matched_hc
            enriched["matched_prior_works"] = ", ".join(matched_papers)
            enriched["matched_llm"] = matched_llm
            enriched["additional_vs_hardcoded"] = add_vs_hc
            enriched["additional_vs_llm"] = add_vs_llm
            enriched["fblg_only"] = fblg_only
            annotated_rows.append(enriched)

            ds = str(enriched.get("dataset") or "")
            alerts_by_dataset[ds].append(enriched)

            dev_key = f"{ds}::{enriched.get('device_model', '')}"
            bucket = per_device.setdefault(
                dev_key,
                {
                    "hardcoded_alerts": 0,
                    "llm_alerts": 0,
                    "configghost_alerts": 0,
                    "additional_vs_hardcoded": 0,
                    "additional_vs_llm": 0,
                    "fblg_only_alerts": 0,
                },
            )
            bucket["configghost_alerts"] += 1
            if matched_hc:
                bucket["hardcoded_alerts"] += 1
            if matched_llm:
                bucket["llm_alerts"] += 1
            if add_vs_hc:
                bucket["additional_vs_hardcoded"] += 1
            if add_vs_llm:
                bucket["additional_vs_llm"] += 1
            if fblg_only:
                bucket["fblg_only_alerts"] += 1

        ds_list = ordered_datasets(st.meta for st in states)
        ds_list_ordered = sorted(ds_list, key=lambda d: (0 if is_satc_dataset(d) else 1, d))

        per_dataset: Dict[str, Dict[str, Dict[str, Any]]] = {}
        prior_work_breakdown: List[Dict[str, Any]] = []

        for ds in ds_list_ordered:
            ds_alerts = alerts_by_dataset.get(ds) or []
            cg_total = len(ds_alerts)
            per_dataset[ds] = {
                SOURCE_SET_HARDCODED: _dataset_source_stats(
                    ds_alerts, lambda a: bool(a["matched_hardcoded"]), cg_total
                ),
                SOURCE_SET_LLM: _dataset_source_stats(
                    ds_alerts, lambda a: bool(a["matched_llm"]), cg_total
                ),
                SOURCE_SET_CONFIGGHOST: _dataset_source_stats(
                    ds_alerts, lambda _a: True, cg_total, is_configghost=True
                ),
            }

            for paper, names in PRIOR_WORK_CAF_GETTERS:
                pset = set(names)
                matched = [
                    a
                    for a in ds_alerts
                    if _matches_function_set(_norm_func_name(a.get("source_function")), pset)
                ]
                cov = round(len(matched) / cg_total * 100.0, 1) if cg_total > 0 else 0.0
                cafs = {
                    _norm_func_name(a.get("source_function"))
                    for a in matched
                    if _norm_func_name(a.get("source_function"))
                }
                devs = {
                    str(a.get("device_model") or "")
                    for a in matched
                    if str(a.get("device_model") or "")
                }
                prior_work_breakdown.append(
                    {
                        "dataset": ds,
                        "prior_work": paper,
                        "caf_names": ", ".join(names),
                        "alerts": len(matched),
                        "coverage_pct": cov,
                        "matched_cafs": len(cafs),
                        "vuln_devices": len(devs),
                    }
                )

        if len(ds_list_ordered) >= 2:
            cg_all = len(annotated_rows)
            per_dataset["Overall"] = {
                SOURCE_SET_HARDCODED: _dataset_source_stats(
                    annotated_rows, lambda a: bool(a["matched_hardcoded"]), cg_all
                ),
                SOURCE_SET_LLM: _dataset_source_stats(
                    annotated_rows, lambda a: bool(a["matched_llm"]), cg_all
                ),
                SOURCE_SET_CONFIGGHOST: _dataset_source_stats(
                    annotated_rows, lambda _a: True, cg_all, is_configghost=True
                ),
            }

        per_fw_time = step_watch.elapsed / max(1, len(states))
        total_fw = len(states)
        for idx, st in enumerate(states, 1):
            st.fblg_ablation_seconds = per_fw_time
            if on_progress is not None:
                dev_key = f"{st.meta.dataset}::{st.job.device_model}"
                b = per_device.get(dev_key) or {}
                fw_label = (
                    f"{st.meta.dataset} / {st.meta.vendor} {st.meta.model} "
                    f"({st.job.device_model})"
                )
                on_progress(
                    completed=idx,
                    total=total_fw,
                    label=fw_label,
                    detail=(
                        f"Hard-coded={b.get('hardcoded_alerts', 0)}, "
                        f"LLM={b.get('llm_alerts', 0)}, "
                        f"ConfigGhost={b.get('configghost_alerts', 0)}"
                    ),
                    status="done",
                )

        steps_dir = output_dir / "steps"
        steps_dir.mkdir(parents=True, exist_ok=True)
        save_json(
            steps_dir / "step4_fblg_ablation.json",
            {
                "module": "step4_fblg_ablation",
                "llm_source_mode": llm_source_mode,
                "hardcoded_functions": hardcoded_list,
                "llm_read_functions": llm_read_list,
                "per_dataset": per_dataset,
                "per_device": per_device,
                "prior_work_breakdown": prior_work_breakdown,
                "notes": notes,
            },
        )

    return Step4Result(
        rows=annotated_rows,
        per_dataset=per_dataset,
        per_device=per_device,
        prior_work_breakdown=prior_work_breakdown,
        hardcoded_functions=hardcoded_list,
        llm_read_functions=llm_read_list,
        llm_source_mode=llm_source_mode,
        status="ok",
        note="; ".join(notes),
        elapsed_seconds=step_watch.elapsed,
    )
