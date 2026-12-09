"""AE Step 2: CAF Identifier ablation — semantic pairing, FBLG recovery, and structural guard (Section IV-B, Table IV)."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Sequence, Set, Tuple

from ..core.artifacts import save_json
from ..core.config import AppConfig
from ..core.timing import Stopwatch
from ..fcaf.identify import identify_from_candidates
from ..fcaf.llm import LlmCall
from ..pipeline.firmware import _load_fblg_document
from ..report import candidates_xlsx, members_xlsx, pairs_xlsx
from ..stages import fblg
from ..stages.fblg import (
    _component_filter_for_firmware,
    _safe_name,
    frozen_registry_from_document,
    supplement_fblg_cgi_components,
)
from .models import FirmwareState, Step1Result, Step2Result
from .step1_fcaf import SummariesProvider

VARIANT_UNPAIRED = "LLM-unpaired"
VARIANT_PAIRED = "LLM-paired"
VARIANT_PAIRING_REMOVED = "Removed by Pairing"
VARIANT_WO_GUARD = "CAF Identifier-w/o-guard"
VARIANT_FULL = "CAF Identifier"
VARIANT_GUARD_REMOVED = "Removed by Guard"


def _norm_op(operation: Any) -> str:
    text = str(operation or "").strip().lower()
    if text in {"get", "read"}:
        return "read"
    if text in {"set", "write"}:
        return "write"
    return text


def _component_keys(component: Mapping[str, Any]) -> Tuple[str, str, str]:
    path = str(component.get("path") or "").strip()
    rel = str(component.get("rel_path") or "").strip()
    name = str(
        component.get("binary")
        or component.get("name")
        or (Path(path).name if path else "")
    ).strip()
    return path, rel, name


def _skipped_fblg_library_sets(
    paired_doc: Mapping[str, Any],
) -> Tuple[Set[str], Set[str], Set[str]]:
    paths: Set[str] = set()
    rels: Set[str] = set()
    names: Set[str] = set()
    for entry in paired_doc.get("binaries") or []:
        if str(entry.get("error") or "").strip() != "uses_fblg_library":
            continue
        path, rel, name = _component_keys(entry)
        if path:
            paths.add(path)
        if rel:
            rels.add(rel)
        if name and not path and not rel:
            names.add(name)
    return paths, rels, names


def _build_aligned_llm_predicate(
    paired_doc: Mapping[str, Any],
) -> Callable[[Mapping[str, Any], Sequence[str]], bool]:
    skip_paths, skip_rels, skip_names = _skipped_fblg_library_sets(paired_doc)

    def predicate(component: Mapping[str, Any], _defined: Sequence[str]) -> bool:
        path, rel, name = _component_keys(component)
        if path and path in skip_paths:
            return False
        if rel and rel in skip_rels:
            return False
        if name and name in skip_names:
            return False
        return True

    return predicate


def _anchor_key(record: Mapping[str, Any]) -> Tuple[str, str, str, str]:
    return (
        str(record.get("binary_name") or ""),
        str(record.get("binary_path") or ""),
        str(record.get("function_name") or ""),
        str(record.get("operation") or ""),
    )


def _member_key(row: Mapping[str, Any]) -> Tuple[str, str, str]:
    return (
        str(row.get("binary_path") or row.get("binary_name") or ""),
        str(row.get("function_address") or "").lower(),
        str(row.get("operation") or "").lower(),
    )


def _collect_cached_summaries(
    state: FirmwareState,
    summaries_provider: SummariesProvider | None = None,
) -> Dict[str, Mapping[str, Any]]:
    cached: Dict[str, Mapping[str, Any]] = {}
    if summaries_provider is not None:
        provided = summaries_provider(state)
        if provided:
            cached.update(provided)

    fblg_root = state.work / "fblg"
    if not fblg_root.is_dir():
        return cached

    if state.candidates_workbook is not None and state.candidates_workbook.is_file():
        candidates = candidates_xlsx.load(state.candidates_workbook)
        for comp in candidates.get("components") or []:
            name = str(comp.get("name") or Path(str(comp.get("path") or "")).name)
            rel = str(comp.get("rel_path") or "")
            summary_path = fblg_root / _safe_name(name, rel) / "fblg_flow_summaries.json"
            if name and name not in cached and summary_path.is_file():
                try:
                    cached[name] = json.loads(summary_path.read_text(encoding="utf-8"))
                except Exception:
                    continue

    for summary_path in sorted(fblg_root.rglob("fblg_flow_summaries.json")):
        try:
            doc = json.loads(summary_path.read_text(encoding="utf-8"))
        except Exception:
            continue
        bname = str(doc.get("binary_name") or summary_path.parent.name)
        if bname and bname not in cached:
            cached[bname] = doc
    return cached


def _extract_anchor_records(
    pairs_doc: Mapping[str, Any],
    *,
    variant: str,
    state: FirmwareState,
) -> List[Dict[str, Any]]:
    seen: set[Tuple[str, str, str, str]] = set()
    records: List[Dict[str, Any]] = []

    def add_one(
        *,
        binary: str,
        path: str,
        name: str,
        operation: str,
        anchor_origin: str,
    ) -> None:
        op = _norm_op(operation)
        func_name = str(name or "").strip()
        if not func_name or op not in {"read", "write"}:
            return
        key = (binary, path, func_name, op)
        if key in seen:
            return
        seen.add(key)
        records.append(
            {
                "variant": variant,
                "dataset": state.meta.dataset,
                "vendor": state.meta.vendor,
                "device_model": state.job.device_model,
                "display_model": state.meta.model,
                "operation": op,
                "binary_name": binary,
                "binary_path": path,
                "function_name": func_name,
                "function_address": "",
                "member_type": "llm_anchor",
                "kappa": None,
                "budget": None,
                "is_anonymous": False,
                "in_llm_paired": variant == VARIANT_PAIRED,
                "removed_by_guard": None,
                "anchor_origin": anchor_origin,
                "status": "ok",
                "note": "",
            }
        )

    for anchor in pairs_doc.get("config_anchors") or []:
        add_one(
            binary=str(anchor.get("binary") or ""),
            path=str(anchor.get("path") or ""),
            name=str(anchor.get("name") or ""),
            operation=str(anchor.get("operation") or ""),
            anchor_origin=str(anchor.get("anchor_origin") or variant),
        )

    for pair in pairs_doc.get("config_pairs") or []:
        for op_key in ("get", "set"):
            func_name = str(pair.get(op_key) or "").strip()
            if func_name:
                add_one(
                    binary=str(pair.get("binary") or ""),
                    path=str(pair.get("path") or ""),
                    name=func_name,
                    operation=op_key,
                    anchor_origin="pair",
                )

    records.sort(
        key=lambda r: (
            r["dataset"],
            r["device_model"],
            r["operation"],
            r["binary_name"],
            r["function_name"],
        )
    )
    return records


def _summarize_records(
    records: Sequence[Mapping[str, Any]],
    *,
    analyzed_binaries: int = 0,
) -> Dict[str, int]:
    read_det = sum(1 for r in records if r.get("operation") == "read")
    write_det = sum(1 for r in records if r.get("operation") == "write")
    anon = sum(1 for r in records if r.get("is_anonymous"))
    return {
        "det": read_det + write_det,
        "read_det": read_det,
        "write_det": write_det,
        "anon": anon,
        "analyzed_binaries": analyzed_binaries,
    }


def run(
    states: Sequence[FirmwareState],
    step1: Step1Result,
    config: AppConfig,
    output_dir: Path,
    *,
    llm_call: LlmCall | None = None,
    summaries_provider: SummariesProvider | None = None,
    run_unpaired_llm: bool = True,
    emit: Callable[[str], None] = print,
    on_progress: Callable[..., None] | None = None,
) -> Step2Result:
    del step1
    step_watch = Stopwatch()
    all_rows: List[Dict[str, Any]] = []
    unpaired_all: List[Dict[str, Any]] = []
    paired_all: List[Dict[str, Any]] = []
    removed_by_pairing_all: List[Dict[str, Any]] = []
    wo_guard_all: List[Dict[str, Any]] = []
    full_all: List[Dict[str, Any]] = []
    removed_by_guard_all: List[Dict[str, Any]] = []
    per_device: Dict[str, Dict[str, Dict[str, int]]] = {}
    notes: List[str] = []
    total_paired_bins = 0
    total_unpaired_bins = 0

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
                emit(
                    f"  [{idx}/{total}] Ablation of CAF Identifier: {fw_label}"
                )
            fw_watch = Stopwatch()
            with fw_watch:
                paired_doc: Dict[str, Any] = {}
                paired_records: List[Dict[str, Any]] = []
                unpaired_records: List[Dict[str, Any]] = []
                paired_analyzed = 0
                unpaired_analyzed = 0

                if state.pairs_workbook is not None and state.pairs_workbook.is_file():
                    try:
                        paired_doc = pairs_xlsx.load(state.pairs_workbook)
                        paired_analyzed = int((paired_doc.get("stats") or {}).get("analyzed") or 0)
                        paired_records = _extract_anchor_records(
                            paired_doc,
                            variant=VARIANT_PAIRED,
                            state=state,
                        )
                    except Exception as error:
                        notes.append(f"{state.job.device_model}: paired load failed ({error})")

                if (
                    run_unpaired_llm
                    and state.candidates_workbook is not None
                    and state.candidates_workbook.is_file()
                ):
                    try:
                        candidates_doc = candidates_xlsx.load(state.candidates_workbook)
                        include_component = _component_filter_for_firmware(candidates_doc)
                        unpaired_llm = copy.deepcopy(config.llm)
                        unpaired_llm.require_pairs = False
                        unpaired_doc = identify_from_candidates(
                            state.candidates_workbook,
                            unpaired_llm,
                            llm_call=llm_call,
                            include_component=include_component,
                            extra_components=supplement_fblg_cgi_components(candidates_doc),
                        )
                        pairs_xlsx.write(
                            state.work / "ablation1_unpaired_pairs.xlsx",
                            unpaired_doc,
                        )
                        stats = unpaired_doc.get("stats") or {}
                        unpaired_analyzed = int(stats.get("analyzed") or 0)
                        if unpaired_analyzed == 0 and (
                            stats.get("skipped_no_key", 0) or stats.get("skipped_no_model", 0)
                        ):
                            notes.append(
                                f"{state.job.device_model}: LLM-unpaired skipped (LLM key/model unset)"
                            )
                        unpaired_records = _extract_anchor_records(
                            unpaired_doc,
                            variant=VARIANT_UNPAIRED,
                            state=state,
                        )
                    except Exception as error:
                        notes.append(f"{state.job.device_model}: LLM-unpaired error ({error})")
                elif not run_unpaired_llm:
                    notes.append(f"{state.job.device_model}: LLM-unpaired skipped by option")

                paired_keys = {_anchor_key(r) for r in paired_records}
                removed_pairing_local: List[Dict[str, Any]] = []
                for rec in unpaired_records:
                    in_paired = _anchor_key(rec) in paired_keys
                    rec["in_llm_paired"] = in_paired
                    if not in_paired:
                        removed_pairing_local.append(rec)

                full_rows = list(state.caf_rows)
                guarded_keys = {_member_key(row) for row in full_rows}
                wo_rows: List[Dict[str, Any]] = []

                if (
                    state.candidates_workbook is not None
                    and state.candidates_workbook.is_file()
                    and state.pairs_workbook is not None
                    and state.pairs_workbook.is_file()
                ):
                    try:
                        ablation_cfg = copy.deepcopy(config)
                        ablation_cfg.fblg.upward_rule = "none"
                        ablation_cfg.fblg.max_upward_kappa = 0

                        frozen_registry = frozen_registry_from_document(state.fblg_document)
                        cached_summaries = _collect_cached_summaries(
                            state,
                            summaries_provider=summaries_provider,
                        )
                        wo_dir = state.work / "ablation1_wo_guard"
                        wo_dir.mkdir(parents=True, exist_ok=True)
                        wo_fblg_wb = fblg.run(
                            state.candidates_workbook,
                            state.pairs_workbook,
                            wo_dir,
                            ablation_cfg,
                            summaries_by_binary=cached_summaries or None,
                            registry=frozen_registry,
                            publish_exports=False,
                        )
                        wo_doc = _load_fblg_document(wo_dir, wo_fblg_wb)
                        raw_wo = members_xlsx.rows_from_document(
                            wo_doc,
                            dataset=state.meta.dataset,
                            device_model=state.job.device_model,
                            source_fblg=wo_dir / "fblg.json",
                        )
                        wo_rows = members_xlsx.dedup(raw_wo)
                        members_xlsx.write(wo_dir / "config_functions_wo_guard.xlsx", wo_rows)
                    except Exception as error:
                        notes.append(f"{state.job.device_model}: w/o-guard error ({error})")

                removed_guard_local: List[Dict[str, Any]] = []
                wo_records: List[Dict[str, Any]] = []
                for row in wo_rows:
                    removed = _member_key(row) not in guarded_keys
                    record = {
                        "variant": VARIANT_WO_GUARD,
                        "dataset": state.meta.dataset,
                        "vendor": state.meta.vendor,
                        "device_model": state.job.device_model,
                        "display_model": state.meta.model,
                        "operation": row.get("operation", ""),
                        "binary_name": row.get("binary_name", ""),
                        "binary_path": row.get("binary_path", ""),
                        "function_name": row.get("function_name", ""),
                        "function_address": row.get("function_address", ""),
                        "member_type": row.get("member_type", ""),
                        "kappa": row.get("kappa"),
                        "budget": row.get("budget"),
                        "is_anonymous": bool(row.get("is_anonymous")),
                        "in_llm_paired": None,
                        "removed_by_guard": removed,
                        "anchor_origin": str(row.get("anchor_function") or "FBLG"),
                        "status": "ok",
                        "note": "",
                    }
                    wo_records.append(record)
                    if removed:
                        removed_guard_local.append(record)

                unpaired_all.extend(unpaired_records)
                paired_all.extend(paired_records)
                removed_by_pairing_all.extend(removed_pairing_local)
                wo_guard_all.extend(wo_records)
                full_all.extend(full_rows)
                removed_by_guard_all.extend(removed_guard_local)

                all_rows.extend(unpaired_records)
                all_rows.extend(paired_records)
                all_rows.extend(wo_records)

                total_paired_bins += paired_analyzed
                total_unpaired_bins += unpaired_analyzed

                dev_key = f"{state.meta.dataset}::{state.job.device_model}"
                per_device[dev_key] = {
                    VARIANT_UNPAIRED: _summarize_records(
                        unpaired_records, analyzed_binaries=unpaired_analyzed
                    ),
                    VARIANT_PAIRED: _summarize_records(
                        paired_records, analyzed_binaries=paired_analyzed
                    ),
                    VARIANT_PAIRING_REMOVED: _summarize_records(removed_pairing_local),
                    VARIANT_WO_GUARD: _summarize_records(wo_records),
                    VARIANT_FULL: _summarize_records(full_rows),
                    VARIANT_GUARD_REMOVED: _summarize_records(removed_guard_local),
                }

            state.ablation1_seconds = fw_watch.elapsed
            if on_progress is not None:
                on_progress(
                    completed=idx,
                    total=total,
                    label=fw_label,
                    detail=(
                        f"unpaired={len(unpaired_records)}, paired={len(paired_records)}, "
                        f"w/o-guard={len(wo_records)}, guard-removed={len(removed_guard_local)} "
                        f"({fw_watch.elapsed:.2f}s)"
                    ),
                    status="done",
                )

        method_stats = {
            VARIANT_UNPAIRED: _summarize_records(
                unpaired_all, analyzed_binaries=total_unpaired_bins
            ),
            VARIANT_PAIRED: _summarize_records(
                paired_all, analyzed_binaries=total_paired_bins
            ),
            VARIANT_PAIRING_REMOVED: _summarize_records(removed_by_pairing_all),
            VARIANT_WO_GUARD: _summarize_records(wo_guard_all),
            VARIANT_FULL: _summarize_records(full_all),
            VARIANT_GUARD_REMOVED: _summarize_records(removed_by_guard_all),
        }

        steps_dir = output_dir / "steps"
        steps_dir.mkdir(parents=True, exist_ok=True)
        save_json(
            steps_dir / "step2_fcaf_ablation1.json",
            {
                "module": "step2_fcaf_ablation1",
                "binary_scope_aligned": False,
                "paired_analyzed_binaries": total_paired_bins,
                "unpaired_analyzed_binaries": total_unpaired_bins,
                "method_stats": method_stats,
                "per_device": per_device,
                "notes": notes,
            },
        )

    return Step2Result(
        rows=all_rows,
        method_stats=method_stats,
        per_device=per_device,
        status="ok",
        note="; ".join(dict.fromkeys(notes)),
        elapsed_seconds=step_watch.elapsed,
    )
