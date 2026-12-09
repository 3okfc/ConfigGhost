"""Firmware work directories shared by the five AE commands."""

from __future__ import annotations

import os
from pathlib import Path
from typing import List, Sequence

from ..core.artifacts import load_json, save_json
from ..core.timing import FirmwareTiming
from ..pipeline.discover import FirmwareJob, discover_jobs
from ..pipeline.firmware import _load_fblg_document, _safe_model
from ..report import members_xlsx
from .metadata import canonical_dataset_label
from .models import FirmwareState

AE_STATE_NAME = "ae_state.json"
TIMING_NAME = "stage_timing.json"

_SKIP_DIRS = {
    "__pycache__",
    ".git",
    "ablation1_wo_guard",
    "ablation_no_bgpc",
    "fblg",
    "mine",
    "steps",
}


def build_states(
    input_path: str | Path,
    output_dir: str | Path,
    *,
    dataset: str | None = None,
) -> List[FirmwareState]:
    source = Path(input_path).resolve()
    output = Path(output_dir).resolve()
    jobs = discover_jobs(source, dataset=dataset)
    if not jobs:
        raise ValueError(f"No firmware inputs found under {source}")
    states: List[FirmwareState] = []
    used: set[Path] = set()
    for job in jobs:
        ds_slug = _safe_model(canonical_dataset_label(job.dataset))
        dev_slug = _safe_model(job.device_model)
        work = output / "work" / ds_slug / dev_slug
        suffix = 2
        while work in used:
            work = output / "work" / ds_slug / f"{dev_slug}_{suffix}"
            suffix += 1
        used.add(work)
        states.append(FirmwareState.from_job(job, work))
    states.sort(key=lambda state: state.meta.sort_key)
    return states


def persist_firmware(state: FirmwareState) -> None:
    state.work.mkdir(parents=True, exist_ok=True)
    save_json(
        state.work / AE_STATE_NAME,
        {
            "dataset": state.job.dataset,
            "device_model": state.job.device_model,
            "input_path": str(state.job.input_path),
        },
    )
    save_json(state.work / TIMING_NAME, state.timing.to_row())


def load_states(root: str | Path) -> List[FirmwareState]:
    source = Path(root).resolve()
    if not source.exists():
        raise FileNotFoundError(f"work directory not found: {source}")
    works = _firmware_work_dirs(source)
    if not works:
        raise ValueError(
            f"No CAF Identifier work directory found under {source}. "
            "Run run_caf_identifier.py first."
        )
    states = [_load_one(work) for work in works]
    states.sort(key=lambda state: state.meta.sort_key)
    return states


def _firmware_work_dirs(root: Path) -> List[Path]:
    if _is_firmware_work(root):
        return [root]
    found: List[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        current = Path(dirpath)
        dirnames[:] = sorted(
            name
            for name in dirnames
            if not name.startswith(".") and name not in _SKIP_DIRS
        )
        names = set(filenames)
        if AE_STATE_NAME in names or "candidates.xlsx" in names:
            found.append(current)
            dirnames[:] = []
    return found


def _is_firmware_work(path: Path) -> bool:
    return path.is_dir() and (
        (path / AE_STATE_NAME).is_file() or (path / "candidates.xlsx").is_file()
    )


def _load_one(work: Path) -> FirmwareState:
    record = load_json(work / AE_STATE_NAME, default={}) or {}
    if not isinstance(record, dict):
        record = {}
    dataset = str(record.get("dataset") or work.parent.name or "firmware")
    device_model = str(record.get("device_model") or work.name)
    input_path = str(record.get("input_path") or "")
    if not input_path:
        manifest = load_json(work / "run_manifest.json", default={}) or {}
        if isinstance(manifest, dict):
            input_path = str(manifest.get("input") or "")
    job = FirmwareJob(
        input_path=Path(input_path) if input_path else work,
        dataset=dataset,
        device_model=device_model,
    )
    state = FirmwareState.from_job(job, work)
    state.timing = _load_timing(work / TIMING_NAME, state.timing)
    candidates = work / "candidates.xlsx"
    pairs = work / "config_pairs.xlsx"
    fblg_book = work / "fblg.xlsx"
    if candidates.is_file():
        state.candidates_workbook = candidates
    if pairs.is_file():
        state.pairs_workbook = pairs
    if fblg_book.is_file():
        state.fblg_workbook = fblg_book
    fblg_json = work / "fblg.json"
    if fblg_json.is_file() or fblg_book.is_file():
        document = dict(_load_fblg_document(work, fblg_book if fblg_book.is_file() else fblg_json))
        state.fblg_document = document
        raw_rows = members_xlsx.rows_from_document(
            document,
            dataset=state.meta.dataset,
            device_model=state.job.device_model,
            source_fblg=fblg_json,
        )
        deduped = members_xlsx.dedup(raw_rows)
        for row in deduped:
            row["vendor"] = state.meta.vendor
            row["display_model"] = state.meta.model
        state.caf_rows = deduped
    vuln_path = work / "vulnerabilities.json"
    prune_path = work / "pruning.json"
    vuln_doc = load_json(vuln_path, default={}) if vuln_path.is_file() else {}
    prune_doc = load_json(prune_path, default={}) if prune_path.is_file() else {}
    state.vuln_document = vuln_doc if isinstance(vuln_doc, dict) else {}
    state.prune_document = prune_doc if isinstance(prune_doc, dict) else {}
    return state


def _load_timing(path: Path, fallback: FirmwareTiming) -> FirmwareTiming:
    raw = load_json(path, default={}) or {}
    if not isinstance(raw, dict) or not raw:
        return fallback
    timing = FirmwareTiming(
        dataset=str(raw.get("dataset") or fallback.dataset),
        device_model=str(raw.get("device_model") or fallback.device_model),
        input_path=str(raw.get("input_path") or fallback.input_path),
        status=str(raw.get("status") or "ok"),
        candidate_bins=int(raw.get("candidate_bins") or 0),
        extract_seconds=float(raw.get("extract_seconds") or 0.0),
        identify_seconds=float(raw.get("identify_seconds") or 0.0),
        ida_seconds=float(raw.get("ida_seconds") or 0.0),
        fblg_seconds=float(raw.get("fblg_seconds") or 0.0),
        volatility_seconds=float(raw.get("volatility_seconds") or 0.0),
        taint_seconds=float(raw.get("taint_seconds") or 0.0),
        export_seconds=float(raw.get("export_seconds") or 0.0),
        note=str(raw.get("note") or ""),
    )
    return timing


def datasets_of(states: Sequence[FirmwareState]) -> List[str]:
    seen: List[str] = []
    for state in states:
        if state.meta.dataset not in seen:
            seen.append(state.meta.dataset)
    return seen
