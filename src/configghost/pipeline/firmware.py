"""End-to-end firmware pipeline: CCL -> SAI -> FBLG -> CAF catalog merge -> BGPC & SGEC."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, List, Mapping

from ..fcaf.config_apis import ConfigApiRegistry
from ..core.artifacts import save_json, write_manifest
from ..core.config import AppConfig
from ..core.timing import FirmwareTiming, Stopwatch
from ..report import candidates_xlsx, fblg_xlsx, members_xlsx, prune_xlsx, timing_xlsx, vuln_xlsx
from ..report.catalog_merge import prepare_firmware_catalog
from ..report.xlsx import write_all
from ..stages import extract, fblg, identify, taint, volatility
from .discover import FirmwareJob, discover_jobs
from .mine import default_catalog_path, run_mine


def _safe_model(name: str) -> str:
    cleaned = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in name).strip("_")
    return cleaned or "firmware"


def _load_fblg_document(work: Path, workbook: Path) -> Mapping[str, object]:
    json_path = work / "fblg.json"
    if json_path.is_file():
        return json.loads(json_path.read_text(encoding="utf-8"))
    return fblg_xlsx.load(workbook)


def run_one_firmware(
    job: FirmwareJob,
    output_dir: str | Path,
    config: AppConfig,
) -> tuple[List[Dict[str, object]], FirmwareTiming]:
    output = Path(output_dir).resolve()
    work = output / "work" / _safe_model(job.device_model)
    work.mkdir(parents=True, exist_ok=True)
    write_manifest(work, command="analyze", input_path=job.input_path, config=config.to_dict())

    timing = FirmwareTiming(
        dataset=job.dataset,
        device_model=job.device_model,
        input_path=str(job.input_path),
    )
    rows: List[Dict[str, object]] = []
    try:
        with Stopwatch() as watch:
            extracted = extract.run(job.input_path, work, config.extract_tool)
            candidates_workbook = candidates_xlsx.write(work / "candidates.xlsx", extracted)
        timing.extract_seconds = watch.elapsed
        if extracted.get("status") != "ok":
            timing.status = "error"
            timing.note = str(extracted.get("note") or "extract failed")

        pairs_workbook, fblg_workbook = fblg.run_phased(candidates_workbook, work, config)
        document = _load_fblg_document(work, fblg_workbook)
        timing.apply_stage_times(dict(document.get("timing") or {}))

        base_catalog = (
            Path(config.catalog.path).expanduser() if config.catalog.path else default_catalog_path()
        )
        firmware_catalog = prepare_firmware_catalog(
            base_catalog,
            document,
            firmware=job.device_model,
            output_dir=work,
        )
        with Stopwatch() as watch:
            run_mine(
                candidates_workbook,
                firmware_catalog,
                work,
                config,
                dataset=job.dataset,
                device_model=job.device_model,
                reuse_work_dir=work,
            )
        mine_ilca = 0.0
        mine_taint = 0.0
        mine_dir = work / "mine"
        if mine_dir.is_dir():
            for timing_path in mine_dir.rglob("timing.json"):
                payload = json.loads(timing_path.read_text(encoding="utf-8"))
                mine_ilca += float(payload.get("ilca_time") or 0.0)
                mine_taint += float(payload.get("vuln_mining_time") or 0.0)
        if mine_ilca or mine_taint:
            timing.volatility_seconds = mine_ilca
            timing.taint_seconds = mine_taint
        else:
            timing.volatility_seconds = watch.elapsed
            timing.taint_seconds = 0.0

        volatile = volatility.run(document, candidates_workbook)
        findings = taint.run(document, {**volatile, "candidates_xlsx": str(candidates_workbook)})
        save_json(work / "volatile_keys.json", volatile)
        save_json(work / "vuln_report.json", findings)

        with Stopwatch() as watch:
            rows = members_xlsx.rows_from_document(
                document,
                dataset=job.dataset,
                device_model=job.device_model,
                source_fblg=work / "fblg.json",
            )
        timing.export_seconds = watch.elapsed
        save_json(
            work / "analysis_results.json",
            {
                "candidates.xlsx": str(candidates_workbook),
                "config_pairs.xlsx": str(pairs_workbook),
                "fblg.xlsx": str(fblg_workbook),
            },
        )
    except Exception as error:
        timing.status = "error"
        timing.note = str(error)
    return rows, timing


def run_analyze(
    input_path: str | Path,
    output_dir: str | Path,
    config: AppConfig,
    *,
    dataset: str | None = None,
) -> Dict[str, str]:
    output = Path(output_dir).resolve()
    output.mkdir(parents=True, exist_ok=True)
    jobs = discover_jobs(input_path, dataset=dataset)
    write_manifest(output, command="analyze", input_path=input_path, config=config.to_dict())

    all_rows: List[Dict[str, object]] = []
    timings: List[FirmwareTiming] = []
    prune_docs: List[Dict[str, object]] = []
    vuln_docs: List[Dict[str, object]] = []
    for job in jobs:
        rows, timing = run_one_firmware(job, output, config)
        all_rows.extend(rows)
        timings.append(timing)
        work = output / "work" / _safe_model(job.device_model)
        prune_json = work / "pruning.json"
        vuln_json = work / "vulnerabilities.json"
        if prune_json.is_file():
            prune_docs.append(json.loads(prune_json.read_text(encoding="utf-8")))
        if vuln_json.is_file():
            vuln_docs.append(json.loads(vuln_json.read_text(encoding="utf-8")))

    members_path = members_xlsx.write(output / "config_functions.xlsx", all_rows)
    timing_path = timing_xlsx.write(
        output / "timing.xlsx",
        [item.to_row() for item in timings],
    )
    prune_path = prune_xlsx.write(
        output / "pruning.xlsx",
        prune_xlsx.merge_documents(prune_docs) if prune_docs else {
            "status": "skipped",
            "note": "no pruning results",
            "summary": {},
            "results": [],
        },
    )
    vuln_path = vuln_xlsx.write(
        output / "vulnerabilities.xlsx",
        vuln_xlsx.merge_documents(vuln_docs) if vuln_docs else {
            "status": "skipped",
            "note": "no taint results",
            "summary": {},
            "alerts": [],
        },
    )
    index = {
        "config_functions.xlsx": str(members_path),
        "timing.xlsx": str(timing_path),
        "pruning.xlsx": str(prune_path),
        "vulnerabilities.xlsx": str(vuln_path),
    }
    save_json(output / "analysis_results.json", index)
    return index


def run_firmware(
    input_path: str | Path,
    output_dir: str | Path,
    config: AppConfig,
) -> Dict[str, str]:
    return run_analyze(input_path, output_dir, config)


def run_identify(
    candidates_xlsx_path: str | Path,
    output_dir: str | Path,
    config: AppConfig,
) -> Path:
    workbook = Path(candidates_xlsx_path).resolve()
    if not workbook.is_file():
        raise FileNotFoundError(f"candidates workbook not found: {workbook}")
    output = Path(output_dir).resolve()
    output.mkdir(parents=True, exist_ok=True)
    write_manifest(output, command="identify", input_path=workbook, config=config.to_dict())
    return identify.run(workbook, config.llm, output / "config_pairs.xlsx")


def run_fblg(
    candidates_xlsx_path: str | Path,
    output_dir: str | Path,
    config: AppConfig,
    *,
    pairs_xlsx_path: str | Path | None = None,
    registry: ConfigApiRegistry | None = None,
    publish_exports: bool = True,
) -> Dict[str, str]:
    workbook = Path(candidates_xlsx_path).resolve()
    if not workbook.is_file():
        raise FileNotFoundError(f"candidates workbook not found: {workbook}")
    output = Path(output_dir).resolve()
    output.mkdir(parents=True, exist_ok=True)
    write_manifest(output, command="fblg", input_path=workbook, config=config.to_dict())

    if pairs_xlsx_path is None:
        pairs_workbook, fblg_workbook = fblg.run_phased(workbook, output, config)
    else:
        pairs_workbook = Path(pairs_xlsx_path).resolve()
        if not pairs_workbook.is_file():
            raise FileNotFoundError(f"pairs workbook not found: {pairs_workbook}")
        fblg_workbook = fblg.run(
            workbook,
            pairs_workbook,
            output,
            config,
            registry=registry,
            publish_exports=publish_exports,
        )
    document = _load_fblg_document(output, fblg_workbook)
    members_path = members_xlsx.write(
        output / "config_functions.xlsx",
        members_xlsx.rows_from_document(
            document,
            dataset=Path(workbook).parent.name,
            device_model=Path(workbook).parent.name,
            source_fblg=output / "fblg.json",
        ),
    )
    stage_times = dict(document.get("timing") or {})
    timing = FirmwareTiming(
        dataset=Path(workbook).parent.name,
        device_model=Path(workbook).parent.name,
        input_path=str(workbook),
    )
    timing.apply_stage_times(stage_times)
    timing_path = timing_xlsx.write(output / "timing.xlsx", [timing.to_row()])
    write_all(
        output,
        {
            "volatile": {"status": "skipped", "volatile_keys": []},
            "taint": {"status": "skipped", "vulnerabilities": [], "filtered": []},
        },
    )
    index = {
        "candidates.xlsx": str(workbook),
        "config_pairs.xlsx": str(pairs_workbook),
        "fblg.xlsx": str(fblg_workbook),
        "config_functions.xlsx": str(members_path),
        "timing.xlsx": str(timing_path),
    }
    save_json(output / "analysis_results.json", index)
    return index
