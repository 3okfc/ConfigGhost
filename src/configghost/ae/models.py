"""Data containers for firmware state and the five AE experiments."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..core.timing import FirmwareTiming
from ..pipeline.discover import FirmwareJob
from .metadata import FirmwareMeta, resolve_firmware_meta


@dataclass
class FirmwareState:

    job: FirmwareJob
    meta: FirmwareMeta
    work: Path
    timing: FirmwareTiming
    candidates_workbook: Optional[Path] = None
    pairs_workbook: Optional[Path] = None
    fblg_workbook: Optional[Path] = None
    fblg_document: Dict[str, Any] = field(default_factory=dict)
    caf_rows: List[Dict[str, Any]] = field(default_factory=list)
    prune_document: Dict[str, Any] = field(default_factory=dict)
    vuln_document: Dict[str, Any] = field(default_factory=dict)
    ablation1_seconds: float = 0.0
    fblg_ablation_seconds: float = 0.0
    pruning_ablation_seconds: float = 0.0

    @classmethod
    def from_job(cls, job: FirmwareJob, work: Path) -> "FirmwareState":
        meta = resolve_firmware_meta(job.dataset, job.device_model)
        timing = FirmwareTiming(
            dataset=meta.dataset,
            device_model=job.device_model,
            input_path=str(job.input_path),
        )
        return cls(job=job, meta=meta, work=work, timing=timing)


@dataclass
class Step1Result:

    rows: List[Dict[str, Any]] = field(default_factory=list)
    workbook_path: Optional[Path] = None
    elapsed_seconds: float = 0.0


@dataclass
class Step2Result:

    module_name: str = "CAF Identifier ablation"
    description: str = (
        "Complete CAF Identifier Ablation: Semantic Pairing (LLM-unpaired vs LLM-paired), "
        "FBLG Recovery, and Structural Guard (w/o-guard vs Full)"
    )
    rows: List[Dict[str, Any]] = field(default_factory=list)
    method_stats: Dict[str, Dict[str, int]] = field(default_factory=dict)
    per_device: Dict[str, Dict[str, Dict[str, int]]] = field(default_factory=dict)
    status: str = "ok"
    note: str = ""
    elapsed_seconds: float = 0.0


@dataclass
class Step3Result:

    confirmed_alerts: List[Dict[str, Any]] = field(default_factory=list)
    all_alerts: List[Dict[str, Any]] = field(default_factory=list)
    prune_docs: List[Dict[str, Any]] = field(default_factory=list)
    vuln_docs: List[Dict[str, Any]] = field(default_factory=list)
    vuln_workbook_path: Optional[Path] = None
    prune_workbook_path: Optional[Path] = None
    elapsed_seconds: float = 0.0


@dataclass
class Step4Result:

    module_name: str = "FBLG ablation"
    description: str = (
        "End-to-End FBLG / CAF Source Set Ablation on Step 3 Alerts: "
        "Hard-coded (9 prior works) vs LLM-identified anchors vs ConfigGhost (LLM + FBLG)"
    )
    rows: List[Dict[str, Any]] = field(default_factory=list)
    per_dataset: Dict[str, Dict[str, Dict[str, Any]]] = field(default_factory=dict)
    per_device: Dict[str, Dict[str, int]] = field(default_factory=dict)
    prior_work_breakdown: List[Dict[str, Any]] = field(default_factory=list)
    hardcoded_functions: List[str] = field(default_factory=list)
    llm_read_functions: List[str] = field(default_factory=list)
    llm_source_mode: str = "step1_pairs"
    status: str = "ok"
    note: str = ""
    elapsed_seconds: float = 0.0


@dataclass
class Step5Result:

    pruned_alerts: List[Dict[str, Any]] = field(default_factory=list)
    per_device: Dict[str, Dict[str, int]] = field(default_factory=dict)
    per_dataset: Dict[str, Dict[str, int]] = field(default_factory=dict)
    mode: str = "exact_diff_from_step3"
    status: str = "ok"
    note: str = ""
    elapsed_seconds: float = 0.0


@dataclass
class Step6Result:

    rows: List[Dict[str, Any]] = field(default_factory=list)
    timing_workbook_path: Optional[Path] = None
    elapsed_seconds: float = 0.0


@dataclass
class AEBundle:

    input_description: str
    output_dir: Path
    states: List[FirmwareState]
    step1: Step1Result
    step2: Step2Result
    step3: Step3Result
    step4: Step4Result
    step5: Step5Result
    step6: Step6Result
