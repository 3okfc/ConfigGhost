"""Wall-clock stage timing records for static-analysis runtime evaluation (Table VII)."""

from __future__ import annotations

import time
from dataclasses import asdict, dataclass, field
from typing import Any, Dict


class Stopwatch:

    def __init__(self) -> None:
        self._start = 0.0
        self.elapsed = 0.0

    def __enter__(self) -> "Stopwatch":
        self._start = time.perf_counter()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.elapsed = time.perf_counter() - self._start


@dataclass
class FirmwareTiming:
    dataset: str
    device_model: str
    input_path: str
    status: str = "ok"
    candidate_bins: int = 0
    extract_seconds: float = 0.0
    identify_seconds: float = 0.0
    ida_seconds: float = 0.0
    fblg_seconds: float = 0.0
    volatility_seconds: float = 0.0
    taint_seconds: float = 0.0
    export_seconds: float = 0.0
    note: str = ""
    extra: Dict[str, Any] = field(default_factory=dict)

    @property
    def fblg_total_seconds(self) -> float:
        return self.ida_seconds + self.fblg_seconds

    @property
    def pipeline_total_seconds(self) -> float:
        return (
            self.extract_seconds
            + self.identify_seconds
            + self.ida_seconds
            + self.fblg_seconds
            + self.volatility_seconds
            + self.taint_seconds
        )

    @property
    def total_seconds(self) -> float:
        return self.pipeline_total_seconds + self.export_seconds

    def apply_stage_times(self, times: Dict[str, float]) -> None:
        self.identify_seconds += float(times.get("identify_seconds") or 0.0)
        self.ida_seconds += float(times.get("ida_seconds") or 0.0)
        self.fblg_seconds += float(times.get("fblg_seconds") or 0.0)

    def to_row(self) -> Dict[str, Any]:
        payload = asdict(self)
        payload.pop("extra", None)
        payload["total_seconds"] = round(self.total_seconds, 3)
        for key in (
            "extract_seconds",
            "identify_seconds",
            "ida_seconds",
            "fblg_seconds",
            "volatility_seconds",
            "taint_seconds",
            "export_seconds",
        ):
            payload[key] = round(float(payload[key]), 3)
        return payload
