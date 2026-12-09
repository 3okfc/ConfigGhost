"""Exploitable LCA Analyzer Stage 2 (SGEC): tainted-value and candidate source-to-sink flow records."""

from dataclasses import dataclass, field
from typing import List, Optional, Dict, Set, Tuple, Any


@dataclass
class PathStep:
    address: int
    step_type: str
    description: str
    variable: Optional[str] = None

    def __str__(self):
        return f"0x{self.address:08X}: [{self.step_type}] {self.description}"


@dataclass
class TaintVar:
    var_idx: int
    var_name: str
    source_addr: int
    source_key: Optional[str] = None
    source_func: Optional[str] = None
    path: List[PathStep] = field(default_factory=list)
    all_sources: Set[Tuple[Optional[str], Optional[str], int]] = field(default_factory=set)
    is_integer: bool = False
    has_bounded_copy: bool = False
    source_bounded: bool = False
    source_bound_len: Optional[int] = None
    source_bound_func: Optional[str] = None
    source_has_length: bool = False
    retval_checked: bool = False
    retval_positive_cond: bool = False
    taint_scope_addrs: Optional[Set[int]] = field(default=None)

    def __post_init__(self):
        if self.source_key or self.source_func:
            self.all_sources.add((self.source_key, self.source_func, self.source_addr))

    def clone_to(self, dst_idx: int, dst_name: str, addr: int, desc: str) -> "TaintVar":
        t = TaintVar(
            var_idx=dst_idx,
            var_name=dst_name,
            source_addr=self.source_addr,
            source_key=self.source_key,
            source_func=self.source_func,
            path=list(self.path),
            all_sources=set(self.all_sources),
            is_integer=self.is_integer,
            has_bounded_copy=self.has_bounded_copy,
            source_bounded=self.source_bounded,
            source_bound_len=self.source_bound_len,
            source_bound_func=self.source_bound_func,
            source_has_length=self.source_has_length,
            retval_checked=self.retval_checked,
            retval_positive_cond=self.retval_positive_cond,
            taint_scope_addrs=set(self.taint_scope_addrs) if self.taint_scope_addrs is not None else None,
        )
        t.path.append(PathStep(addr, "Propagation", desc, dst_name))
        return t


@dataclass
class Vulnerability:
    vuln_type: str
    func_name: str
    func_addr: int
    sink_addr: int
    sink_func: str
    source_key: Optional[str]
    source_func: Optional[str]
    path: List[PathStep]
    fp_reason: str = ""

    @property
    def is_vulnerable(self) -> bool:
        return not self.fp_reason

    def path_str(self) -> str:
        return " -> ".join(str(s) for s in self.path)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "vulnerable": self.is_vulnerable,
            "type": self.vuln_type,
            "function": self.func_name,
            "function_address": hex(self.func_addr),
            "sink_address": hex(self.sink_addr),
            "sink_function": self.sink_func,
            "source_key": self.source_key,
            "source_function": self.source_func,
            "fp_reason": self.fp_reason,
            "path": [str(s) for s in self.path],
        }


@dataclass
class AnalysisStats:
    total_functions: int = 0
    analyzed_functions: int = 0
    decompile_failures: int = 0
    sources_found: int = 0
    sinks_checked: int = 0
    vulns_reported: int = 0
    vulns_filtered: int = 0
    vulns_pruned_by_ilca: int = 0
    analysis_time: float = 0.0
