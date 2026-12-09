"""Exploitable LCA Analyzer Stage 2 (SGEC): runs end-to-end taint tracking from surviving read CAFs to security-sensitive sinks."""

import os
import json
import time

import ida_hexrays as hr
import ida_funcs
import ida_name
import ida_nalt
import idautils

from . import source_finder
from . import taint_engine
from . import sink_checker
from .interproc import build_propagation_wrappers
from .reporter import save_reports
from .config import SOURCE_NAMES, SINK_NAMES, SOURCE_MAP
from .datatypes import AnalysisStats, Vulnerability
from .overflow_rules import merge_sprintf_into_strcpy
from .utils import log, get_call_target_name

_MIB_OID_GETTER_SOURCES = {"apmib_get", "apmib_getDef"}
_MIB_OID_SETTER_NAMES   = {"apmib_set", "apmib_setDef"}


def run(output_dir: str = ".", enable_ilca: bool = False,
        ilca_skip_step2: bool = False, ilca_root_func: str = "main",
        ilca_auto_root: bool = False, external_volatile_keys: set = None,
        ilca_boot_mode: str = ""):
    """Run Stage 2 Sink-Guided Exploitability Confirmation (SGEC) inside IDA Pro."""
    start = time.time()
    stats = AnalysisStats()
    phase_times = {
        "propagation_wrapper_time": 0.0,
        "source_finding_time": 0.0,
        "taint_propagation_time": 0.0,
        "sink_checking_time": 0.0,
        "report_time": 0.0,
    }

    log("=" * 60)
    log("ConfigGhost taint analysis")
    log("=" * 60)

    if not hr.init_hexrays_plugin():
        log("Hex-Rays decompiler is not available!", "ERROR")
        return

    binary_name = ida_nalt.get_root_filename() or "unknown"
    log(f"Target: {binary_name}")
    log(f"Config-read functions: {len(SOURCE_NAMES)} (Excel, falling back to builtins)")

    log("[Phase 0] Identify propagation wrappers...")
    phase_start = time.perf_counter()
    prop_wrappers = build_propagation_wrappers()
    phase_times["propagation_wrapper_time"] += time.perf_counter() - phase_start

    log("[Phase 1] Intra-procedural taint analysis...")
    all_funcs = list(idautils.Functions())
    stats.total_functions = len(all_funcs)

    all_vulns = []
    valid_mib_oids: set = set()

    for func_ea in all_funcs:
        func = ida_funcs.get_func(func_ea)
        if not func:
            continue

        func_name = ida_name.get_name(func_ea) or f"sub_{func_ea:X}"

        if _should_skip(func, func_name):
            continue

        stats.analyzed_functions += 1

        try:
            cfunc = hr.decompile(func_ea)
            if cfunc is None:
                stats.decompile_failures += 1
                continue
        except Exception:
            stats.decompile_failures += 1
            continue

        _collect_mib_setter_oids(cfunc, valid_mib_oids)

        phase_start = time.perf_counter()
        sources = source_finder.find_sources(cfunc)
        phase_times["source_finding_time"] += time.perf_counter() - phase_start
        if not sources:
            continue

        stats.sources_found += len(sources)

        phase_start = time.perf_counter()
        taints = taint_engine.propagate(cfunc, sources,
                                        extra_propagation=prop_wrappers)
        phase_times["taint_propagation_time"] += time.perf_counter() - phase_start

        phase_start = time.perf_counter()
        vulns = sink_checker.check_sinks(cfunc, taints)
        phase_times["sink_checking_time"] += time.perf_counter() - phase_start
        all_vulns.extend(vulns)

    all_vulns = _deduplicate_vulns(all_vulns)

    all_vulns = _merge_same_source(all_vulns)

    _mark_no_key_low_confidence(all_vulns)

    _suppress_self_overflow_when_copy_sink(all_vulns)

    all_vulns, sprintf_merged = merge_sprintf_into_strcpy(all_vulns)
    if sprintf_merged:
        log(f"Merged sprintf into strcpy: {sprintf_merged} duplicate overflows folded")

    mib_filtered = _filter_unverified_mib_oids(all_vulns, valid_mib_oids)
    if mib_filtered:
        log(f"MIB OID cross-check: filtered {mib_filtered} unknown OIDs with no setter "
            f"({len(valid_mib_oids)} valid OIDs found)")

    vuln_mining_time = time.time() - start

    ilca_results = None
    ilca_time = 0.0
    if enable_ilca:
        ilca_start = time.time()
        log("[Phase 3] Volatile-attribute pruning...")
        from .volatility_pruner import run_volatility_pruning
        pruned_count, volatile_keys, ilca_results = run_volatility_pruning(
            all_vulns,
            skip_step2=ilca_skip_step2,
            root_func=ilca_root_func,
            auto_root=ilca_auto_root,
            boot_mode=ilca_boot_mode,
        )
        stats.vulns_pruned_by_ilca = pruned_count

        from ..ilca.reporter import save_results as save_ilca_results
        save_ilca_results(ilca_results, output_dir)

        volatile_keys_path = os.path.join(output_dir, "volatile_keys.json")
        with open(volatile_keys_path, "w", encoding="utf-8") as _f:
            json.dump({
                "volatile_keys": sorted(volatile_keys),
                "binary": binary_name,
                "total_analyzed": len(ilca_results),
                "confirmed_count": len(volatile_keys),
                "boot_mode": ilca_boot_mode or "",
            }, _f, indent=2, ensure_ascii=False)
        log(f"[Phase 3] volatile_keys.json saved: {len(volatile_keys)} keys")

        ilca_time = time.time() - ilca_start

    if external_volatile_keys:
        ext_pruned = _apply_external_volatile_pruning(all_vulns, external_volatile_keys)
        stats.vulns_pruned_by_ilca += ext_pruned
        log(f"[Phase 3b] Cross-binary ILCA prune: {ext_pruned} findings marked")

    stats.analysis_time = time.time() - start
    stats.vulns_reported = sum(1 for v in all_vulns if v.is_vulnerable)
    stats.vulns_filtered = sum(1 for v in all_vulns if not v.is_vulnerable)

    log("[Phase 4] Generate reports...")
    phase_start = time.perf_counter()
    save_reports(all_vulns, stats, binary_name, output_dir)
    phase_times["report_time"] += time.perf_counter() - phase_start

    log(f"Done: {stats.vulns_reported} confirmed, "
        f"{stats.vulns_filtered} filtered, "
        f"{stats.analysis_time:.1f}s")
    if enable_ilca and ilca_results is not None:
        log(f"  ILCA prune: {stats.vulns_pruned_by_ilca} findings marked volatile")

    timing_path = os.path.join(output_dir, "timing.json")
    timing_data = {
        "binary": binary_name,
        "vuln_mining_time": round(vuln_mining_time, 2),
        "ilca_time": round(ilca_time, 2),
        "total_time": round(stats.analysis_time, 2),
        **{key: round(value, 9) for key, value in phase_times.items()},
    }
    with open(timing_path, "w", encoding="utf-8") as _f:
        json.dump(timing_data, _f, indent=2, ensure_ascii=False)
    log(f"Timing saved: {timing_path}")


def _apply_external_volatile_pruning(all_vulns: list, external_keys: set) -> int:
    pruned = 0
    reason_tmpl = (
        "Volatile attribute (cross-binary analysis): '{}' is a "
        "system-initialized constant confirmed by rc/startup ILCA"
    )
    for v in all_vulns:
        if not v.source_key:
            continue
        candidate_keys = v.source_key.split("/")
        volatile_hit = any(k in external_keys for k in candidate_keys)
        if not volatile_hit:
            continue

        if v.is_vulnerable:
            non_volatile = [k for k in candidate_keys if k not in external_keys]
            if non_volatile:
                v.source_key = "/".join(non_volatile)
            else:
                v.fp_reason = reason_tmpl.format(v.source_key)
                pruned += 1
    return pruned


def _deduplicate_vulns(vulns: list) -> list:
    groups = {}
    order = []
    for v in vulns:
        key = (v.func_addr, v.sink_addr, v.sink_func, v.vuln_type)
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(v)

    merged = []
    for key in order:
        group = groups[key]
        merged.append(group[0] if len(group) == 1 else _merge_key_group(group))
    return merged


def _merge_key_group(group: list) -> Vulnerability:
    vulnerable_keys = sorted({v.source_key for v in group if v.is_vulnerable and v.source_key})
    all_keys = sorted({v.source_key for v in group if v.source_key})

    base = next((v for v in group if v.is_vulnerable), group[0])
    keys_to_report = vulnerable_keys if vulnerable_keys else all_keys
    merged_key = "/".join(keys_to_report) if keys_to_report else base.source_key

    fp_reason = ""
    if not vulnerable_keys:
        reasons = sorted({v.fp_reason for v in group if v.fp_reason})
        fp_reason = " | ".join(reasons) if reasons else base.fp_reason

    return Vulnerability(
        vuln_type=base.vuln_type,
        func_name=base.func_name,
        func_addr=base.func_addr,
        sink_addr=base.sink_addr,
        sink_func=base.sink_func,
        source_key=merged_key,
        source_func=base.source_func,
        path=base.path,
        fp_reason=fp_reason,
    )


def _merge_same_source(vulns: list) -> list:
    seen = {}
    for v in vulns:
        key = (v.func_addr, v.source_key, v.sink_func, v.vuln_type)
        if key not in seen:
            seen[key] = v
        elif v.is_vulnerable and not seen[key].is_vulnerable:
            seen[key] = v
    merged = list(seen.values())
    diff = len(vulns) - len(merged)
    if diff > 0:
        log(f"Merged same-source findings: {diff} duplicates removed")
    return merged


_NO_KEY_KEEP_SINKS = frozenset({"sscanf"})


def _is_buf_fill(name: str) -> bool:
    cfg = SOURCE_MAP.get(name or "")
    return bool(cfg and getattr(cfg, "buf_fill", False))


_COPY_SINKS = frozenset({"sprintf", "sscanf", "strcpy", "strcat"})


def _suppress_self_overflow_when_copy_sink(vulns: list):
    funcs_with_copy = {
        v.func_addr
        for v in vulns
        if v.is_vulnerable and v.sink_func in _COPY_SINKS
    }
    for v in vulns:
        if _is_buf_fill(v.source_func) and v.sink_func == v.source_func:
            continue
        if (
            v.is_vulnerable
            and v.sink_func == v.source_func
            and v.func_addr in funcs_with_copy
        ):
            v.fp_reason = (
                "Self-overflow superseded by later copy/format sink in this function"
            )


def _mark_no_key_low_confidence(vulns: list):
    count = 0
    for v in vulns:
        if v.is_vulnerable and not v.source_key:
            if v.sink_func in _NO_KEY_KEEP_SINKS:
                continue
            if _is_buf_fill(v.source_func) and v.sink_func == v.source_func:
                continue
            v.fp_reason = "Low confidence: source key could not be statically extracted"
            count += 1
    if count > 0:
        log(f"Low-confidence mark: {count} findings with no source_key")


class _MibSetterOidCollector(hr.ctree_visitor_t):

    def __init__(self, valid_oids: set):
        super().__init__(hr.CV_FAST)
        self.valid_oids = valid_oids

    def visit_expr(self, expr):
        if expr.op != hr.cot_call:
            return 0
        fn = get_call_target_name(expr.x)
        if fn not in _MIB_OID_SETTER_NAMES:
            return 0
        if len(expr.a) < 1:
            return 0
        oid_val = _extract_numeric_const(expr.a[0])
        if oid_val is not None:
            self.valid_oids.add(oid_val)
        return 0


def _extract_numeric_const(expr) -> int:
    if expr is None:
        return None
    while expr.op == hr.cot_cast:
        expr = expr.x
    if expr.op == hr.cot_num:
        return expr.n._value
    return None


def _collect_mib_setter_oids(cfunc, valid_oids: set):
    collector = _MibSetterOidCollector(valid_oids)
    collector.apply_to(cfunc.body, None)


def _filter_unverified_mib_oids(all_vulns: list, valid_mib_oids: set) -> int:
    if not valid_mib_oids:
        return 0

    filtered = 0
    for v in all_vulns:
        if not v.is_vulnerable:
            continue
        if v.source_func not in _MIB_OID_GETTER_SOURCES:
            continue
        if not v.source_key:
            continue

        candidate_keys = v.source_key.split("/")
        kept_keys = []
        for key in candidate_keys:
            if not key.startswith('#'):
                kept_keys.append(key)
                continue
            try:
                oid_val = int(key[1:])
            except ValueError:
                kept_keys.append(key)
                continue
            if oid_val in valid_mib_oids:
                kept_keys.append(key)

        if kept_keys == candidate_keys:
            continue

        if kept_keys:
            v.source_key = "/".join(kept_keys)
        else:
            v.fp_reason = (
                f"Unverified MIB OID: '{v.source_key}' has no corresponding "
                f"apmib_set/apmib_setDef in this binary; "
                f"apmib_get likely returns 0 (failure), buffer not filled"
            )
            filtered += 1
    return filtered


def _should_skip(func, func_name: str) -> bool:
    if func.flags & ida_funcs.FUNC_LIB:
        return True
    if func.flags & ida_funcs.FUNC_THUNK:
        return True
    if func_name in SOURCE_NAMES or func_name in SINK_NAMES:
        return True
    if func.end_ea - func.start_ea < 8:
        return True
    return False
