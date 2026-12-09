"""Exploitable LCA Analyzer: invokes BGPC (Stage 1) to derive the non-surviving attribute set N before SGEC reporting."""

import json
import os
import time

from .utils import log


def run_ilca_only(output_dir: str, skip_step2: bool = False,
                  root_func: str = "main", boot_mode: str = "") -> tuple:
    import ida_hexrays as hr
    import ida_nalt

    from ..ilca import VolatileAttributeDetector
    from ..ilca.reporter import save_results

    if not hr.init_hexrays_plugin():
        log("Hex-Rays decompiler is not available!", "ERROR")
        return set(), []

    start = time.time()
    detector = VolatileAttributeDetector(
        root_func_name=root_func,
        skip_step2=skip_step2,
        boot_mode=boot_mode,
    )
    ilca_results = detector.run()
    volatile_keys = detector.get_volatile_keys()
    save_results(ilca_results, output_dir)
    binary_name = ida_nalt.get_root_filename() or "unknown"
    with open(os.path.join(output_dir, "volatile_keys.json"), "w", encoding="utf-8") as handle:
        json.dump(
            {
                "volatile_keys": sorted(volatile_keys),
                "binary": binary_name,
                "total_analyzed": len(ilca_results),
                "confirmed_count": len(volatile_keys),
                "boot_mode": boot_mode or "",
            },
            handle,
            indent=2,
            ensure_ascii=False,
        )
    elapsed = time.time() - start
    with open(os.path.join(output_dir, "timing.json"), "w", encoding="utf-8") as handle:
        json.dump(
            {
                "binary": binary_name,
                "vuln_mining_time": 0.0,
                "ilca_time": round(elapsed, 2),
                "total_time": round(elapsed, 2),
            },
            handle,
            indent=2,
            ensure_ascii=False,
        )
    log(f"ILCA only: {len(volatile_keys)} volatile keys")
    return volatile_keys, ilca_results


def run_volatility_pruning(all_vulns: list, skip_step2: bool = False,
                           root_func: str = "main",
                           auto_root: bool = False,
                           boot_mode: str = "") -> tuple:
    from ..ilca import VolatileAttributeDetector

    log("=" * 60)
    log("Starting volatile-attribute pruning...")
    log("=" * 60)

    detector = VolatileAttributeDetector(
        root_func_name=root_func,
        skip_step2=skip_step2,
        auto_root=auto_root,
        boot_mode=boot_mode,
    )
    ilca_results = detector.run()

    volatile_keys = detector.get_volatile_keys()

    if not volatile_keys:
        log("No volatile attributes found; skipping prune")
        return 0, volatile_keys, ilca_results

    log(f"Found {len(volatile_keys)} volatile keys: {volatile_keys}")

    pruned_count = 0
    bgpc_reason_tmpl = (
        "Volatile attribute: '{}' is a "
        "system-initialized constant (BGPC confirmed)"
    )

    for v in all_vulns:
        if v.source_key and v.source_key in volatile_keys and v.is_vulnerable:
            v.fp_reason = bgpc_reason_tmpl.format(v.source_key)
            pruned_count += 1

    log(f"Prune done: {pruned_count} findings marked as volatile-attribute FPs")

    return pruned_count, volatile_keys, ilca_results
