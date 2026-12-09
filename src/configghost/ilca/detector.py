"""Exploitable LCA Analyzer Stage 1 (BGPC): implements Algorithm 2 to identify non-surviving attributes overwritten at boot."""

import json
import os
import time

import ida_funcs
import ida_hexrays as hr
import idaapi
import idautils
import idc

from .boot_specialize import TABLE_BOOT_MODES, dispatch_table_handlers, specialize_boot_root
from .config import SETTER_APIS, SETTER_MAP
from .step1_constant import ConstantValueAnalyzer
from .step2_postdom import PostDominanceTree
from .step3_interproc import InterproceduralAnalyzer
from .utils import log
from .volatility_rule import (
    apply_startup_key_shortcut,
    include_in_step2,
    is_confirmed_volatile,
    step2_value_rejected,
    step3_skip_reason,
)
from ..firmware.boot_model import parse_boot_modes
from ..firmware.constants import is_startup_elf_name
from ..taint.utils import resolve_enum_name


def _analyzing_startup_entry() -> bool:
    name = os.environ.get("CONFIGGHOST_CURRENT_BINARY", "")
    if not name:
        try:
            import ida_nalt
            name = ida_nalt.get_root_filename() or ""
        except Exception:
            name = ""
    return is_startup_elf_name(name)


def _unique_eas(eas) -> list:
    unique = []
    seen = set()
    for ea in eas:
        if ea in seen:
            continue
        seen.add(ea)
        unique.append(ea)
    return unique


def _func_label(ea: int) -> str:
    return ida_funcs.get_func_name(ea) or f"sub_{ea:X}"


class VolatileAttributeDetector:

    """Executes Algorithm 2 (BGPC) to identify attributes overwritten by boot-must immutable writes."""
    def __init__(self, root_func_name: str = "main", skip_step2: bool = False,
                 auto_root: bool = False, boot_mode: str = ""):
        del auto_root
        self.boot_modes = parse_boot_modes(boot_mode)
        self.boot_mode = ",".join(self.boot_modes)
        self.boot_specialize = {
            "mode": self.boot_mode,
            "modes": list(self.boot_modes),
            "applied": False,
            "callees": [],
            "dispatcher": "",
            "dispatcher_callees": [],
        }

        specialize_eas = []
        callee_modes: dict = {}
        for mode in self.boot_modes:
            for ea in specialize_boot_root(root_func_name, mode):
                specialize_eas.append(ea)
                modes = callee_modes.setdefault(ea, [])
                if mode not in modes:
                    modes.append(mode)
        table_modes = list(self.boot_modes) or list(TABLE_BOOT_MODES)
        table_eas = dispatch_table_handlers(table_modes)
        specialize_eas = _unique_eas(list(specialize_eas) + list(table_eas))
        self.boot_specialize["table_modes"] = table_modes
        self.boot_specialize["table_callees"] = [_func_label(ea) for ea in table_eas]
        if self.boot_modes or table_eas:
            self.boot_specialize["applied"] = True
            self.boot_specialize["callees"] = [_func_label(ea) for ea in specialize_eas]

        init_callees = _unique_eas(specialize_eas)

        self.root_func_name = root_func_name
        self.skip_step2 = skip_step2
        self.startup_analysis = bool(self.boot_modes) or _analyzing_startup_entry()
        self.interproc = InterproceduralAnalyzer(root_func_name)

        table_set = set(table_eas)
        for callee_ea in init_callees:
            if callee_ea in table_set:
                reason = "boot_table:" + ",".join(table_modes)
            else:
                modes = callee_modes.get(callee_ea) or [self.boot_mode]
                reason = "boot_mode_" + ",".join(modes)
            self.interproc.preseed_must_reachable(callee_ea, reason)

        self.results = []
        self._decompile_cache = {}
        self.step_timings = {
            "find_setters_seconds": 0.0,
            "step1_constant_seconds": 0.0,
            "step2_postdom_seconds": 0.0,
            "step3_reachability_seconds": 0.0,
        }

    def _decompile(self, func):
        if func.start_ea not in self._decompile_cache:
            try:
                cfunc = hr.decompile(func)
                self._decompile_cache[func.start_ea] = cfunc
            except Exception:
                self._decompile_cache[func.start_ea] = None
        return self._decompile_cache[func.start_ea]

    def run(self) -> list:
        log("=" * 60)
        log("Volatile-attribute pruning - start")
        log("=" * 60)

        if not hr.init_hexrays_plugin():
            log("Hex-Rays decompiler is not available!", "ERROR")
            self._save_step_timings()
            return self.results

        log(f"Config setter functions: {len(SETTER_APIS)} (Excel merged with builtins)")
        timing_start = time.perf_counter()
        call_sites = self._find_setter_calls()
        self.step_timings["find_setters_seconds"] += time.perf_counter() - timing_start
        log(f"Found {len(call_sites)} setter call sites")

        if not call_sites:
            log("No setter API calls found; analysis done")
            self._save_step_timings()
            return self.results

        for idx, (site_ea, api_name, caller_ea) in enumerate(call_sites):
            progress = f"[{idx + 1}/{len(call_sites)}]"
            func_name = ida_funcs.get_func_name(caller_ea) or f"{caller_ea:#x}"
            log(f"{progress} analyze {api_name}() @ {site_ea:#x} in {func_name}")
            self._analyze_one(site_ea, api_name, caller_ea)

        if not self.skip_step2:
            timing_start = time.perf_counter()
            self._run_step2_key_coverage()
            self.step_timings["step2_postdom_seconds"] += time.perf_counter() - timing_start

        self._run_step3()
        self._add_language_table_summaries()
        self._confirm_volatile()

        confirmed = [r for r in self.results if r["confirmed_volatile"]]
        log("=" * 60)
        log(f"Done: {len(confirmed)}/{len(self.results)} confirmed volatile attributes")
        log("=" * 60)

        self.interproc.print_stats()
        self._save_step_timings()

        return self.results

    def _save_step_timings(self):
        output_dir = os.environ.get("CONFIGGHOST_OUTPUT_DIR")
        if not output_dir:
            return
        path = os.path.join(output_dir, "ilca_step_timings.json")
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(
                {
                    "schema_version": "1.0",
                    "boot_mode": self.boot_mode,
                    "boot_specialize": self.boot_specialize,
                    **{
                        key: round(value, 9)
                        for key, value in self.step_timings.items()
                    },
                },
                handle,
                indent=2,
                ensure_ascii=False,
            )

    def get_volatile_keys(self) -> set:
        return {
            r["key"] for r in self.results
            if r["confirmed_volatile"] and r["key"] != "unknown"
        }

    def _find_setter_calls(self) -> list:
        sites = []
        for api_name in SETTER_APIS:
            api_ea = idc.get_name_ea_simple(api_name)
            if api_ea == idaapi.BADADDR:
                continue
            log(f"  found API: {api_name} @ {api_ea:#x}")
            for xref in idautils.XrefsTo(api_ea):
                if not xref.iscode:
                    continue
                call_site = xref.frm
                caller_func = ida_funcs.get_func(call_site)
                if caller_func:
                    sites.append((call_site, api_name, caller_func.start_ea))
        return sites

    def _analyze_one(self, site_ea: int, api_name: str, caller_ea: int):
        caller_func = ida_funcs.get_func(caller_ea)
        cfunc = self._decompile(caller_func)

        if not cfunc:
            func_name = ida_funcs.get_func_name(caller_ea) or f"{caller_ea:#x}"
            log(f"    decompile failed: {func_name}", "WARN")
            return

        analyzer = ConstantValueAnalyzer(cfunc)
        call_expr = analyzer.find_call_at(site_ea)

        if not call_expr:
            log(f"    call not found in AST @ {site_ea:#x}", "WARN")
            return

        setter_cfg = SETTER_MAP.get(api_name)
        key_param = setter_cfg.key_param if setter_cfg else 1
        value_param = setter_cfg.value_param if setter_cfg else 2
        key_constant = setter_cfg.key_constant if setter_cfg else ""
        required_args = max(key_param if key_param > 0 else 0, value_param)

        if len(call_expr.a) < required_args:
            log(f"    not enough args (need at least {required_args}, got {len(call_expr.a)})", "WARN")
            return

        value_expr = call_expr.a[value_param - 1]

        timing_start = time.perf_counter()
        if key_constant:
            key_const, key_val, key_type = True, key_constant, "confirmed_constant_key"
        else:
            key_expr = call_expr.a[key_param - 1]
            key_const, key_val, key_type = analyzer.is_constant_arg(key_expr)

        if key_type == "numeric_constant" and key_val is not None:
            try:
                enum_name = resolve_enum_name(int(key_val))
                key_val = enum_name if enum_name else f"#{key_val}"
            except (ValueError, TypeError):
                pass

        written_key = key_val if key_const and isinstance(key_val, str) else None
        val_const, val_val, val_type = analyzer.is_constant_arg(
            value_expr, written_key=written_key,
        )
        self.step_timings["step1_constant_seconds"] += time.perf_counter() - timing_start
        step1 = val_const or val_type == "dynamic_variable"
        log(f"    Step 1 (overwrite): {'pass' if step1 else 'fail'} "
            f"[key_arg={key_param}, value_arg={value_param}, "
            f"key={key_val}, val={val_val}, type={val_type}]")

        self.results.append({
            "key": "unknown" if key_val is None else key_val,
            "value": "unknown" if val_val is None else val_val,
            "api": api_name,
            "address": hex(site_ea),
            "caller_ea": caller_ea,
            "function": ida_funcs.get_func_name(caller_ea) or f"{caller_ea:#x}",
            "step1_passed": step1,
            "step1_detail": val_type,
            "step2_passed": True if self.skip_step2 else "pending",
            "step2_detail": "skipped" if self.skip_step2 else "pending",
            "step3_passed": False,
            "step3_detail": "pending",
            "confirmed_volatile": False,
        })

    def _run_step2_key_coverage(self):
        from collections import defaultdict

        log("=" * 50)
        log("Step 2: L1 intra-procedural post-dominance aggregated by key")
        log("=" * 50)

        groups = defaultdict(list)
        for idx, r in enumerate(self.results):
            if include_in_step2(r):
                group_key = (r["caller_ea"], r["key"])
                groups[group_key].append(idx)

        pdom_cache = {}

        for (caller_ea, key), indices in groups.items():
            if apply_startup_key_shortcut(
                self.results[indices[0]], startup=self.startup_analysis
            ):
                detail = self.results[indices[0]]["step2_detail"]
                func_name = ida_funcs.get_func_name(caller_ea) or f"{caller_ea:#x}"
                log(f"  [{func_name}] key=\"{key}\": "
                    f"{len(indices)} calls, pass ({detail})")
                for idx in indices:
                    self.results[idx]["step2_passed"] = True
                    self.results[idx]["step2_detail"] = detail
                    self.results[idx]["step3_passed"] = True
                    self.results[idx]["step3_detail"] = detail
                continue

            func = ida_funcs.get_func(caller_ea)
            if not func:
                for idx in indices:
                    self.results[idx]["step2_passed"] = False
                    self.results[idx]["step2_detail"] = "no_function"
                continue

            if caller_ea not in pdom_cache:
                pdom_cache[caller_ea] = PostDominanceTree(func)
            pdom = pdom_cache[caller_ea]

            if not pdom.is_valid:
                for idx in indices:
                    self.results[idx]["step2_passed"] = False
                    self.results[idx]["step2_detail"] = "invalid_cfg"
                continue

            block_ids = []
            for idx in indices:
                addr = int(self.results[idx]["address"], 16)
                bid = pdom.get_block_id_for_ea(addr)
                if bid is not None:
                    block_ids.append(bid)

            unique_blocks = list(set(block_ids))

            single_postdom = any(
                pdom.does_postdominate_entry(int(self.results[idx]["address"], 16))
                for idx in indices
            )

            all_paths_covered = pdom.do_blocks_cover_all_paths(unique_blocks)

            func_name = ida_funcs.get_func_name(caller_ea) or f"{caller_ea:#x}"

            if step2_value_rejected(self.results, caller_ea, key):
                detail = "step1_failed"
                passed = False
            elif single_postdom:
                detail = "single_call_postdom"
                passed = True
            elif all_paths_covered:
                detail = f"key_coverage({len(unique_blocks)}_blocks)"
                passed = True
            else:
                detail = f"partial_coverage({len(unique_blocks)}_of_paths)"
                passed = False

            log(f"  [{func_name}] key=\"{key}\": "
                f"{len(indices)} calls, {len(unique_blocks)} distinct blocks, "
                f"{'pass' if passed else 'fail'} ({detail})")

            for idx in indices:
                self.results[idx]["step2_passed"] = passed
                self.results[idx]["step2_detail"] = detail

        for idx, r in enumerate(self.results):
            if r.get("step2_detail") == "pending":
                if r["key"] == "unknown" and r["step1_passed"]:
                    func = ida_funcs.get_func(r["caller_ea"])
                    if func:
                        if func.start_ea not in pdom_cache:
                            pdom_cache[func.start_ea] = PostDominanceTree(func)
                        pdom = pdom_cache[func.start_ea]
                        addr = int(r["address"], 16)
                        passed = pdom.does_postdominate_entry(addr)
                        r["step2_passed"] = passed
                        r["step2_detail"] = "single_postdom" if passed else "conditional"
                    else:
                        r["step2_passed"] = False
                        r["step2_detail"] = "no_function"
                else:
                    r["step2_passed"] = False
                    r["step2_detail"] = "step1_failed"

    def _run_step3(self):
        for record in self.results:
            if apply_startup_key_shortcut(record, startup=self.startup_analysis):
                self._log_step3(record)
                continue
            skip = step3_skip_reason(record)
            if skip:
                record["step3_passed"] = False
                record["step3_detail"] = skip
                self._log_step3(record)
                continue
            timing_start = time.perf_counter()
            reachable, reason = self.interproc.is_must_reachable(record["caller_ea"])
            self.step_timings["step3_reachability_seconds"] += (
                time.perf_counter() - timing_start
            )
            record["step3_passed"] = reachable
            record["step3_detail"] = reason
            self._log_step3(record)

    def _log_step3(self, record: dict):
        log(
            f"    Step 3 (L2 must-reach): "
            f"{'pass' if record['step3_passed'] else 'fail'} "
            f"[{record['step3_detail']}] "
            f"{record['function']} @ {record['address']}"
        )

    def _add_language_table_summaries(self):
        from .lang_table import find_language_table_summaries

        records = find_language_table_summaries(self.interproc, self._decompile)
        self.results.extend(records)

    def _confirm_volatile(self):
        for record in self.results:
            record["confirmed_volatile"] = is_confirmed_volatile(record)
            if record["confirmed_volatile"]:
                log(
                    f"  >>> confirmed: {record['key']} = {record['value']} "
                    f"in {record['function']}"
                )
