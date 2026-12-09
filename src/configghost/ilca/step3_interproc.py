"""Exploitable LCA Analyzer Stage 1 (BGPC): MustReachable propagation over the call graph from specialized boot roots (Eq. 6)."""

import ida_funcs
import ida_name
import idaapi
import idautils

from .config import ENTRY_POINT_NAMES, MAX_INTERPROC_DEPTH
from .step2_postdom import PostDominanceTree
from .utils import log


class InterproceduralAnalyzer:

    """Algorithm 2 MustReachable: propagates must-execution over resolved call sites that post-dominate caller entry (Eq. 6)."""
    def __init__(self, root_func_name: str = "main"):
        self.root_name = root_func_name

        self.root_ea = idaapi.BADADDR
        root_func = self._resolve_root()
        if root_func:
            self.root_ea = root_func.start_ea
            log(f"Root function: {self.root_name} @ {self.root_ea:#x}")
        else:
            log(f"Warning: root function '{root_func_name}' not found; trying alternates", "WARN")
            for alt in ENTRY_POINT_NAMES:
                ea = ida_name.get_name_ea(idaapi.BADADDR, alt)
                if ea != idaapi.BADADDR:
                    self.root_ea = ea
                    self.root_name = alt
                    log(f"Using alternate entry: {alt} @ {ea:#x}")
                    break

        self._pdom_cache = {}
        self._reach_cache = {}
        self._visiting = set()
        self._preseeded = {}

        self.stats = {
            "queries": 0,
            "cache_hits": 0,
            "pdom_computations": 0,
            "preseeded": 0,
        }

    def _resolve_root(self):
        ea = ida_name.get_name_ea(idaapi.BADADDR, self.root_name)
        if ea != idaapi.BADADDR:
            return ida_funcs.get_func(ea)
        return None

    def preseed_must_reachable(self, func_ea: int, reason: str = "preseeded"):
        func_name = ida_funcs.get_func_name(func_ea) or f"{func_ea:#x}"
        self._reach_cache[func_ea] = (True, reason)
        self._preseeded[func_ea] = reason
        self.stats["preseeded"] += 1
        log(f"  preseed must-reachable: {func_name} @ {func_ea:#x} ({reason})")

    def _get_postdom(self, func) -> PostDominanceTree:
        if func.start_ea not in self._pdom_cache:
            self._pdom_cache[func.start_ea] = PostDominanceTree(func)
            self.stats["pdom_computations"] += 1
        return self._pdom_cache[func.start_ea]

    def is_must_reachable(self, target_func_ea: int, depth: int = 0):
        self.stats["queries"] += 1

        if target_func_ea in self._reach_cache:
            self.stats["cache_hits"] += 1
            return self._reach_cache[target_func_ea]

        if depth > MAX_INTERPROC_DEPTH:
            return False, "depth_limit_exceeded"

        if target_func_ea in self._visiting:
            return False, "cycle_in_call_graph"

        func_name = ida_funcs.get_func_name(target_func_ea)

        if self.root_ea != idaapi.BADADDR and target_func_ea == self.root_ea:
            result = (True, "is_root_function")
            self._reach_cache[target_func_ea] = result
            return result

        if func_name in ENTRY_POINT_NAMES:
            result = (True, f"is_entry_point({func_name})")
            self._reach_cache[target_func_ea] = result
            return result

        self._visiting.add(target_func_ea)
        try:
            call_sites = list(idautils.CodeRefsTo(target_func_ea, 0))

            if not call_sites:
                result = (False, "no_callers_found")
                self._reach_cache[target_func_ea] = result
                return result

            for site_ea in call_sites:
                caller_func = ida_funcs.get_func(site_ea)
                if not caller_func:
                    continue

                pdom_tree = self._get_postdom(caller_func)
                if not pdom_tree.is_valid:
                    continue

                if not pdom_tree.does_postdominate_entry(site_ea):
                    continue

                caller_reachable, caller_reason = self.is_must_reachable(
                    caller_func.start_ea, depth + 1
                )

                if caller_reachable:
                    caller_name = (
                        ida_funcs.get_func_name(caller_func.start_ea)
                        or f"{caller_func.start_ea:#x}"
                    )
                    result = (True, f"via_{caller_name}")
                    self._reach_cache[target_func_ea] = result
                    return result

            result = (False, "no_unconditional_path_to_root")
            self._reach_cache[target_func_ea] = result
            return result

        finally:
            self._visiting.discard(target_func_ea)

    def get_reachability_chain(self, target_func_ea: int) -> list:
        chain = []
        current_ea = target_func_ea
        visited = set()

        while current_ea not in visited:
            visited.add(current_ea)
            func_name = ida_funcs.get_func_name(current_ea)
            cached = self._reach_cache.get(current_ea)

            if not cached or not cached[0]:
                break

            reason = cached[1]
            chain.append((func_name, current_ea, reason))

            if reason.startswith("is_"):
                break

            if reason.startswith("via_"):
                via_name = reason[4:]
                next_ea = ida_name.get_name_ea(idaapi.BADADDR, via_name)
                if next_ea == idaapi.BADADDR:
                    break
                current_ea = next_ea
            else:
                break

        return chain

    def print_stats(self):
        log("Must-reachability stats:")
        log(f"  queries: {self.stats['queries']}")
        log(f"  cache hits: {self.stats['cache_hits']}")
        log(f"  preseeded: {self.stats['preseeded']}")
        log(f"  postdom trees: {self.stats['pdom_computations']}")
        log(f"  cache entries: {len(self._reach_cache)}")
