"""Exploitable LCA Analyzer Stage 2 (SGEC): path-insensitive intra-procedural taint propagation over Hex-Rays def-use chains."""

import ida_hexrays as hr
import idaapi

from .config import PROPAGATION_FUNCTIONS, BOUNDED_COPY_FUNCTIONS, INTEGER_CONVERSION_FUNCTIONS, SANITIZER_FUNCTIONS
from .overflow_rules import sprintf_tainted_args_are_integer
from .utils import get_call_target_name, extract_string, extract_var, get_var_name, global_var_idx
from .datatypes import TaintVar


def propagate(cfunc, initial_taints: list, max_rounds: int = 10,
              extra_propagation: dict = None) -> dict:
    """Path-insensitive intra-procedural taint propagation over Hex-Rays def-use chains."""
    taints = {}
    for tv in initial_taints:
        if tv.var_idx not in taints:
            taints[tv.var_idx] = tv
        else:
            existing = taints[tv.var_idx]
            existing.all_sources.update(tv.all_sources)

    for _ in range(max_rounds):
        visitor = _PropVisitor(cfunc, taints, extra_propagation)
        visitor.apply_to(cfunc.body, None)
        if not visitor.changed:
            break

    return taints


class _PropVisitor(hr.ctree_visitor_t):

    def __init__(self, cfunc, taints: dict, extra_propagation: dict = None):
        super().__init__(hr.CV_FAST)
        self.cfunc = cfunc
        self.taints = taints
        self.changed = False
        self.extra_prop = extra_propagation or {}

    def visit_expr(self, expr):
        if expr.op == hr.cot_asg:
            dst_idx = extract_var(expr.x)
            if dst_idx is not None:
                self._handle_assignment(dst_idx, expr.y, expr.ea)

        if expr.op == hr.cot_call:
            self._handle_call(expr)

        return 0

    def _handle_assignment(self, dst_idx, rhs, addr):
        if rhs.op == hr.cot_call:
            fn = get_call_target_name(rhs.x)
            if fn and fn in SANITIZER_FUNCTIONS:
                return
            if fn and fn in INTEGER_CONVERSION_FUNCTIONS:
                sources = _find_tainted(rhs, self.taints)
                if sources:
                    t = self._taint(dst_idx, sources[0], addr,
                                    f"Integer conversion ({fn}): {sources[0].var_name} -> ")
                    if t:
                        t.is_integer = True
                return

        sources = _find_tainted(rhs, self.taints)
        for src in sources:
            self._taint(dst_idx, src, addr,
                        f"Assignment: {src.var_name} -> ")

    def _handle_call(self, call_expr):
        fn = get_call_target_name(call_expr.x)
        if fn is None:
            return
        if fn in PROPAGATION_FUNCTIONS:
            is_bounded = fn in BOUNDED_COPY_FUNCTIONS
        elif fn in self.extra_prop:
            is_bounded = self.extra_prop[fn]
        else:
            return

        args = call_expr.a
        if len(args) < 2:
            return

        dst_idx = extract_var(args[0])
        if dst_idx is None:
            return

        addr = call_expr.ea if call_expr.ea != idaapi.BADADDR else 0

        tainted_vararg_indexes = []
        if fn == "sprintf" and len(args) > 2:
            for i in range(2, len(args)):
                if _find_tainted(args[i], self.taints):
                    tainted_vararg_indexes.append(i - 2)
            fmt = extract_string(args[1]) if len(args) > 1 else ""
            integer_only = sprintf_tainted_args_are_integer(fmt or "", tainted_vararg_indexes)
        else:
            integer_only = False

        for i in range(1, len(args)):
            sources = _find_tainted(args[i], self.taints)
            for src in sources:
                t = self._taint(dst_idx, src, addr,
                                f"Propagation via {fn}: {src.var_name} -> ")
                if t and is_bounded:
                    t.has_bounded_copy = True
                if t and integer_only:
                    t.is_integer = True

    def _taint(self, dst_idx, src: TaintVar, addr, desc_prefix) -> TaintVar:
        if addr == idaapi.BADADDR:
            addr = 0
        dst_name = get_var_name(self.cfunc, dst_idx)

        if dst_idx not in self.taints:
            t = src.clone_to(dst_idx, dst_name, addr, desc_prefix + dst_name)
            self.taints[dst_idx] = t
            self.changed = True
            return t
        else:
            existing = self.taints[dst_idx]
            before = len(existing.all_sources)
            existing.all_sources.update(src.all_sources)
            if len(existing.all_sources) > before:
                self.changed = True
            return existing


def _find_tainted(expr, taints: dict) -> list:
    result = []
    if expr.op == hr.cot_var:
        idx = expr.v.idx
        if idx in taints:
            result.append(taints[idx])
        return result
    if expr.op == hr.cot_obj:
        idx = global_var_idx(expr.obj_ea)
        if idx in taints:
            result.append(taints[idx])
        return result

    if expr.op == hr.cot_call:
        fn = get_call_target_name(expr.x)
        if fn and fn in SANITIZER_FUNCTIONS:
            return []

    if hasattr(expr, "x") and expr.x:
        result.extend(_find_tainted(expr.x, taints))
    if hasattr(expr, "y") and expr.y:
        result.extend(_find_tainted(expr.y, taints))
    if hasattr(expr, "z") and expr.z:
        result.extend(_find_tainted(expr.z, taints))
    if expr.op == hr.cot_call and hasattr(expr, "a"):
        for arg in expr.a:
            result.extend(_find_tainted(arg, taints))
    return result
