"""Exploitable LCA Analyzer Stage 2 (SGEC): summarizes helper propagation across inter-procedural function calls."""

import ida_hexrays as hr
import ida_funcs
import ida_name
import idautils

from .config import (SINK_NAMES, SOURCE_NAMES, PROPAGATION_FUNCTIONS,
                    BOUNDED_COPY_FUNCTIONS)
from .utils import get_call_target_name, log


def build_propagation_wrappers() -> dict:
    raw = {}
    for func_ea in idautils.Functions():
        func = ida_funcs.get_func(func_ea)
        if not func:
            continue
        if func.flags & (ida_funcs.FUNC_LIB | ida_funcs.FUNC_THUNK):
            continue
        func_name = ida_name.get_name(func_ea)
        if not func_name or func_name in SINK_NAMES or func_name in SOURCE_NAMES:
            continue
        if func.end_ea - func.start_ea < 8:
            continue
        try:
            cfunc = hr.decompile(func_ea)
            if not cfunc:
                continue
        except Exception:
            continue

        callees = _scan_propagation_calls(cfunc)
        if callees:
            raw[func_name] = callees

    wrappers = {}
    for _ in range(6):
        changed = False
        for name, callees in raw.items():
            if name in wrappers:
                continue
            for callee in callees:
                if callee in PROPAGATION_FUNCTIONS:
                    bounded = callee in BOUNDED_COPY_FUNCTIONS
                elif callee in wrappers:
                    bounded = wrappers[callee]
                else:
                    continue
                wrappers[name] = bounded
                changed = True
                break
        if not changed:
            break

    log(f"Propagation wrappers: {len(wrappers)} vendor string/memory-copy functions")
    for name, bounded in wrappers.items():
        log(f"  PropWrapper({name}{', bounded' if bounded else ''})")

    return wrappers


def _scan_propagation_calls(cfunc) -> list:
    lvars = cfunc.get_lvars()
    arg_lvars = [i for i, lv in enumerate(lvars) if lv.is_arg_var]
    if not arg_lvars:
        return []
    visitor = _PropWrapperScan(arg_lvars[0], set(arg_lvars))
    visitor.apply_to(cfunc.body, None)
    return visitor.callees


class _PropWrapperScan(hr.ctree_visitor_t):

    def __init__(self, param0_idx: int, arg_idx_set: set):
        super().__init__(hr.CV_FAST)
        self.param0 = param0_idx
        self.args = arg_idx_set
        self.callees = []

    def visit_expr(self, expr):
        if expr.op == hr.cot_call:
            fn = get_call_target_name(expr.x)
            a = expr.a
            if fn and a and len(a) >= 2:
                if _refs_lvar(a[0], {self.param0}) and any(
                    _refs_lvar(a[i], self.args) for i in range(1, len(a))
                ):
                    self.callees.append(fn)
        return 0


def _refs_lvar(expr, want: set) -> bool:
    if expr is None:
        return False
    if expr.op == hr.cot_var:
        return expr.v.idx in want
    if expr.op == hr.cot_call:
        return False
    for sub in (getattr(expr, "x", None), getattr(expr, "y", None),
                getattr(expr, "z", None)):
        if sub is not None and _refs_lvar(sub, want):
            return True
    return False
