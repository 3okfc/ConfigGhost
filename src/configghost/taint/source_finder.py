"""Exploitable LCA Analyzer Stage 2 (SGEC): locates read-side CAF call sites and seeds taint for surviving attributes P."""

import ida_hexrays as hr
import idaapi

from .config import SOURCE_NAMES, SOURCE_MAP, BOUNDED_SOURCE_MAP, INTEGER_SOURCE_FUNCTIONS
from .utils import get_call_target_name, extract_key_or_ids, extract_var, get_var_name
from .datatypes import TaintVar, PathStep


def find_sources(cfunc) -> list:
    """Locate read-side CAF calls and seed taint sources for candidate surviving attributes."""
    visitor = _SourceVisitor(cfunc)
    visitor.apply_to(cfunc.body, None)
    sources = visitor.results

    if sources:
        _scan_retval_checks(cfunc, sources)

    return sources


class _SourceVisitor(hr.ctree_visitor_t):

    def __init__(self, cfunc):
        super().__init__(hr.CV_FAST)
        self.cfunc = cfunc
        self.results = []

    def visit_expr(self, expr):
        if expr.op == hr.cot_asg and expr.x.op == hr.cot_var:
            call = _unwrap_to_call(expr.y)
            if call:
                fn = get_call_target_name(call.x)
                if fn and fn in SOURCE_NAMES:
                    cfg = SOURCE_MAP[fn]
                    if cfg.returns_value:
                        var_idx = expr.x.v.idx
                        self._add(var_idx, fn, call, expr.ea)

        if expr.op == hr.cot_call:
            fn = get_call_target_name(expr.x)
            if fn and fn in SOURCE_NAMES:
                cfg = SOURCE_MAP[fn]
                if not cfg.returns_value and cfg.tainted_param > 0:
                    param_0idx = cfg.tainted_param - 1
                    if param_0idx < len(expr.a):
                        var_idx = extract_var(expr.a[param_0idx])
                        if var_idx is not None:
                            self._add(var_idx, fn, expr, expr.ea)

        return 0

    def _add(self, var_idx, func_name, call_expr, addr):
        if addr == idaapi.BADADDR:
            addr = self.cfunc.entry_ea
        cfg = SOURCE_MAP.get(func_name)
        keys = _extract_keys(func_name, call_expr, self.cfunc)
        if cfg and cfg.buf_fill:
            key = ""
        else:
            key = keys[0] if keys else None
        name = get_var_name(self.cfunc, var_idx)

        tv = TaintVar(
            var_idx=var_idx,
            var_name=name,
            source_addr=addr,
            source_key=key,
            source_func=func_name,
        )
        for extra_key in keys[1:]:
            tv.all_sources.add((extra_key, func_name, addr))
        if func_name in INTEGER_SOURCE_FUNCTIONS:
            tv.is_integer = True
        if cfg and cfg.buf_fill:
            tv.source_has_length = _call_has_length(
                call_expr, cfg.tainted_param - 1, self.cfunc
            )
            if tv.source_has_length:
                tv.source_bounded = True
                tv.source_bound_func = func_name
        bounded_cfg = BOUNDED_SOURCE_MAP.get(func_name)
        if bounded_cfg:
            bound_0idx = bounded_cfg.bound_param - 1
            if 0 <= bound_0idx < len(call_expr.a):
                bound_len = _extract_numeric_const(call_expr.a[bound_0idx])
                if bound_len is not None and bound_len > 0:
                    tv.source_bounded = True
                    tv.source_bound_len = bound_len
                    tv.source_bound_func = func_name
        if cfg and cfg.buf_fill:
            key_desc = ""
        else:
            key_desc = "/".join(keys) if keys else "?"
        tv.path.append(PathStep(
            addr, "Source",
            f'{func_name}("{key_desc}")',
            name,
        ))
        self.results.append(tv)


def _scan_retval_checks(cfunc, sources: list):
    buf_taints = {}
    for tv in sources:
        if tv.source_func in SOURCE_MAP and not SOURCE_MAP[tv.source_func].returns_value:
            buf_taints[tv.var_idx] = tv

    if not buf_taints:
        return

    scanner = _RetvalCheckScanner(cfunc, buf_taints)
    scanner.apply_to(cfunc.body, None)


class _AddrCollector(hr.ctree_visitor_t):

    def __init__(self):
        super().__init__(hr.CV_FAST)
        self.addrs = set()

    def visit_expr(self, expr):
        if expr.ea != idaapi.BADADDR:
            self.addrs.add(expr.ea)
        return 0

    def visit_insn(self, insn):
        if insn.ea != idaapi.BADADDR:
            self.addrs.add(insn.ea)
        return 0


def _collect_block_addrs(node) -> set:
    collector = _AddrCollector()
    collector.apply_to(node, None)
    return collector.addrs


class _RetvalCheckScanner(hr.ctree_visitor_t):

    def __init__(self, cfunc, buf_taints: dict):
        super().__init__(hr.CV_FAST)
        self.cfunc = cfunc
        self.buf_taints = buf_taints

    def visit_insn(self, insn):
        if insn.op != hr.cit_if:
            return 0

        cif = insn.cif
        is_negated, call_expr = self._extract_bufferfill_call(cif.expr)
        if call_expr is None:
            return 0

        fn = get_call_target_name(call_expr.x)
        cfg = SOURCE_MAP.get(fn)
        if cfg is None or cfg.returns_value:
            return 0

        param_0idx = cfg.tainted_param - 1
        if param_0idx >= len(call_expr.a):
            return 0

        var_idx = extract_var(call_expr.a[param_0idx])
        if var_idx is None or var_idx not in self.buf_taints:
            return 0

        tv = self.buf_taints[var_idx]
        tv.retval_checked = True

        if not is_negated:
            tv.retval_positive_cond = True
            if cif.ithen is not None:
                tv.taint_scope_addrs = _collect_block_addrs(cif.ithen)

        return 0

    def _extract_bufferfill_call(self, cond):
        if cond.op == hr.cot_cast:
            return self._extract_bufferfill_call(cond.x)

        if cond.op == hr.cot_lnot:
            inner_neg, call = self._extract_bufferfill_call(cond.x)
            return (not inner_neg, call) if call is not None else (False, None)

        if cond.op == hr.cot_call:
            fn = get_call_target_name(cond.x)
            if fn and fn in SOURCE_NAMES and not SOURCE_MAP[fn].returns_value:
                return (False, cond)

        return (False, None)


def _unwrap_to_call(expr):
    if expr.op == hr.cot_call:
        return expr
    if expr.op == hr.cot_cast:
        return _unwrap_to_call(expr.x)
    return None


def _extract_keys(func_name, call_expr, cfunc=None):
    args = call_expr.a
    bounded_cfg = BOUNDED_SOURCE_MAP.get(func_name)
    cfg = SOURCE_MAP.get(func_name)
    if cfg and getattr(cfg, "buf_fill", False):
        return []
    if cfg and getattr(cfg, "key_constant", ""):
        return [cfg.key_constant]
    key_param = bounded_cfg.key_param if bounded_cfg else (cfg.key_param if cfg else 1)
    if not key_param or key_param < 1:
        return []
    key_0idx = key_param - 1
    if key_0idx < 0 or key_0idx >= len(args):
        return []
    usage_ea = call_expr.ea if call_expr.ea != idaapi.BADADDR else None
    return extract_key_or_ids(args[key_0idx], cfunc, usage_ea)


def _call_has_length(call_expr, buffer_0idx: int, cfunc) -> bool:
    for index, arg in enumerate(call_expr.a):
        if index == buffer_0idx:
            continue
        if _argument_is_length(arg, cfunc):
            return True
    return False


def _argument_is_length(expr, cfunc) -> bool:
    if expr is None:
        return False
    while expr.op == hr.cot_cast:
        expr = expr.x
    if hasattr(hr, "cot_sizeof") and expr.op == hr.cot_sizeof:
        return True
    if expr.op == hr.cot_num:
        return True
    if expr.op == hr.cot_var:
        return _lvar_is_integer(cfunc, expr.v.idx)
    return False


def _lvar_is_integer(cfunc, var_idx: int) -> bool:
    if var_idx < 0:
        return False
    lvars = cfunc.get_lvars()
    if var_idx >= len(lvars):
        return False
    try:
        tif = lvars[var_idx].type()
        if not tif or tif.is_ptr() or tif.is_array():
            return False
        return bool(tif.is_integral())
    except Exception:
        return False


def _extract_numeric_const(expr) -> int:
    if expr is None:
        return None
    while expr.op == hr.cot_cast:
        expr = expr.x
    if expr.op == hr.cot_num:
        return expr.n._value
    return None
