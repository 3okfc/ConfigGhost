"""Hex-Rays expression, variable, and buffer-size helpers for SGEC."""

import ida_hexrays as hr
import ida_name
import ida_segment
import ida_typeinf
import idaapi
import idc

from .names import normalize_imported_name


def log(msg: str, level: str = "INFO"):
    print(f"[ConfigGhost][{level}] {msg}")


def get_func_name(ea: int) -> str:
    name = ida_name.get_name(ea)
    return name if name else f"sub_{ea:X}"


def get_call_target_name(expr) -> str:
    if expr is None:
        return None
    if expr.op == hr.cot_obj:
        return normalize_imported_name(ida_name.get_name(expr.obj_ea) or None)
    if expr.op == hr.cot_cast:
        return get_call_target_name(expr.x)
    return None


def resolve_enum_name(value: int) -> str:
    tif = ida_typeinf.tinfo_t()
    edm = ida_typeinf.edm_t()
    for ordinal in range(1, ida_typeinf.get_ordinal_limit()):
        if not tif.get_numbered_type(None, ordinal):
            continue
        if not tif.is_enum():
            continue
        if tif.find_edm(edm, value) != -1:
            if edm.name:
                return edm.name
    return None


def extract_key_or_id(expr) -> str:
    s = extract_string(expr)
    if s is not None:
        return s
    if expr is None:
        return None
    num_expr = expr
    while num_expr.op == hr.cot_cast:
        num_expr = num_expr.x
    if num_expr.op == hr.cot_num:
        val = num_expr.n._value
        enum_name = resolve_enum_name(val)
        return enum_name if enum_name else f"#{val}"
    return None


def resolve_var_string_literals(cfunc, var_idx: int, usage_ea: int = None) -> list:
    if usage_ea is None or usage_ea == idaapi.BADADDR:
        return list(_scan_whole_function(cfunc, var_idx))

    evaluator = _ReachingLiteralsEvaluator(var_idx, usage_ea)
    try:
        evaluator.eval_insn(cfunc.body, tuple())
    except _ReachingLiteralsFound as found:
        return list(found.values)

    return list(_scan_whole_function(cfunc, var_idx))


def _scan_whole_function(cfunc, var_idx: int) -> list:
    collector = _VarLiteralAssignCollector(var_idx)
    collector.apply_to(cfunc.body, None)
    return collector.values


class _ReachingLiteralsFound(Exception):

    def __init__(self, values):
        super().__init__()
        self.values = values


def _union(a: tuple, b: tuple) -> tuple:
    if not b:
        return a
    if not a:
        return b
    seen = set(a)
    merged = list(a)
    for v in b:
        if v not in seen:
            seen.add(v)
            merged.append(v)
    return tuple(merged)


class _EaContainmentChecker(hr.ctree_visitor_t):

    def __init__(self, target_ea: int):
        super().__init__(hr.CV_FAST)
        self.target_ea = target_ea
        self.found = False

    def visit_expr(self, expr):
        if expr.ea == self.target_ea:
            self.found = True
            return 1
        return 0

    def visit_insn(self, insn):
        if insn.ea == self.target_ea:
            self.found = True
            return 1
        return 0


def _contains_ea(node, target_ea) -> bool:
    if node is None or target_ea is None or target_ea == idaapi.BADADDR:
        return False
    checker = _EaContainmentChecker(target_ea)
    checker.apply_to(node, None)
    return checker.found


class _ReachingLiteralsEvaluator:

    def __init__(self, var_idx: int, usage_ea: int):
        self.var_idx = var_idx
        self.usage_ea = usage_ea

    def eval_insn(self, insn, active: tuple) -> tuple:
        if insn is None:
            return active

        op = insn.op
        if op == hr.cit_block:
            for stmt in insn.cblock:
                active = self.eval_insn(stmt, active)
            return active
        if op == hr.cit_expr:
            return self._eval_expr_stmt(insn.cexpr, active)
        if op == hr.cit_if:
            return self._eval_if(insn.cif, active)
        if op == hr.cit_while:
            self._check_usage(insn.cwhile.expr, active)
            return self._eval_loop(insn.cwhile.body, active)
        if op == hr.cit_do:
            self._check_usage(insn.cdo.expr, active)
            return self._eval_loop(insn.cdo.body, active)
        if op == hr.cit_for:
            cfor = insn.cfor
            self._check_usage(cfor.expr, active)
            return self._eval_loop(cfor.body, active)

        return self._fallback_union(insn, active)

    def _eval_expr_stmt(self, cexpr, active: tuple) -> tuple:
        self._check_usage(cexpr, active)
        if (cexpr.op == hr.cot_asg and cexpr.x.op == hr.cot_var
                and cexpr.x.v.idx == self.var_idx):
            return self._literals_of(cexpr.y)
        return active

    def _literals_of(self, expr) -> tuple:
        if expr is None:
            return tuple()
        if expr.op == hr.cot_cast:
            return self._literals_of(expr.x)
        if expr.op == hr.cot_tern:
            return _union(self._literals_of(expr.y), self._literals_of(expr.z))
        s = extract_string(expr)
        if s is not None:
            return (s,)
        return tuple()

    def _eval_if(self, cif, active: tuple) -> tuple:
        self._check_usage(cif.expr, active)
        then_active = self.eval_insn(cif.ithen, active) if cif.ithen else active
        else_active = self.eval_insn(cif.ielse, active) if cif.ielse else active
        return _union(then_active, else_active)

    def _eval_loop(self, body, active: tuple) -> tuple:
        if body is None:
            return active
        once = self.eval_insn(body, active)
        return _union(active, once)

    def _fallback_union(self, insn, active: tuple) -> tuple:
        collector = _VarLiteralAssignCollector(self.var_idx)
        collector.apply_to(insn, None)
        merged = _union(active, tuple(collector.values))
        if _contains_ea(insn, self.usage_ea):
            raise _ReachingLiteralsFound(merged)
        return merged

    def _check_usage(self, node, active: tuple):
        if node is not None and _contains_ea(node, self.usage_ea):
            raise _ReachingLiteralsFound(active)


class _VarLiteralAssignCollector(hr.ctree_visitor_t):

    def __init__(self, var_idx: int):
        super().__init__(hr.CV_FAST)
        self.var_idx = var_idx
        self.values = []
        self._seen = set()

    def visit_expr(self, expr):
        if expr.op == hr.cot_asg and expr.x.op == hr.cot_var and expr.x.v.idx == self.var_idx:
            self._collect_from(expr.y)
        return 0

    def _collect_from(self, expr):
        if expr is None:
            return
        if expr.op == hr.cot_cast:
            self._collect_from(expr.x)
            return
        if expr.op == hr.cot_tern:
            self._collect_from(expr.y)
            self._collect_from(expr.z)
            return
        s = extract_string(expr)
        if s is not None and s not in self._seen:
            self._seen.add(s)
            self.values.append(s)


def extract_key_or_ids(expr, cfunc=None, usage_ea: int = None) -> list:
    direct = extract_key_or_id(expr)
    if direct is not None:
        return [direct]
    if cfunc is not None:
        var_idx = extract_var(expr)
        if var_idx is not None:
            literals = resolve_var_string_literals(cfunc, var_idx, usage_ea)
            if literals:
                return literals
            formatted = resolve_sprintf_format_keys(cfunc, var_idx, usage_ea)
            if formatted:
                return formatted
    return []


def extract_string(expr) -> str:
    if expr is None:
        return None
    if expr.op == hr.cot_str:
        return expr.string
    if expr.op == hr.cot_obj:
        ea = expr.obj_ea
        s = idc.get_strlit_contents(ea, -1, idc.STRTYPE_C)
        if s:
            return s.decode("utf-8", errors="replace") if isinstance(s, bytes) else s
        seg = ida_segment.getseg(ea)
        if seg and (seg.perm & ida_segment.SEGPERM_WRITE) == 0:
            first = idc.get_wide_byte(ea)
            if 0x20 <= first < 0x7F:
                chars = []
                for i in range(256):
                    b = idc.get_wide_byte(ea + i)
                    if b == 0:
                        break
                    if b < 0x20 or b >= 0x7F:
                        return None
                    chars.append(b)
                if chars:
                    return bytes(chars).decode("utf-8", errors="replace")
        return None
    if expr.op == hr.cot_cast:
        return extract_string(expr.x)
    if expr.op == hr.cot_ref:
        return extract_string(expr.x)
    return None


def global_var_idx(ea: int) -> int:
    return -abs(int(ea)) or -1


def extract_var(expr):
    if expr is None:
        return None
    if expr.op == hr.cot_var:
        return expr.v.idx
    if expr.op == hr.cot_obj:
        return global_var_idx(expr.obj_ea)
    if expr.op in (hr.cot_cast, hr.cot_ref):
        return extract_var(expr.x)
    if hasattr(hr, "cot_idx") and expr.op == hr.cot_idx:
        return extract_var(expr.x)
    if hasattr(hr, "cot_ptr") and expr.op == hr.cot_ptr:
        return extract_var(expr.x)
    if hasattr(hr, "cot_memptr") and expr.op == hr.cot_memptr:
        return extract_var(expr.x)
    if hasattr(hr, "cot_memref") and expr.op == hr.cot_memref:
        return extract_var(expr.x)
    return None


def get_var_name(cfunc, var_idx: int) -> str:
    if var_idx < 0:
        ea = abs(var_idx)
        return ida_name.get_name(ea) or f"global_{ea:X}"
    lvars = cfunc.get_lvars()
    if var_idx < len(lvars):
        name = lvars[var_idx].name
        return name if name else f"v{var_idx}"
    return f"v{var_idx}"


def get_var_buffer_size(cfunc, var_idx: int) -> int:
    if var_idx < 0:
        return 0
    lvars = cfunc.get_lvars()
    if var_idx >= len(lvars):
        return 0
    lvar = lvars[var_idx]
    try:
        tif = lvar.type()
        if tif and tif.is_array():
            return tif.get_array_nelems() * tif.get_array_element().get_size()
        if tif:
            size = tif.get_size()
            if size and size > 0:
                return int(size)
    except Exception:
        pass
    width = getattr(lvar, "width", 0) or 0
    return int(width) if width > 0 else 0


def is_stack_lvar(cfunc, var_idx: int) -> bool:
    if var_idx < 0:
        return False
    lvars = cfunc.get_lvars()
    if var_idx >= len(lvars):
        return False
    lvar = lvars[var_idx]
    if lvar.is_arg_var:
        return False
    return bool(lvar.is_stk_var()) if hasattr(lvar, "is_stk_var") else True


def is_stack_array(cfunc, var_idx: int) -> bool:
    if not is_stack_lvar(cfunc, var_idx):
        return False
    lvar = cfunc.get_lvars()[var_idx]
    try:
        tif = lvar.type()
        return bool(tif and tif.is_array())
    except Exception:
        return False


_FORMAT_KEY_FUNCS = {
    "sprintf": 1,
    "snprintf": 2,
    "snprintf_s": 2,
    "sprintf_s": 2,
}


def resolve_sprintf_format_keys(cfunc, var_idx: int, usage_ea: int = None) -> list:
    from .overflow_rules import looks_like_config_key_format

    collector = _SprintfDestFormatCollector(var_idx, usage_ea)
    collector.apply_to(cfunc.body, None)
    return [fmt for fmt in collector.values if looks_like_config_key_format(fmt)]


class _SprintfDestFormatCollector(hr.ctree_visitor_t):

    def __init__(self, var_idx: int, usage_ea: int = None):
        super().__init__(hr.CV_FAST)
        self.var_idx = var_idx
        self.usage_ea = usage_ea
        self.values = []
        self._seen = set()

    def visit_expr(self, expr):
        if expr.op != hr.cot_call:
            return 0
        fn = get_call_target_name(expr.x)
        fmt_idx = _FORMAT_KEY_FUNCS.get(fn)
        if fmt_idx is None:
            return 0
        args = expr.a
        if len(args) <= fmt_idx:
            return 0
        if extract_var(args[0]) != self.var_idx:
            return 0
        ea = expr.ea
        if (
            self.usage_ea is not None
            and self.usage_ea != idaapi.BADADDR
            and ea != idaapi.BADADDR
            and ea >= self.usage_ea
        ):
            return 0
        fmt = extract_string(args[fmt_idx])
        if fmt and fmt not in self._seen:
            self._seen.add(fmt)
            self.values.append(fmt)
        return 0
