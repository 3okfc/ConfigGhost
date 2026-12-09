"""Exploitable LCA Analyzer Stage 2 (SGEC): applies memory-corruption bounds checks and command-injection sanitization checks at sinks."""

import re

import ida_hexrays as hr
import ida_name
import idaapi

from .config import (
    SINK_NAMES, SINK_MAP, SOURCE_NAMES, SOURCE_MAP,
    VulnType, BOUNDED_COPY_FUNCTIONS, SANITIZER_FUNCTIONS,
    INTEGER_SOURCE_FUNCTIONS,
)
from .overflow_rules import (
    buf_fill_reports_overflow, integer_use_suppresses_unbounded_overflow,
    is_unbounded_source_self_overflow, nearest_sources_before,
    sprintf_builds_config_key, unbounded_sscanf_dest_indexes,
)
from .utils import (
    get_call_target_name, extract_string, extract_key_or_ids, extract_var,
    get_var_name, get_var_buffer_size, global_var_idx, is_stack_array,
    is_stack_lvar,
)
from .datatypes import TaintVar, PathStep, Vulnerability


def check_sinks(cfunc, taints: dict) -> list:
    """Evaluate memory-corruption bounds and command-injection sanitization at security-sensitive sinks."""
    guarded_vars = _scan_length_guards(cfunc, taints)

    visitor = _SinkVisitor(cfunc, taints, guarded_vars)
    visitor.apply_to(cfunc.body, None)
    visitor.vulns.extend(_check_unbounded_source_overflows(cfunc, taints))
    return visitor.vulns


class _SinkVisitor(hr.ctree_visitor_t):

    def __init__(self, cfunc, taints: dict, guarded_vars: set = None):
        super().__init__(hr.CV_FAST)
        self.cfunc = cfunc
        self.taints = taints
        self.guarded_vars = guarded_vars or set()
        self.vulns = []

    def visit_expr(self, expr):
        if expr.op != hr.cot_call:
            return 0

        fn = get_call_target_name(expr.x)
        if fn == "sscanf":
            self._check_sscanf(expr)
            return 0
        if fn is None or fn not in SINK_NAMES:
            return 0

        cfg = SINK_MAP[fn]
        addr = expr.ea if expr.ea != idaapi.BADADDR else self.cfunc.entry_ea

        for param_1based in cfg.vulnerable_params:
            param_0 = param_1based - 1
            if param_0 >= len(expr.a):
                continue

            arg_expr = expr.a[param_0]
            tainted_vars = _find_tainted_in_expr(arg_expr, self.taints, self.cfunc)

            for tv in tainted_vars:
                sources = list(tv.all_sources) if tv.all_sources else [
                    (tv.source_key, tv.source_func, tv.source_addr)
                ]
                for src_key, src_func, src_addr in nearest_sources_before(sources, addr):
                    self._report(cfg, addr, tv, expr, param_1based,
                                 src_key, src_func)

        return 0

    def _report(self, cfg, sink_addr, tv, call_expr, param_idx,
                src_key, src_func):
        func_name = get_func_name_safe(self.cfunc.entry_ea)
        vuln_type = cfg.vuln_type.value

        path = list(tv.path)
        path.append(PathStep(
            sink_addr, "Sink",
            f"{cfg.name}(arg{param_idx}={tv.var_name})",
            tv.var_name,
        ))

        fp = ""

        if not fp and (tv.is_integer or src_func in INTEGER_SOURCE_FUNCTIONS):
            fp = "Integer source/conversion: value is numeric, not injectable"

        if not fp and cfg.name == "sprintf":
            fp = _check_sprintf_integer_format(call_expr, tv, self.taints,
                                                self.cfunc)

        if not fp and cfg.name == "sprintf" and len(call_expr.a) >= 2:
            fmt = extract_string(call_expr.a[1])
            if sprintf_builds_config_key(fmt or ""):
                fp = f"sprintf is building a config key ({fmt}), not an overflow sink"

        if not fp and cfg.vuln_type == VulnType.STACK_BUFFER_OVERFLOW:
            if tv.has_bounded_copy:
                fp = "Bounded copy function in taint path (strncpy/snprintf)"
            else:
                for step in tv.path:
                    for bfn in BOUNDED_COPY_FUNCTIONS:
                        if bfn in step.description:
                            fp = f"Bounded copy via {bfn} in taint path"
                            break
                    if fp:
                        break

        if not fp and cfg.vuln_type == VulnType.STACK_BUFFER_OVERFLOW:
            if tv.source_bounded:
                if tv.source_bound_len is not None:
                    fp = (
                        f"Bounded source read: {tv.source_bound_func or tv.source_func} "
                        f"limits input to {tv.source_bound_len} bytes"
                    )
                else:
                    fp = (
                        f"Bounded source read: {tv.source_bound_func or tv.source_func} "
                        "has an explicit length argument"
                    )

        if not fp and tv.var_idx in self.guarded_vars:
            fp = "Length guard: strlen() check before sink prevents overflow"

        if not fp and cfg.vuln_type == VulnType.STACK_BUFFER_OVERFLOW:
            fp = _check_dst_is_arg(call_expr, self.cfunc)

        if not fp and cfg.vuln_type == VulnType.STACK_BUFFER_OVERFLOW:
            fp = _check_dst_not_stack(call_expr, self.cfunc)

        if not fp and cfg.name == "sprintf":
            fp = _check_sprintf_no_string_format(call_expr, self.cfunc)

        if not fp and tv.retval_positive_cond and tv.taint_scope_addrs is not None:
            fp = _check_conditional_scope(sink_addr, tv)

        self.vulns.append(Vulnerability(
            vuln_type=vuln_type,
            func_name=func_name,
            func_addr=self.cfunc.entry_ea,
            sink_addr=sink_addr,
            sink_func=cfg.name,
            source_key=src_key,
            source_func=src_func,
            path=path,
            fp_reason=fp,
        ))

    def _check_sscanf(self, call_expr):
        args = call_expr.a
        if len(args) < 3:
            return
        tainted = _find_tainted_in_expr(args[0], self.taints, self.cfunc)
        if not tainted:
            return
        fmt = extract_string(args[1])
        unbounded = unbounded_sscanf_dest_indexes(fmt or "")
        if not unbounded:
            return
        addr = call_expr.ea if call_expr.ea != idaapi.BADADDR else self.cfunc.entry_ea
        func_name = get_func_name_safe(self.cfunc.entry_ea)
        for dest_pos in unbounded:
            dest_arg_idx = dest_pos + 2
            if dest_arg_idx >= len(args):
                continue
            dest_idx = extract_var(args[dest_arg_idx])
            if dest_idx is None or not is_stack_lvar(self.cfunc, dest_idx):
                continue
            dest_size = get_var_buffer_size(self.cfunc, dest_idx)
            if dest_size <= 0:
                continue
            dest_name = get_var_name(self.cfunc, dest_idx)
            for tv in tainted:
                sources = list(tv.all_sources) if tv.all_sources else [
                    (tv.source_key, tv.source_func, tv.source_addr)
                ]
                chosen = nearest_sources_before(sources, addr)
                if not chosen:
                    continue
                src_key, src_func, _src_addr = chosen[0]
                path = list(tv.path)
                path.append(PathStep(
                    addr, "Sink",
                    f"sscanf(unbounded dest {dest_name}[{dest_size}])",
                    dest_name,
                ))
                fp = ""
                if src_func in INTEGER_SOURCE_FUNCTIONS or tv.is_integer:
                    fp = "Integer source/conversion: value is numeric, not injectable"
                self.vulns.append(Vulnerability(
                    vuln_type=VulnType.STACK_BUFFER_OVERFLOW.value,
                    func_name=func_name,
                    func_addr=self.cfunc.entry_ea,
                    sink_addr=addr,
                    sink_func="sscanf",
                    source_key=src_key,
                    source_func=src_func,
                    path=path,
                    fp_reason=fp,
                ))


def _find_tainted_in_expr(expr, taints: dict, cfunc) -> list:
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

    if expr.op == hr.cot_call:
        fn = get_call_target_name(expr.x)
        if fn and fn in SOURCE_NAMES and SOURCE_MAP[fn].returns_value:
            addr = expr.ea if expr.ea != idaapi.BADADDR else cfunc.entry_ea
            source_cfg = SOURCE_MAP[fn]
            key_0idx = source_cfg.key_param - 1
            keys = ([source_cfg.key_constant] if getattr(source_cfg, "key_constant", "")
                    else (extract_key_or_ids(expr.a[key_0idx], cfunc, addr)
                          if 0 <= key_0idx < len(expr.a) else []))
            key = keys[0] if keys else None
            synthetic = TaintVar(
                var_idx=-1,
                var_name=f"{fn}()",
                source_addr=addr,
                source_key=key,
                source_func=fn,
            )
            for extra_key in keys[1:]:
                synthetic.all_sources.add((extra_key, fn, addr))
            if fn in INTEGER_SOURCE_FUNCTIONS:
                synthetic.is_integer = True
            key_desc = "/".join(keys) if keys else "?"
            synthetic.path.append(PathStep(
                addr, "Source",
                f'{fn}("{key_desc}")',
                f"{fn}()",
            ))
            result.append(synthetic)
            return result

    if hasattr(expr, "x") and expr.x:
        result.extend(_find_tainted_in_expr(expr.x, taints, cfunc))
    if hasattr(expr, "y") and expr.y:
        result.extend(_find_tainted_in_expr(expr.y, taints, cfunc))
    if hasattr(expr, "z") and expr.z:
        result.extend(_find_tainted_in_expr(expr.z, taints, cfunc))
    if expr.op == hr.cot_call and hasattr(expr, "a"):
        for arg in expr.a:
            result.extend(_find_tainted_in_expr(arg, taints, cfunc))
    return result


def _check_sprintf_integer_format(call_expr, tv, taints, cfunc) -> str:
    args = call_expr.a
    if len(args) < 3:
        return ""

    fmt_str = extract_string(args[1])
    if not fmt_str:
        return ""

    specifiers = re.findall(
        r'%[-+0 #]*\d*\.?\d*(?:l{0,2}|h{1,2}|z|j|t)?([diouxXeEfFgGaAcspn%])',
        fmt_str
    )

    integer_types = {'d', 'i', 'o', 'u', 'x', 'X'}

    for arg_idx in range(2, len(args)):
        found = _find_tainted_in_expr(args[arg_idx], taints, cfunc)
        is_this_tv = any(
            t.var_idx == tv.var_idx
            for t in found
        )
        if not is_this_tv:
            continue

        vararg_pos = arg_idx - 2
        if vararg_pos < len(specifiers):
            spec = specifiers[vararg_pos]
            if spec == '%':
                continue
            if spec in integer_types:
                return f"sprintf format specifier is %{spec} (integer only)"

    return ""


def _scan_length_guards(cfunc, taints: dict) -> set:
    scanner = _LengthGuardScanner(cfunc, taints)
    scanner.apply_to(cfunc.body, None)
    return scanner.guarded_vars


class _LengthGuardScanner(hr.ctree_visitor_t):

    def __init__(self, cfunc, taints):
        super().__init__(hr.CV_FAST)
        self.cfunc = cfunc
        self.taints = taints
        self.guarded_vars = set()

    def visit_insn(self, insn):
        if insn.op != hr.cit_if:
            return 0

        cif = insn.cif
        cond = cif.expr

        strlen_var = self._extract_strlen_guard(cond)
        if strlen_var is None:
            return 0

        if self._is_guard_body(cif.ithen, strlen_var):
            self.guarded_vars.add(strlen_var)

        return 0

    def _extract_strlen_guard(self, cond):
        if cond.op == hr.cot_lnot:
            return self._extract_strlen_guard(cond.x)

        comparison_ops = set()
        for op_name in ('cot_ult', 'cot_ule', 'cot_ugt', 'cot_uge',
                        'cot_slt', 'cot_sle', 'cot_sgt', 'cot_sge',
                        'cot_eq', 'cot_ne'):
            if hasattr(hr, op_name):
                comparison_ops.add(getattr(hr, op_name))

        if cond.op not in comparison_ops:
            return None

        var_idx = self._find_strlen_of_tainted(cond.x)
        if var_idx is not None:
            return var_idx
        var_idx = self._find_strlen_of_tainted(cond.y)
        return var_idx

    def _find_strlen_of_tainted(self, expr):
        if expr.op == hr.cot_cast:
            return self._find_strlen_of_tainted(expr.x)
        if expr.op != hr.cot_call:
            return None
        fn = get_call_target_name(expr.x)
        if fn != "strlen":
            return None
        if len(expr.a) == 0:
            return None
        var_idx = extract_var(expr.a[0])
        if var_idx is not None and var_idx in self.taints:
            return var_idx
        return None

    def _is_guard_body(self, body, guarded_var):
        if body is None:
            return False

        if body.op == hr.cit_return:
            return True

        if body.op == hr.cit_block:
            for stmt in body.cblock:
                if self._is_guard_body(stmt, guarded_var):
                    return True
            return False

        if body.op == hr.cit_expr:
            expr = body.cexpr
            if expr.op == hr.cot_asg:
                dst_idx = extract_var(expr.x)
                if dst_idx == guarded_var and self._is_safe_value(expr.y):
                    return True
            return False

        return False

    def _is_safe_value(self, expr):
        if expr.op == hr.cot_str:
            return True
        if expr.op == hr.cot_num:
            return True
        if expr.op == hr.cot_obj:
            return True
        if expr.op == hr.cot_cast:
            return self._is_safe_value(expr.x)
        return False


def get_func_name_safe(ea: int) -> str:
    name = ida_name.get_name(ea)
    return name if name else f"sub_{ea:X}"


_NUMERIC_KEY_KEYWORDS = {
    "num", "count", "len", "size", "port", "mtu",
    "id", "idx", "index",
    "flag", "enable", "disable", "enabled", "disabled",
    "mode", "type", "status", "state",
    "time", "timeout", "interval", "period", "retry",
    "rate", "speed", "channel", "band",
    "limit", "max", "min", "level", "priority",
}

_NUMERIC_KEY_EXACT = {
    "vlan_id", "vlan_tag", "dhcp_start", "dhcp_end",
    "http_port", "https_port", "wan_mtu", "lan_mtu",
    "wl_channel", "wl_radio",
}


def _check_numeric_key_name(key: str) -> str:
    if not key:
        return ""
    kl = key.lower()

    if kl in _NUMERIC_KEY_EXACT:
        return f"Numeric key name: '{key}' value is typically numeric"

    parts = set(kl.replace("-", "_").split("_"))
    matched = parts & _NUMERIC_KEY_KEYWORDS
    if matched:
        return f"Numeric key name: '{key}' contains '{'/'.join(matched)}', value is typically numeric"

    return ""


def _check_dst_is_arg(call_expr, cfunc) -> str:
    if len(call_expr.a) < 1:
        return ""

    dst_expr = call_expr.a[0]

    while dst_expr.op == hr.cot_cast:
        dst_expr = dst_expr.x

    if dst_expr.op != hr.cot_var:
        return ""

    var_idx = dst_expr.v.idx
    lvars = cfunc.get_lvars()

    if var_idx >= len(lvars):
        return ""

    lvar = lvars[var_idx]

    if lvar.is_arg_var:
        return f"Destination is function argument '{lvar.name}': not a stack buffer overflow in this function"

    return ""


def _check_dst_not_stack(call_expr, cfunc) -> str:
    if len(call_expr.a) < 1:
        return ""
    dst_expr = call_expr.a[0]
    while dst_expr.op == hr.cot_cast:
        dst_expr = dst_expr.x
    if dst_expr.op == hr.cot_obj:
        name = get_var_name(cfunc, global_var_idx(dst_expr.obj_ea))
        return f"Destination is global '{name}': not a stack buffer overflow in this function"
    dest_idx = extract_var(dst_expr)
    if dest_idx is None:
        return ""
    if dest_idx < 0:
        name = get_var_name(cfunc, dest_idx)
        return f"Destination is global '{name}': not a stack buffer overflow in this function"
    if not is_stack_lvar(cfunc, dest_idx):
        return f"Destination '{get_var_name(cfunc, dest_idx)}' is not a stack buffer"
    return ""


def _check_unbounded_source_overflows(cfunc, taints: dict) -> list:
    seen = set()
    vulns = []
    func_name = get_func_name_safe(cfunc.entry_ea)
    for tv in taints.values():
        if any(step.step_type == "Propagation" for step in tv.path):
            continue
        dest_size = get_var_buffer_size(cfunc, tv.var_idx)
        if not is_stack_lvar(cfunc, tv.var_idx):
            continue
        if not is_stack_array(cfunc, tv.var_idx):
            continue
        key = (tv.source_addr, tv.var_idx, tv.source_func)
        if key in seen:
            continue
        seen.add(key)
        sources = tv.all_sources if tv.all_sources else [
            (tv.source_key, tv.source_func, tv.source_addr)
        ]
        for src_key, src_func, src_addr in sources:
            src_cfg = SOURCE_MAP.get(src_func)
            is_buf = src_cfg is not None and src_cfg.buf_fill
            if integer_use_suppresses_unbounded_overflow(is_buf, tv.is_integer):
                continue
            if not is_buf and (
                tv.source_func in INTEGER_SOURCE_FUNCTIONS
                or src_func in INTEGER_SOURCE_FUNCTIONS
            ):
                continue
            if is_buf:
                if not buf_fill_reports_overflow(
                    bool(tv.source_has_length), True, dest_size
                ):
                    continue
            elif not is_unbounded_source_self_overflow(
                src_func, dest_size, src_key or "", is_array=True
            ):
                continue
            path = list(tv.path)
            path.append(PathStep(
                src_addr, "Sink",
                f"{src_func} unbounded write into {tv.var_name}[{dest_size}]",
                tv.var_name,
            ))
            vulns.append(Vulnerability(
                vuln_type=VulnType.STACK_BUFFER_OVERFLOW.value,
                func_name=func_name,
                func_addr=cfunc.entry_ea,
                sink_addr=src_addr,
                sink_func=src_func,
                source_key=src_key,
                source_func=src_func,
                path=path,
                fp_reason="",
            ))
    return vulns


def _check_conditional_scope(sink_addr: int, tv) -> str:
    if sink_addr in tv.taint_scope_addrs:
        return ""
    return (
        f"Conditional buffer-fill source: {tv.source_func}() used in positive "
        f"if-condition; sink 0x{sink_addr:X} is outside the then-block scope "
        f"and may be reached on failure path (source func returned 0)"
    )


def _check_sprintf_no_string_format(call_expr, cfunc) -> str:
    args = call_expr.a
    if len(args) < 2:
        return ""

    fmt_str = extract_string(args[1])
    if not fmt_str:
        return ""

    specifiers = re.findall(
        r'%[-+0 #]*\d*\.?\d*(?:l{0,2}|h{1,2}|z|j|t)?([diouxXeEfFgGaAcspn%])',
        fmt_str
    )

    if not specifiers:
        return ""

    real_specs = [s for s in specifiers if s != '%']
    if not real_specs:
        return ""

    if 's' not in real_specs and 'p' not in real_specs:
        return f"sprintf format has no %s specifier (bounded output): \"{fmt_str}\""

    return ""
