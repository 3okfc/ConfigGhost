"""Exploitable LCA Analyzer Stage 1 (BGPC): SpecializeBootRoots for multi-call startup executables dispatched by argv[0] or symlink name."""

from __future__ import annotations

from typing import List, Optional, Sequence

import ida_bytes
import ida_funcs
import ida_hexrays as hr
import ida_name
import idaapi
import idautils
import idc

from .boot_dispatch import (
    MODE_TEST_FUNCS,
    SKIP_CALLEES,
    call_return_truth,
    equals_zero,
    invert_truth,
    normalize_callee,
    nvram_match_truth,
)
from .utils import log
from ..taint.utils import extract_string, get_call_target_name


TABLE_BOOT_MODES = ("preinit", "init")


def _pointer_size() -> int:
    try:
        import ida_ida

        return 8 if ida_ida.inf_is_64bit() else 4
    except Exception:
        return 4


def _read_pointer(ea: int, size: int) -> Optional[int]:
    if ea < 0 or not ida_bytes.is_mapped(ea):
        return None
    value = ida_bytes.get_qword(ea) if size == 8 else ida_bytes.get_dword(ea)
    if value in (None, idaapi.BADADDR, 0):
        return None
    return int(value)


def _function_start(ea: int) -> Optional[int]:
    if not ea or ea == idaapi.BADADDR:
        return None
    start = ea & ~1
    func = ida_funcs.get_func(start)
    if func is not None and func.start_ea == start:
        return func.start_ea
    return None


def _string_eas(text: str) -> List[int]:
    found: List[int] = []
    strings = idautils.Strings()
    strings.setup(strtypes=[idc.STRTYPE_C])
    for item in strings:
        if str(item) == text:
            found.append(item.ea)
    return found


def _handler_at_slot(slot: int, string_ea: int, size: int) -> Optional[int]:
    if _read_pointer(slot, size) != string_ea:
        return None
    return _function_start(_read_pointer(slot + size, size) or 0) or _function_start(
        _read_pointer(slot - size, size) or 0
    )


def dispatch_table_handlers(modes: Sequence[str]) -> List[int]:
    size = _pointer_size()
    found: List[int] = []
    seen = set()
    labels: List[str] = []
    for mode in modes:
        name = (mode or "").strip()
        if not name:
            continue
        for string_ea in _string_eas(name):
            for xref in idautils.XrefsTo(string_ea):
                if xref.iscode:
                    continue
                handler = _handler_at_slot(xref.frm, string_ea, size)
                if handler is None or handler in seen:
                    continue
                seen.add(handler)
                found.append(handler)
                label = ida_funcs.get_func_name(handler) or f"sub_{handler:X}"
                labels.append(f"{name}:{label}@{handler:#x}")
    log(f"DispatchTable: {labels or '[]'}")
    return found


def specialize_boot_root(root_func_name: str, mode: str) -> List[int]:
    """Algorithm 2 SpecializeBootRoots: select deterministic boot-mode callees in multi-call startup binaries."""
    if not mode:
        return []
    if not hr.init_hexrays_plugin():
        log("SpecializeBootRoot: Hex-Rays unavailable", "WARN")
        return []

    func = _resolve_func(root_func_name)
    if func is None:
        log(f"SpecializeBootRoot: no root function '{root_func_name}'", "WARN")
        return []
    try:
        cfunc = hr.decompile(func)
    except Exception as exc:
        log(f"SpecializeBootRoot: decompile failed: {exc}", "WARN")
        return []
    if cfunc is None:
        log("SpecializeBootRoot: decompile returned None", "WARN")
        return []

    callees = collect_mode_callees(cfunc.body, mode)
    names = []
    unique: List[int] = []
    seen = set()
    for ea in callees:
        if ea in seen:
            continue
        seen.add(ea)
        unique.append(ea)
        names.append(ida_funcs.get_func_name(ea) or f"sub_{ea:X}")
    log(
        f"SpecializeBootRoot: mode={mode!r} root={root_func_name} "
        f"callees={names or '[]'}"
    )
    return unique


def collect_mode_callees(body, mode: str) -> List[int]:
    callees: List[int] = []
    _walk_insn(body, mode, callees, in_specialized_branch=False)
    return callees


def _calls_on_every_arm(then_body, else_body, mode: str) -> List[int]:
    then_found: List[int] = []
    else_found: List[int] = []
    _walk_insn(then_body, mode, then_found, in_specialized_branch=True)
    _walk_insn(else_body, mode, else_found, in_specialized_branch=True)
    return _common_callees(then_found, else_found)


def _common_callees(left: Sequence[int], right: Sequence[int]) -> List[int]:
    other = set(right)
    found: List[int] = []
    seen = set()
    for ea in left:
        if ea in other and ea not in seen:
            seen.add(ea)
            found.append(ea)
    return found


def _non_fallthrough_ops():
    ops = {hr.cit_return}
    for name in ("cit_goto", "cit_break", "cit_continue"):
        value = getattr(hr, name, None)
        if value is not None:
            ops.add(value)
    return ops


def _falls_through(insn, mode: str) -> bool:
    if insn is None:
        return True
    op = insn.op
    if op in _non_fallthrough_ops():
        return False
    if op == hr.cit_block:
        statements = list(insn.cblock)
        if not statements:
            return True
        return _falls_through(statements[-1], mode)
    if op == hr.cit_if:
        truth = eval_mode_condition(insn.cif.expr, mode)
        if truth is True:
            return _falls_through(insn.cif.ithen, mode)
        if truth is False:
            return _falls_through(insn.cif.ielse, mode)
        return _falls_through(insn.cif.ithen, mode) or _falls_through(insn.cif.ielse, mode)
    return True


def _walk_statements(statements, mode, callees, *, in_specialized_branch: bool) -> None:
    for stmt in statements:
        unknown_if = (
            in_specialized_branch
            and stmt.op == hr.cit_if
            and eval_mode_condition(stmt.cif.expr, mode) is None
        )
        if unknown_if:
            then_calls: List[int] = []
            else_calls: List[int] = []
            _walk_insn(stmt.cif.ithen, mode, then_calls, in_specialized_branch=True)
            _walk_insn(stmt.cif.ielse, mode, else_calls, in_specialized_branch=True)
            callees.extend(_common_callees(then_calls, else_calls))
            if _falls_through(stmt.cif.ithen, mode) and _falls_through(stmt.cif.ielse, mode):
                continue
            return
        _walk_insn(stmt, mode, callees, in_specialized_branch=in_specialized_branch)
        if in_specialized_branch and not _falls_through(stmt, mode):
            return


def _resolve_func(name: str):
    ea = ida_name.get_name_ea(idaapi.BADADDR, name)
    if ea == idaapi.BADADDR:
        return None
    return ida_funcs.get_func(ea)


def _walk_insn(insn, mode: str, callees: List[int], *, in_specialized_branch: bool) -> None:
    if insn is None:
        return
    op = insn.op
    if op == hr.cit_block:
        _walk_statements(
            list(insn.cblock),
            mode,
            callees,
            in_specialized_branch=in_specialized_branch,
        )
        return
    if op == hr.cit_if:
        truth = eval_mode_condition(insn.cif.expr, mode)
        if truth is True:
            _walk_insn(insn.cif.ithen, mode, callees, in_specialized_branch=True)
        elif truth is False:
            _walk_insn(
                insn.cif.ielse,
                mode,
                callees,
                in_specialized_branch=in_specialized_branch,
            )
        elif in_specialized_branch:
            callees.extend(_calls_on_every_arm(insn.cif.ithen, insn.cif.ielse, mode))
        else:
            _walk_insn(insn.cif.ithen, mode, callees, in_specialized_branch=False)
            _walk_insn(insn.cif.ielse, mode, callees, in_specialized_branch=False)
        return
    if not in_specialized_branch:
        return
    if op == hr.cit_expr:
        _collect_call_funcs(insn.cexpr, callees)
    elif op == hr.cit_return and insn.creturn is not None:
        _collect_call_funcs(insn.creturn.expr, callees)


def eval_mode_condition(expr, mode: str) -> Optional[bool]:
    expr = _unwrap_cast(expr)
    if expr is None:
        return None
    if expr.op == hr.cot_lnot:
        return invert_truth(eval_mode_condition(expr.x, mode))
    if expr.op in {hr.cot_eq, hr.cot_ne}:
        left = _unwrap_cast(expr.x)
        right = _unwrap_cast(expr.y)
        call_side, other = _split_call_compare(left, right)
        if call_side is None:
            return None
        truth = _call_expr_truth(call_side, mode)
        if truth is None:
            return None
        if _is_zero(other):
            result = equals_zero(truth)
        else:
            return None
        if expr.op == hr.cot_ne:
            result = invert_truth(result)
        return result
    if expr.op == hr.cot_call:
        return _call_expr_truth(expr, mode)
    return None


def _split_call_compare(left, right):
    if left is not None and left.op == hr.cot_call:
        return left, right
    if right is not None and right.op == hr.cot_call:
        return right, left
    return None, None


def _call_expr_truth(expr, mode: str) -> Optional[bool]:
    callee = normalize_callee(get_call_target_name(expr.x) or "")
    literals = []
    for arg in expr.a or []:
        text = extract_string(arg)
        if text:
            literals.append(text)
    matched = nvram_match_truth(callee, literals, mode)
    if matched is not None:
        return matched
    if callee not in MODE_TEST_FUNCS or not literals:
        return None
    return call_return_truth(callee, literals, mode)


def _collect_call_funcs(expr, callees: List[int]) -> None:
    if expr is None:
        return
    expr = _unwrap_cast(expr)
    if expr.op == hr.cot_comma:
        _collect_call_funcs(expr.x, callees)
        _collect_call_funcs(expr.y, callees)
        return
    if expr.op != hr.cot_call or expr.x is None:
        return
    callee = normalize_callee(get_call_target_name(expr.x) or "")
    if callee in SKIP_CALLEES:
        return
    if expr.x.op != hr.cot_obj:
        return
    func = ida_funcs.get_func(expr.x.obj_ea)
    if func is None:
        return
    callees.append(func.start_ea)


def _unwrap_cast(expr):
    while expr is not None and expr.op == hr.cot_cast:
        expr = expr.x
    return expr


def _is_zero(expr) -> bool:
    expr = _unwrap_cast(expr)
    if expr is None:
        return False
    if expr.op == hr.cot_num:
        try:
            return int(expr.n._value) == 0
        except Exception:
            return False
    return False
