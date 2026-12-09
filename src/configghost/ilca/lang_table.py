"""Exploitable LCA Analyzer Stage 1 (BGPC): identifies boot-time immutable language-table configuration overwrites."""

import ida_funcs
import ida_gdl
import ida_hexrays as hr
import ida_name
import idaapi
import idautils
import idc

from .config import ENTRY_POINT_NAMES, MAX_INTERPROC_DEPTH, NORETURN_FUNCTIONS, SETTER_MAP
from .reach_graph import (
    closest_postdominator,
    postdominates_ignoring_abnormal_exits,
    reachable_from,
)
from .step2_postdom import PostDominanceTree
from .step1_constant import ConstantValueAnalyzer
from .utils import decode_string, get_string_at, log
from ..taint.utils import extract_string, get_call_target_name


_LANG_KEY = "gui_region"
_LANG_DEFAULT = "English"
_FORMATS = ("mtd%d_lang_name", "mtd%u_lang_name", "mtd%x_lang_name")
_RETURN_MNEMS = {"bx", "jr", "ret", "pop", "ldmfd", "ldmea"}


def find_language_table_summaries(interproc, decompile):
    _CFG_CACHE.clear()
    try:
        return _find_summaries(interproc, decompile)
    except Exception as exc:
        log(f"language-table summary failed: {exc}", "ERROR")
        return []


def _find_summaries(interproc, decompile):
    readers = _language_readers(decompile)
    if not readers:
        return []
    log(f"language-table readers: {len(readers)}")

    records = []
    seen = set()
    for reader_ea in readers:
        for site in idautils.CodeRefsTo(reader_ea, 0):
            caller = ida_funcs.get_func(site)
            if not caller or caller.start_ea in seen:
                continue
            if caller.start_ea == reader_ea:
                continue
            seen.add(caller.start_ea)
            cfunc = decompile(caller)
            if not cfunc:
                continue
            record = _summarize_caller(caller, cfunc, readers, interproc)
            if record is not None:
                records.append(record)
    if not records:
        log("language-table summary: readers found, no gui_region join")
    return records


def _language_readers(decompile):
    readers = set()
    for text in _FORMATS:
        for ea in _string_eas(text):
            for func_ea in _funcs_using(ea):
                func = ida_funcs.get_func(func_ea)
                if func and _returns_minus_one(func, decompile(func)):
                    readers.add(func.start_ea)
    return readers


def _string_eas(text):
    found = []
    for item in idautils.Strings():
        try:
            if str(item) == text:
                found.append(item.ea)
        except Exception:
            continue
    return found


def _funcs_using(ea):
    funcs = set()
    for xref in idautils.XrefsTo(ea):
        func = ida_funcs.get_func(xref.frm)
        if func:
            funcs.add(func.start_ea)
            continue
        for outer in idautils.XrefsTo(xref.frm):
            owner = ida_funcs.get_func(outer.frm)
            if owner:
                funcs.add(owner.start_ea)
    return funcs


def _returns_minus_one(func, cfunc):
    if cfunc is not None and _ctree_returns_minus_one(cfunc):
        return True
    ea = func.start_ea
    while ea < func.end_ea and ea != idaapi.BADADDR:
        if _insn_sets_minus_one(ea) and _return_follows(ea, func.end_ea):
            return True
        ea = idc.next_head(ea, func.end_ea)
    return False


def _ctree_returns_minus_one(cfunc):
    class _Returns(hr.ctree_visitor_t):
        def __init__(self):
            super().__init__(hr.CV_FAST)
            self.found = False

        def visit_insn(self, insn):
            if insn.op == hr.cit_return:
                try:
                    expr = insn.creturn.expr
                except Exception:
                    expr = None
                if _is_minus_one(expr):
                    self.found = True
                    return 1
            return 0

    visitor = _Returns()
    try:
        visitor.apply_to(cfunc.body, None)
    except Exception:
        return False
    return visitor.found


def _is_minus_one(expr):
    if expr is None:
        return False
    if expr.op in (hr.cot_cast, hr.cot_ref):
        return _is_minus_one(expr.x)
    if expr.op == hr.cot_num:
        try:
            value = expr.n._value
        except Exception:
            return False
        return value in (-1, 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF)
    if expr.op == hr.cot_bnot:
        inner = expr.x
        return inner is not None and inner.op == hr.cot_num and inner.n._value == 0
    return False


def _insn_sets_minus_one(ea):
    mnem = idc.print_insn_mnem(ea).lower()
    dest = idc.print_operand(ea, 0).lower().lstrip("$")
    if dest not in ("r0", "v0"):
        return False
    if mnem == "mvn":
        return idc.get_operand_value(ea, 1) == 0
    if mnem in ("mov", "li"):
        return idc.get_operand_value(ea, 1) in (-1, 0xFFFFFFFF)
    if mnem == "addiu":
        return idc.get_operand_value(ea, 2) in (-1, 0xFFFFFFFF)
    return False


def _return_follows(ea, end):
    cursor = idc.next_head(ea, end)
    for _ in range(6):
        if cursor == idaapi.BADADDR or cursor >= end:
            return False
        mnem = idc.print_insn_mnem(cursor).lower()
        if mnem in _RETURN_MNEMS:
            return True
        cursor = idc.next_head(cursor, end)
    return False


def language_repair_functions(decompile):
    _CFG_CACHE.clear()
    try:
        return _language_repair_functions(decompile)
    except Exception as exc:
        log(f"language-repair scan failed: {exc}", "ERROR")
        return []


def call_survives_startup_errors(func, site_ea):
    return _call_survives_errors(func, site_ea)


def _language_repair_functions(decompile):
    readers = _language_readers(decompile)
    if not readers:
        return []
    found = []
    seen = set()
    for reader_ea in readers:
        for site in idautils.CodeRefsTo(reader_ea, 0):
            caller = ida_funcs.get_func(site)
            if not caller or caller.start_ea in seen or caller.start_ea == reader_ea:
                continue
            seen.add(caller.start_ea)
            cfunc = decompile(caller)
            if cfunc and _repair_english_sites(caller, cfunc, readers):
                found.append(caller)
    return found


def _summarize_caller(func, cfunc, readers, interproc):
    english = _repair_english_sites(func, cfunc, readers)
    if not english:
        return None

    expr, api = english[0]
    tree = PostDominanceTree(func)
    join = _join_after(tree, expr.ea)
    if join is None:
        name = ida_funcs.get_func_name(func.start_ea) or f"{func.start_ea:#x}"
        log(f"language-table summary: {name} has the English repair but no join")
        return None

    reached, reason = _must_reach(interproc, func.start_ea, {}, set(), 0)
    name = ida_funcs.get_func_name(func.start_ea) or f"{func.start_ea:#x}"
    record = {
        "key": _LANG_KEY,
        "value": _LANG_DEFAULT,
        "api": api,
        "address": hex(join),
        "caller_ea": func.start_ea,
        "function": name,
        "step1_passed": True,
        "step1_detail": "immutable_language_table",
        "step2_passed": True,
        "step2_detail": "summary_postdom",
        "step3_passed": reached,
        "step3_detail": reason if reached else f"normal_completion:{reason}",
        "confirmed_volatile": False,
    }
    log(
        f"language-table summary: {_LANG_KEY} @ {join:#x} in {name} "
        f"step3={'pass' if reached else 'fail'} [{record['step3_detail']}]"
    )
    return record


def _repair_english_sites(func, cfunc, readers):
    analyzer = ConstantValueAnalyzer(cfunc)
    calls = _calls_in(cfunc)
    reader_eas = _reader_sites(func, readers)
    tree = PostDominanceTree(func)
    if not tree.is_valid or not _lookup_covers(tree, reader_eas):
        return None

    writes = []
    for expr in calls:
        api = get_call_target_name(expr.x)
        cfg = SETTER_MAP.get(api or "")
        if cfg is None or len(expr.a) < max(cfg.key_param, cfg.value_param):
            continue
        key_expr = expr.a[cfg.key_param - 1]
        if not _is_exact_string(analyzer, key_expr, _LANG_KEY):
            continue
        writes.append((expr, api, expr.a[cfg.value_param - 1]))

    if not writes or any(not _is_immutable_string(analyzer, value) for _, _, value in writes):
        return None
    english = []
    for expr, api, value in writes:
        if expr.ea == idaapi.BADADDR:
            continue
        if not _is_exact_string(analyzer, value, _LANG_DEFAULT):
            continue
        if tree.does_postdominate_entry(expr.ea):
            continue
        english.append((expr, api))
    if not english:
        return None
    return english


def _reader_sites(func, readers):
    sites = []
    for reader_ea in readers:
        for site in idautils.CodeRefsTo(reader_ea, 0):
            if func.start_ea <= site < func.end_ea:
                sites.append(site)
    return sites


def _lookup_covers(tree, call_eas):
    block_ids = []
    for ea in call_eas:
        if tree.does_postdominate_entry(ea):
            return True
        block_id = tree.get_block_id_for_ea(ea)
        if block_id is not None:
            block_ids.append(block_id)
    return tree.do_blocks_cover_all_paths(block_ids)


def _join_after(tree, english_ea):
    english_block = tree.get_block_id_for_ea(english_ea)
    if english_block is None or tree._entry_id < 0:
        return None
    entry_pdom = tree._pdom.get(tree._entry_id, ())
    reachable = reachable_from(english_block, tree._succs)
    candidates = [
        block_id
        for block_id in reachable
        if block_id != english_block and block_id in entry_pdom
    ]
    chosen = closest_postdominator(candidates, tree._pdom)
    if chosen is None:
        return None
    return tree._blocks[chosen].start_ea


def _must_reach(interproc, func_ea, cache, stack, depth):
    if func_ea in cache:
        return cache[func_ea]
    if depth > MAX_INTERPROC_DEPTH or func_ea in stack:
        return False, "depth_limit_exceeded"

    func_name = ida_funcs.get_func_name(func_ea) or f"{func_ea:#x}"
    if interproc.root_ea not in (None, idaapi.BADADDR) and func_ea == interproc.root_ea:
        cache[func_ea] = (True, "is_root_function")
        return cache[func_ea]
    if func_name in ENTRY_POINT_NAMES:
        cache[func_ea] = (True, f"is_entry_point({func_name})")
        return cache[func_ea]
    preseeded = getattr(interproc, "_preseeded", {})
    if func_ea in preseeded:
        cache[func_ea] = (True, preseeded[func_ea])
        return cache[func_ea]

    found = None
    for site in idautils.CodeRefsTo(func_ea, 0):
        caller = ida_funcs.get_func(site)
        if not caller or caller.start_ea == func_ea:
            continue
        if not _call_survives_errors(caller, site):
            continue
        caller_name = ida_funcs.get_func_name(caller.start_ea) or f"{caller.start_ea:#x}"
        ok, why = _must_reach(interproc, caller.start_ea, cache, stack | {func_ea}, depth + 1)
        if ok:
            found = (True, f"via_{caller_name}|{why}|normal_completion")
            break
    if found is None:
        found = (False, "no_unconditional_path_to_root")
    cache[func_ea] = found
    return found


def _call_survives_errors(func, site_ea):
    entry, succs, exits, blocks = _function_cfg(func)
    call_block = None
    for index, block in enumerate(blocks):
        if block.start_ea <= site_ea < block.end_ea:
            call_block = index
            break
    return postdominates_ignoring_abnormal_exits(entry, succs, exits, call_block)


_CFG_CACHE = {}


def _function_cfg(func):
    cached = _CFG_CACHE.get(func.start_ea)
    if cached is not None:
        return cached
    try:
        flowchart = ida_gdl.FlowChart(func, flags=ida_gdl.FC_PREDS)
    except Exception:
        cached = (None, {}, set(), [])
        _CFG_CACHE[func.start_ea] = cached
        return cached

    blocks = list(flowchart)
    by_start = {block.start_ea: index for index, block in enumerate(blocks)}
    succs = {}
    exits = set()
    entry = None
    for index, block in enumerate(blocks):
        succs[index] = [
            by_start[succ.start_ea]
            for succ in block.succs()
            if succ.start_ea in by_start
        ]
        if block.start_ea <= func.start_ea < block.end_ea:
            entry = index
    for index, block in enumerate(blocks):
        if _block_is_noreturn(block):
            succs[index] = []
            exits.add(index)
        elif not succs[index]:
            exits.add(index)
    cached = (entry, succs, exits, blocks)
    _CFG_CACHE[func.start_ea] = cached
    return cached


def _block_is_noreturn(block):
    ea = block.start_ea
    while ea != idaapi.BADADDR and ea < block.end_ea:
        mnem = idc.print_insn_mnem(ea).lower()
        if mnem in ("call", "jal", "jalr", "bal", "bl", "blx", "blr"):
            for ref in idautils.CodeRefsFrom(ea, 0):
                if ida_name.get_name(ref) in NORETURN_FUNCTIONS:
                    return True
        ea = idc.next_head(ea, block.end_ea)
    return False


def _calls_in(cfunc):
    class _Calls(hr.ctree_visitor_t):
        def __init__(self):
            super().__init__(hr.CV_FAST)
            self.found = []

        def visit_expr(self, expr):
            if expr.op == hr.cot_call:
                self.found.append(expr)
            return 0

    visitor = _Calls()
    visitor.apply_to(cfunc.body, None)
    return visitor.found


class _Leaves(hr.ctree_visitor_t):
    def __init__(self):
        super().__init__(hr.CV_FAST)
        self.strings = []
        self.calls = 0
        self.var_ids = []

    def visit_expr(self, expr):
        if expr.op == hr.cot_call:
            self.calls += 1
        elif expr.op == hr.cot_var:
            self.var_ids.append(expr.v.idx)
        elif expr.op == hr.cot_str:
            if expr.string:
                self.strings.append(expr.string)
        elif expr.op == hr.cot_obj:
            self.strings.extend(_strings_at(expr.obj_ea))
        elif expr.op == hr.cot_num:
            try:
                self.strings.extend(_strings_at(expr.n._value))
            except Exception:
                pass
        return 0


def _strings_at(ea):
    if not isinstance(ea, int) or ea < 0x1000:
        return []
    direct = _read_string(ea)
    if direct:
        return [direct]
    try:
        pointer = idc.get_wide_dword(ea)
    except Exception:
        return []
    indirect = _read_string(pointer)
    return [indirect] if indirect else []


def _read_string(ea):
    if not isinstance(ea, int) or ea < 0x1000:
        return ""
    text = extract_string_safe(ea)
    if text:
        return text.strip()
    raw = get_string_at(ea)
    if raw:
        return decode_string(raw).strip()
    try:
        raw = idc.get_strlit_contents(ea, -1, idc.STRTYPE_C)
    except Exception:
        raw = None
    if raw:
        return decode_string(raw).strip()
    return ""


def extract_string_safe(ea):
    try:
        raw = idc.get_strlit_contents(ea, -1, idc.STRTYPE_C)
    except Exception:
        return ""
    if not raw:
        return ""
    return decode_string(raw).strip()


def _leaf_strings(expr):
    visitor = _Leaves()
    try:
        visitor.apply_to(expr, None)
    except Exception:
        return visitor
    return visitor


def _is_exact_string(analyzer, expr, expected):
    ok, value, _ = analyzer.is_constant_arg(expr)
    if ok and value is not None and str(value).strip() == expected:
        return True
    direct = extract_string(expr)
    if direct is not None and str(direct).strip() == expected:
        return True
    leaves = _leaf_strings(expr)
    if leaves.calls:
        return False
    texts = {text.strip() for text in leaves.strings if text and text.strip()}
    if texts != {expected}:
        return False
    for index in leaves.var_ids:
        if index not in analyzer._const_vars:
            return False
        if str(analyzer._const_vars[index][1]).strip() != expected:
            return False
    return True


def _is_immutable_string(analyzer, expr):
    ok, value, _ = analyzer.is_constant_arg(expr)
    if ok and value is not None and str(value).strip():
        return True
    leaves = _leaf_strings(expr)
    if leaves.calls or leaves.var_ids:
        return False
    texts = {text.strip() for text in leaves.strings if text and text.strip()}
    return len(texts) == 1
