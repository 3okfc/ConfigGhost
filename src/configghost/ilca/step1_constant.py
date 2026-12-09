"""Exploitable LCA Analyzer Stage 1 (BGPC): IsImmutable backward dependency analysis over literals and read-only data."""

from collections import defaultdict

import ida_hexrays as hr
import idc

from .config import SETTER_APIS
from .utils import is_in_rodata, get_string_at, decode_string
from .volatility_rule import config_keys_equal, is_config_getter_name


_PENDING = object()

_WRITERS = {
    "strcpy": (0, 1, 2, "string"),
    "strncpy": (0, 1, 2, "string"),
    "stpcpy": (0, 1, 2, "string"),
    "stpncpy": (0, 1, 2, "string"),
    "strlcpy": (0, 1, 2, "string"),
    "memcpy": (0, 1, 2, "string"),
    "memmove": (0, 1, 2, "string"),
    "qmemcpy": (0, 1, 2, "string"),
    "bcopy": (1, 0, 1, "string"),
    "__strcpy_chk": (0, 1, 2, "string"),
    "__strncpy_chk": (0, 1, 2, "string"),
    "__memcpy_chk": (0, 1, 2, "string"),
    "__memmove_chk": (0, 1, 2, "string"),
    "__stpcpy_chk": (0, 1, 2, "string"),
    "sprintf": (0, 1, None, "length"),
    "vsprintf": (0, 1, None, "length"),
    "snprintf": (0, 2, None, "length"),
    "vsnprintf": (0, 2, None, "length"),
    "__sprintf_chk": (0, 3, None, "length"),
    "__snprintf_chk": (0, 4, None, "length"),
}

_READERS = {
    "strcmp", "strncmp", "strcasecmp", "strncasecmp", "memcmp", "bcmp",
    "strlen", "strnlen", "strstr", "strchr", "strrchr", "strspn", "strcspn",
    "atoi", "atol", "atoll", "strtol", "strtoul", "strtoll", "strtoull",
    "__strtol_internal", "__strtoul_internal",
    "inet_addr", "inet_aton", "inet_pton",
    "puts", "printf", "fprintf", "dprintf", "vprintf", "vfprintf", "fputs",
    "fwrite", "syslog", "perror",
    "acosNvramConfig_match", "acosNvramConfig_get",
    "nvram_get", "nvram_safe_get", "nvram_match", "nvram_get_r",
    "getenv", "setenv", "sethostname", "system",
    "access", "open", "fopen", "open64",
}

_SETTER_NAMES = {name for name in SETTER_APIS if name}


def _op(name):
    return getattr(hr, name, None)


_UNARY_OPS = {op for op in (_op("cot_neg"), _op("cot_bnot"), _op("cot_lnot"), _op("cot_fneg")) if op is not None}
_BINARY_OPS = {
    op for op in (
        _op("cot_add"), _op("cot_sub"), _op("cot_mul"),
        _op("cot_sdiv"), _op("cot_udiv"), _op("cot_smod"), _op("cot_umod"),
        _op("cot_fadd"), _op("cot_fsub"), _op("cot_fmul"), _op("cot_fdiv"),
        _op("cot_bor"), _op("cot_band"), _op("cot_xor"),
        _op("cot_shl"), _op("cot_shr"), _op("cot_sar"),
        _op("cot_land"), _op("cot_lor"),
        _op("cot_eq"), _op("cot_ne"),
        _op("cot_sge"), _op("cot_sle"), _op("cot_sgt"), _op("cot_slt"),
        _op("cot_uge"), _op("cot_ule"), _op("cot_ugt"), _op("cot_ult"),
    ) if op is not None
}
_OP_NAME = {}
for _name in (
    "cot_neg", "cot_bnot", "cot_lnot",
    "cot_add", "cot_sub", "cot_mul", "cot_sdiv", "cot_udiv", "cot_smod", "cot_umod",
    "cot_bor", "cot_band", "cot_xor", "cot_shl", "cot_shr", "cot_sar",
    "cot_land", "cot_lor", "cot_eq", "cot_ne",
    "cot_sge", "cot_sle", "cot_sgt", "cot_slt", "cot_uge", "cot_ule", "cot_ugt", "cot_ult",
):
    _value = _op(_name)
    if _value is not None:
        _OP_NAME[_value] = _name[4:]


def _text(value) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)


def _clip(value) -> str:
    text = _text(value)
    if len(text) > 200:
        return text[:197] + "..."
    return text


def _as_int(const):
    if not const or const is _PENDING:
        return None
    kind, value = const
    if kind != "number":
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _leaf_name(name: str) -> str:
    name = (name or "").strip()
    if not name:
        return ""
    if "(" in name:
        name = name.split("(", 1)[0].strip()
    name = name.split(".")[-1]
    if name.startswith("j_"):
        name = name[2:]
    return name


def _writer_info(name: str):
    leaf = _leaf_name(name)
    if leaf in _WRITERS:
        return _WRITERS[leaf]
    bare = leaf.lstrip("_")
    return _WRITERS.get(bare)


def _is_reader(name: str) -> bool:
    leaf = _leaf_name(name)
    if not leaf:
        return False
    bare = leaf.lstrip("_")
    if leaf in _READERS or bare in _READERS:
        return True
    if leaf in _SETTER_NAMES or bare in _SETTER_NAMES:
        return True
    return False


def _join(values):
    unique = []
    seen = set()
    for item in values:
        text = _text(item[1])
        if text in seen:
            continue
        seen.add(text)
        unique.append(item)
    if len(unique) == 1:
        return unique[0]
    shown = "|".join(_text(item[1]) for item in unique)
    return ("computed", _clip(shown))


def _try_sprintf(fmt, args) -> str | None:
    fmt = _text(fmt)
    out = []
    i = 0
    ai = 0
    while i < len(fmt):
        if fmt[i] != "%":
            out.append(fmt[i])
            i += 1
            continue
        if i + 1 < len(fmt) and fmt[i + 1] == "%":
            out.append("%")
            i += 2
            continue
        j = i + 1
        while j < len(fmt) and fmt[j] in "0123456789.-+ #lhLzjt*":
            j += 1
        if j >= len(fmt):
            return None
        spec = fmt[j]
        if spec in "diouxX":
            if ai >= len(args):
                return None
            number = _as_int(args[ai])
            if number is None:
                return None
            width = 0
            zero = False
            body = fmt[i + 1:j]
            if body.startswith("0") and body[1:2].isdigit():
                zero = True
            digits = "".join(ch for ch in body if ch.isdigit())
            if digits:
                width = int(digits)
            if spec in ("d", "i"):
                piece = str(int(number))
            elif spec == "u":
                piece = str(int(number) & 0xFFFFFFFF)
            elif spec == "o":
                piece = format(int(number) & 0xFFFFFFFF, "o")
            else:
                piece = format(int(number) & 0xFFFFFFFF, spec)
            if zero and width > len(piece):
                piece = piece.zfill(width)
            elif width > len(piece) and not zero:
                piece = piece.rjust(width)
            out.append(piece)
            ai += 1
        elif spec in ("s", "c"):
            if ai >= len(args):
                return None
            text = _text(args[ai][1])
            out.append(text[:1] if spec == "c" and text else text)
            ai += 1
        else:
            return None
        i = j + 1
    return "".join(out)


def _apply_int(op_name, left, right):
    if op_name == "add":
        return left + right
    if op_name == "sub":
        return left - right
    if op_name == "mul":
        return left * right
    if op_name in ("sdiv", "udiv"):
        if right == 0:
            raise ZeroDivisionError
        return int(left / right) if op_name == "sdiv" else left // right
    if op_name in ("smod", "umod"):
        if right == 0:
            raise ZeroDivisionError
        return left % right
    if op_name == "bor":
        return left | right
    if op_name == "band":
        return left & right
    if op_name == "xor":
        return left ^ right
    if op_name in ("shl", "shr", "sar"):
        if right < 0 or right > 63:
            raise OverflowError
        return left << right if op_name == "shl" else left >> right
    if op_name == "land":
        return 1 if left and right else 0
    if op_name == "lor":
        return 1 if left or right else 0
    if op_name == "eq":
        return 1 if left == right else 0
    if op_name == "ne":
        return 1 if left != right else 0
    if op_name in ("sge", "uge"):
        return 1 if left >= right else 0
    if op_name in ("sle", "ule"):
        return 1 if left <= right else 0
    if op_name in ("sgt", "ugt"):
        return 1 if left > right else 0
    if op_name in ("slt", "ult"):
        return 1 if left < right else 0
    raise KeyError(op_name)


def _apply_unary(op_name, value):
    if op_name == "neg":
        return -value
    if op_name == "bnot":
        return ~value
    if op_name == "lnot":
        return 0 if value else 1
    raise KeyError(op_name)


class ConstantValueAnalyzer:

    """Algorithm 2 IsImmutable: trace backward data dependencies to verify whether written values derive only from immutable sources."""
    def __init__(self, cfunc):
        self.cfunc = cfunc
        self._const_vars = {}
        self._defs = defaultdict(list)
        self._poison = set()
        self._scan_assignments()

    def _scan_assignments(self):
        collector = _FactCollector(self.cfunc)
        collector.apply_to(self.cfunc.body, None)
        self._defs = collector.defs
        self._poison = set(collector.poison)
        self._solve()

    def _solve(self):
        changed = True
        while changed:
            changed = False
            for var, defs in list(self._defs.items()):
                if var in self._const_vars or var in self._poison:
                    continue
                values = []
                waiting = False
                failed = False
                for kind, payload in defs:
                    got = self._eval_def(kind, payload)
                    if got is None:
                        failed = True
                        break
                    if got is _PENDING:
                        waiting = True
                        break
                    values.append(got)
                if failed:
                    self._poison.add(var)
                    changed = True
                    continue
                if waiting or not values:
                    continue
                self._const_vars[var] = _join(values)
                changed = True

    def _eval_def(self, kind, payload):
        if kind == "expr":
            return self._resolve(payload, final=False)
        name, src_exprs, ret_mode = payload
        return self._resolve_sources(name, src_exprs, ret_mode, for_dest=True)

    def find_call_at(self, target_ea: int):
        finder = _CallFinder(target_ea)
        finder.apply_to(self.cfunc.body, None)
        return finder.result

    def is_constant_arg(self, expr, written_key: str | None = None) -> tuple:
        label_expr = self._label_expr(expr)
        folded = self._resolve(label_expr, final=True)
        if not folded or folded is _PENDING:
            if written_key and self._is_self_readback(label_expr, written_key):
                return False, None, "self_readback"
            if label_expr.op == hr.cot_var:
                return False, None, "dynamic_variable"
            if label_expr.op == hr.cot_obj:
                return False, None, "writable_global"
            return False, None, "dynamic_expression"
        kind, value = folded
        return True, _clip(value), self._detail(label_expr, kind)

    def _is_self_readback(self, expr, written_key: str, depth: int = 0) -> bool:
        if expr is None or depth > 8:
            return False
        expr = self._label_expr(expr)
        if expr.op == hr.cot_call:
            return self._call_reads_same_key(expr, written_key)
        if expr.op != hr.cot_var:
            return False
        definitions = self._defs.get(expr.v.idx) or []
        if not definitions:
            return False
        for kind, payload in definitions:
            if kind != "expr" or not self._is_self_readback(payload, written_key, depth + 1):
                return False
        return True

    def _call_reads_same_key(self, expr, written_key: str) -> bool:
        name = _leaf_name(_callee_name(expr))
        if not is_config_getter_name(name):
            return False
        try:
            arguments = list(expr.a)
        except Exception:
            return False
        for argument in arguments:
            folded = self._resolve(self._label_expr(argument), final=True)
            if not folded or folded is _PENDING:
                continue
            kind, value = folded
            if kind != "string":
                continue
            if config_keys_equal(value, written_key):
                return True
        return False

    def _label_expr(self, expr):
        seen = 0
        while expr is not None and seen < 8:
            if expr.op == hr.cot_cast:
                expr = expr.x
            elif expr.op == hr.cot_ref and expr.x.op in (
                hr.cot_obj, hr.cot_str, hr.cot_cast, hr.cot_ref,
            ):
                expr = expr.x
            else:
                break
            seen += 1
        return expr

    def _detail(self, expr, kind: str) -> str:
        if expr.op == hr.cot_str:
            return "string_literal"
        if expr.op == hr.cot_num:
            return "numeric_constant"
        if expr.op == hr.cot_obj or self._fixed_pointer_ea(expr) is not None:
            return "rodata_string" if kind == "string" else "rodata_data"
        if expr.op == hr.cot_var:
            return f"const_var_{kind}"
        return "computed_constant"

    def _resolve(self, expr, final=False, depth=0):
        if expr is None or depth > 48:
            return None
        try:
            return self._resolve_op(expr, final, depth)
        except Exception:
            return None

    def _resolve_op(self, expr, final, depth):
        op = expr.op
        if op == hr.cot_str:
            return ("string", _text(expr.string))
        if op == hr.cot_num:
            number = expr.n._value
            return ("number", number)
        if op == hr.cot_obj:
            if not is_in_rodata(expr.obj_ea):
                return None
            raw = get_string_at(expr.obj_ea)
            if raw:
                return ("string", decode_string(raw))
            return ("rodata", f"rodata@{expr.obj_ea:#x}")
        if op == hr.cot_cast:
            return self._resolve(expr.x, final, depth + 1)
        if op == hr.cot_ref:
            return self._resolve_ref(expr, final, depth)
        if op == hr.cot_add:
            pointed = self._read_fixed_pointer(expr, final, depth)
            if pointed is not None:
                return pointed
            return self._resolve_binary(expr, final, depth)
        if op == hr.cot_var:
            return self._resolve_var(expr.v.idx, final)
        if op == _op("cot_sizeof"):
            return self._resolve_sizeof(expr)
        if op == _op("cot_comma"):
            return self._resolve(expr.y, final, depth + 1)
        if op == _op("cot_tern"):
            return self._resolve_tern(expr, final, depth)
        if op in _UNARY_OPS:
            return self._resolve_unary(expr, final, depth)
        if op in _BINARY_OPS:
            return self._resolve_binary(expr, final, depth)
        if op == hr.cot_call:
            return self._resolve_call(expr, final)
        return None

    def _resolve_var(self, idx, final):
        if idx in self._poison:
            return None
        found = self._const_vars.get(idx)
        if found is not None:
            return found
        if final:
            return None
        if idx in self._defs:
            return _PENDING
        return None

    def _read_fixed_pointer(self, expr, final, depth):
        addr = self._fixed_pointer_ea(expr, final, depth)
        if addr is None:
            return None
        return _read_rodata(addr)

    def _fixed_pointer_ea(self, expr, final=True, depth=0):
        if expr is None or depth > 8:
            return None
        op = expr.op
        if op == hr.cot_cast:
            return self._fixed_pointer_ea(expr.x, final, depth + 1)
        if op == hr.cot_obj and is_in_rodata(expr.obj_ea):
            return expr.obj_ea
        if op == hr.cot_ref:
            return self._address_of(expr.x, final, depth + 1)
        if op == hr.cot_add:
            base = self._fixed_pointer_ea(expr.x, final, depth + 1)
            if base is None:
                return None
            offset = _as_int(self._resolve(expr.y, final, depth + 1))
            if offset is None:
                return None
            return base + offset
        return None

    def _address_of(self, expr, final, depth):
        if expr is None or depth > 8:
            return None
        if expr.op == hr.cot_cast:
            return self._address_of(expr.x, final, depth + 1)
        if expr.op == hr.cot_obj and is_in_rodata(expr.obj_ea):
            return expr.obj_ea
        if expr.op == hr.cot_add:
            return self._fixed_pointer_ea(expr, final, depth + 1)
        if expr.op != _op("cot_idx"):
            return None
        base = expr.x
        if base.op == hr.cot_cast:
            base = base.x
        if base.op != hr.cot_obj or not is_in_rodata(base.obj_ea):
            return None
        index = _as_int(self._resolve(expr.y, final, depth + 1))
        if index is None:
            return None
        return base.obj_ea + index * _element_size(expr)

    def _resolve_ref(self, expr, final, depth):
        pointed = self._read_fixed_pointer(expr, final, depth)
        if pointed is not None:
            return pointed
        inner = expr.x
        if inner.op == hr.cot_var:
            got = self._resolve_var(inner.v.idx, final)
            if not got or got is _PENDING:
                return got
            if got[0] in ("string", "rodata", "computed"):
                return got
            return None
        return self._resolve(inner, final, depth + 1)

    def _resolve_sizeof(self, expr):
        try:
            size = int(expr.x.type.get_size())
            return ("number", size)
        except Exception:
            return ("computed", "sizeof")

    def _resolve_tern(self, expr, final, depth):
        cond = self._resolve(expr.x, final, depth + 1)
        if cond is _PENDING:
            return _PENDING
        cond_int = _as_int(cond)
        if cond_int is not None:
            chosen = expr.y if cond_int else expr.z
            return self._resolve(chosen, final, depth + 1)
        left = self._resolve(expr.y, final, depth + 1)
        right = self._resolve(expr.z, final, depth + 1)
        if left is _PENDING or right is _PENDING:
            return _PENDING
        if not left or not right:
            return None
        if _text(left[1]) == _text(right[1]):
            return left
        return ("computed", _clip(f"{_text(left[1])}|{_text(right[1])}"))

    def _resolve_unary(self, expr, final, depth):
        value = self._resolve(expr.x, final, depth + 1)
        if value is _PENDING or not value:
            return value
        number = _as_int(value)
        op_name = _OP_NAME.get(expr.op)
        if number is not None and op_name:
            try:
                return ("number", _apply_unary(op_name, number))
            except KeyError:
                pass
        return ("computed", _clip(f"{op_name or 'op'}({_text(value[1])})"))

    def _resolve_binary(self, expr, final, depth):
        left = self._resolve(expr.x, final, depth + 1)
        right = self._resolve(expr.y, final, depth + 1)
        if left is _PENDING or right is _PENDING:
            return _PENDING
        if not left or not right:
            return None
        op_name = _OP_NAME.get(expr.op, "op")
        li, ri = _as_int(left), _as_int(right)
        if li is not None and ri is not None:
            try:
                return ("number", _apply_int(op_name, li, ri))
            except (KeyError, ZeroDivisionError, OverflowError):
                pass
        return ("computed", _clip(f"{_text(left[1])} {op_name} {_text(right[1])}"))

    def _resolve_call(self, expr, final):
        info = _writer_info(_callee_name(expr))
        if not info:
            return None
        _dest, start, end, ret_mode = info
        src_exprs = _arg_slice(expr, start, end)
        if not src_exprs:
            return None
        return self._resolve_sources(_leaf_name(_callee_name(expr)), src_exprs, ret_mode, for_dest=False)

    def _resolve_sources(self, name, src_exprs, ret_mode, for_dest):
        parts = []
        for src in src_exprs:
            got = self._resolve(src, final=False)
            if got is _PENDING or not got:
                return got
            parts.append(got)
        info = _writer_info(name)
        mode = info[3] if info else ret_mode
        if mode == "length" and not for_dest:
            rendered = _try_sprintf(_text(parts[0][1]), parts[1:]) if parts else None
            if rendered is not None:
                return ("number", len(rendered))
            return ("computed", "sprintf_len")
        if mode == "length":
            rendered = _try_sprintf(_text(parts[0][1]), parts[1:]) if parts else None
            if rendered is not None:
                return ("string", rendered)
            shown = ",".join(_text(part[1]) for part in parts)
            return ("computed", _clip(shown))
        return parts[0]


def _arg_slice(call, start, end):
    try:
        total = len(call.a)
    except Exception:
        return []
    if start >= total:
        return []
    stop = total if end is None else min(end, total)
    if stop <= start:
        return []
    return [call.a[i] for i in range(start, stop)]


def _callee_name(call) -> str:
    try:
        callee = call.x
    except Exception:
        return ""
    seen = 0
    while callee is not None and callee.op == hr.cot_cast and seen < 4:
        callee = callee.x
        seen += 1
    try:
        if callee.op == hr.cot_helper:
            return _text(callee.helper)
        if callee.op == hr.cot_obj:
            named = idc.get_func_name(callee.obj_ea) or idc.get_name(callee.obj_ea) or ""
            return named
    except Exception:
        return ""
    return ""


def _dest_var(expr, depth=0):
    if expr is None or depth > 8:
        return None
    op = expr.op
    if op in (hr.cot_cast, hr.cot_ref) or op in (_op("cot_ptr"),):
        return _dest_var(expr.x, depth + 1)
    if op == hr.cot_var:
        return expr.v.idx
    if op in (_op("cot_add"), _op("cot_sub"), _op("cot_idx")):
        return _dest_var(expr.x, depth + 1)
    return None


def _lvar_type(cfunc, idx):
    try:
        lvar = cfunc.lvars[idx]
    except Exception:
        return None
    tif = getattr(lvar, "type", None)
    if callable(tif):
        try:
            tif = tif()
        except Exception:
            tif = None
    if tif is None:
        tif = getattr(lvar, "tif", None)
        if callable(tif):
            try:
                tif = tif()
            except Exception:
                tif = None
    return tif


def _element_size(expr) -> int:
    try:
        tif = expr.type() if callable(expr.type) else expr.type
        size = int(tif.get_size())
        return size if size > 0 else 1
    except Exception:
        return 1


def _read_rodata(addr: int):
    if not isinstance(addr, int) or not is_in_rodata(addr):
        return None
    if idc.get_wide_byte(addr) == 0:
        return ("string", "")
    raw = get_string_at(addr)
    if raw:
        return ("string", decode_string(raw))
    return ("rodata", f"rodata@{addr:#x}")


def _is_array_lvar(cfunc, idx) -> bool:
    tif = _lvar_type(cfunc, idx)
    if tif is None:
        return False
    try:
        return bool(tif.is_array())
    except Exception:
        return False


def _escaped_var(cfunc, expr, depth=0):
    if expr is None or depth > 8:
        return None
    op = expr.op
    if op == hr.cot_cast:
        return _escaped_var(cfunc, expr.x, depth + 1)
    if op == hr.cot_ref:
        inner = expr.x
        if inner.op == hr.cot_cast:
            inner = inner.x
        if inner.op == hr.cot_var:
            return inner.v.idx
        return _escaped_var(cfunc, expr.x, depth + 1)
    if op == hr.cot_var and _is_array_lvar(cfunc, expr.v.idx):
        return expr.v.idx
    if op in (_op("cot_add"), _op("cot_sub"), _op("cot_idx"), _op("cot_ptr")):
        return _escaped_var(cfunc, expr.x, depth + 1)
    return None


def _stored_base(expr, depth=0):
    if expr is None or depth > 8:
        return None
    op = expr.op
    if op == hr.cot_cast:
        return _stored_base(expr.x, depth + 1)
    if op == hr.cot_var:
        return expr.v.idx
    if op in (
        hr.cot_ref,
        _op("cot_ptr"), _op("cot_idx"), _op("cot_memref"), _op("cot_memptr"),
        _op("cot_add"), _op("cot_sub"),
    ):
        return _stored_base(expr.x, depth + 1)
    return None


class _FactCollector(hr.ctree_visitor_t):

    def __init__(self, cfunc):
        super().__init__(hr.CV_FAST)
        self.cfunc = cfunc
        self.defs = defaultdict(list)
        self.poison = set()

    def visit_expr(self, expr):
        if expr.op == hr.cot_asg and expr.x.op == hr.cot_var:
            self.defs[expr.x.v.idx].append(("expr", expr.y))
        elif expr.op == hr.cot_asg:
            base = _stored_base(expr.x)
            if base is not None:
                self.poison.add(base)
        elif expr.op == hr.cot_call:
            self._on_call(expr)
        return 0

    def _on_call(self, expr):
        name = _callee_name(expr)
        info = _writer_info(name)
        if info:
            dest_i, start, end, ret_mode = info
            try:
                nargs = len(expr.a)
            except Exception:
                return
            if dest_i >= nargs:
                return
            dest = _dest_var(expr.a[dest_i])
            src_exprs = _arg_slice(expr, start, end)
            if dest is None:
                return
            if not src_exprs:
                self.poison.add(dest)
                return
            self.defs[dest].append(("copy", (_leaf_name(name), src_exprs, ret_mode)))
            return
        if _is_reader(name):
            return
        try:
            args = list(expr.a)
        except Exception:
            return
        for arg in args:
            escaped = _escaped_var(self.cfunc, arg)
            if escaped is not None:
                self.poison.add(escaped)


class _CallFinder(hr.ctree_visitor_t):

    def __init__(self, target_ea: int):
        super().__init__(hr.CV_FAST)
        self.target_ea = target_ea
        self.result = None

    def visit_expr(self, expr):
        if expr.op == hr.cot_call and expr.ea == self.target_ea:
            self.result = expr
            return 1
        return 0
