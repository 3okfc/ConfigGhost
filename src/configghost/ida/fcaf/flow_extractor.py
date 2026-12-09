"""CAF Identifier Stage 3 (FBLG): extracts Hex-Rays intra-procedural data-flow summaries separating pointer values from referenced memory objects."""

from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Set, Tuple

try:
    import ida_funcs
    import ida_hexrays as hr
    import ida_nalt
    import ida_segment
    import idaapi
    import idautils
    import idc

    IDA_AVAILABLE = True
except ImportError:
    IDA_AVAILABLE = False

from configghost.ida.constants import (
    NVRAM_GET_FUNCS,
    NVRAM_SET_FUNCS,
    PERSISTENT_READ_FUNCS,
    PERSISTENT_WRITE_FUNCS,
)
from configghost.fblg.import_boundary import (
    KIND_LOCAL,
    canonical_name,
    classify_from_record,
    looks_like_import_name,
)
from configghost.fblg.terminals import (
    CHAR_MAP,
    DATA_SECTIONS,
    FILE_OPEN,
    STDIO_WRITE,
    STRONG_READ,
    STRONG_WRITE,
    apply_store_terminals,
    is_char_device_path,
    syscall_name,
)


GENERIC_READ_OUTPUTS = {
    "read": 2,
    "pread": 2,
    "pread64": 2,
    "fread": 1,
    "fgets": 1,
    "fgetc": 0,
    "fscanf": 3,
    "recv": 2,
    "recvfrom": 2,
    "recvmsg": 2,
    "ioctl": 3,
}

GENERIC_WRITE_VALUES = {
    "write": 2,
    "pwrite": 2,
    "pwrite64": 2,
    "fwrite": 1,
    "fputs": 1,
    "fputc": 1,
    "fprintf": 3,
    "vfprintf": 3,
    "send": 2,
    "sendto": 2,
    "sendmsg": 2,
    "ioctl": 3,
    "msync": 1,
}

COPY_OUTPUT_SOURCES = {
    "memcpy": (1, (2,)),
    "memmove": (1, (2,)),
    "strcpy": (1, (2,)),
    "strncpy": (1, (2,)),
    "strcat": (1, (1, 2)),
    "strncat": (1, (1, 2)),
    "sprintf": (1, (2, 3)),
    "snprintf": (1, (3, 4)),
    "vsprintf": (1, (2, 3)),
    "vsnprintf": (1, (3, 4)),
}

LOWER_NVRAM_GET_FUNCS = {name.lower() for name in NVRAM_GET_FUNCS}
LOWER_NVRAM_SET_FUNCS = {name.lower() for name in NVRAM_SET_FUNCS}


def _clean_name(name: str) -> str:
    name = str(name or "").split("@", 1)[0]
    for prefix in (".plt.", "j_", "imp_"):
        if name.startswith(prefix):
            name = name[len(prefix) :]
    if name.startswith("."):
        name = name[1:]
    return name


def _addr(value: int) -> str:
    return f"0x{int(value):08X}"


class _FunctionAnalyzer:

    def __init__(self, cfunc, func_ea: int):
        self.cfunc = cfunc
        self.func_ea = func_ea
        self.param_by_var: Dict[int, int] = {}
        self.pointer_params: Set[int] = set()
        self.var_deps: Dict[int, Set[str]] = defaultdict(set)
        self.mem_output_deps: Dict[str, Set[str]] = defaultdict(set)
        self.return_deps: Set[str] = set()
        self.calls: Dict[str, Dict[str, Any]] = {}
        self.global_sources: Set[str] = set()
        self.global_writes: Dict[str, Set[str]] = defaultdict(set)
        self.global_write_keys: Set[str] = set()
        self._badaddr_counter = 0
        self._call_ids_by_object: Dict[int, int] = {}

        arguments = list(cfunc.arguments)
        self.param_count = len(arguments)
        slots_by_name: Dict[str, List[int]] = defaultdict(list)
        for slot, argument in enumerate(arguments, 1):
            slots_by_name[str(argument.name or "")].append(slot)
            try:
                argument_type = argument.type()
                is_pointer = bool(argument_type.is_ptr() or argument_type.is_array())
                type_text = str(argument_type)
            except Exception:
                is_pointer = False
                type_text = ""
            if is_pointer or "*" in type_text or "[" in type_text:
                self.pointer_params.add(slot)

        assigned_slots: Set[int] = set()
        for index, lvar in enumerate(cfunc.get_lvars()):
            if not lvar.is_arg_var:
                continue
            candidates = [
                value
                for value in slots_by_name.get(str(lvar.name or ""), [])
                if value not in assigned_slots
            ]
            if candidates:
                slot = candidates[0]
            else:
                remaining = [
                    value for value in range(1, self.param_count + 1)
                    if value not in assigned_slots
                ]
                if not remaining:
                    continue
                slot = remaining[0]
            assigned_slots.add(slot)
            self.param_by_var[index] = slot
            self.var_deps[index].add(f"arg:{slot}")

    def boundary_facts(self) -> Set[str]:
        facts = {"ret"}
        for param in range(1, self.param_count + 1):
            facts.add(f"arg:{param}")
            if param in self.pointer_params:
                facts.add(f"mem:{param}")
        return facts

    def return_shape(self) -> Tuple[str, bool]:
        try:
            return_type = self.cfunc.type.get_rettype()
            type_text = str(return_type)
            return type_text, bool(return_type.is_ptr() or "*" in type_text)
        except Exception:
            return "", False

    def _global_token(self, expr) -> Optional[str]:
        if expr is None or expr.op != hr.cot_obj:
            return None
        try:
            segment = ida_segment.getseg(expr.obj_ea)
            name = ida_segment.get_segm_name(segment) if segment else ""
        except Exception:
            segment = None
            name = ""
        lower = str(name or "").lower()
        writable = {section.lower() for section in DATA_SECTIONS} | {
            ".data",
            "data",
            ".bss",
            "bss",
            ".sdata",
            ".sbss",
            "sdata",
            "sbss",
            "common",
            ".common",
        }
        if lower in writable or lower.startswith(".sdata") or lower.startswith(".sbss"):
            return f"storage:{int(expr.obj_ea):X}"
        try:
            write = int(getattr(ida_segment, "SEGPERM_WRITE", 2))
            execute = int(getattr(ida_segment, "SEGPERM_EXEC", 1))
            perm = int(segment.perm) if segment is not None else 0
        except Exception:
            return None
        if segment is not None and (perm & write) and not (perm & execute):
            if lower not in {".rodata", "rodata", ".text", "extern", ".extern"}:
                return f"storage:{int(expr.obj_ea):X}"
        return None

    def _call_target(self, expr) -> Tuple[int, str]:
        if expr is None or expr.op != hr.cot_call or expr.x is None:
            return idaapi.BADADDR, ""
        if expr.x.op != hr.cot_obj:
            return idaapi.BADADDR, ""
        ea = int(expr.x.obj_ea)
        raw = ida_funcs.get_func_name(ea) or idc.get_name(ea) or ""
        return ea, raw or _clean_name(raw)

    def _call_id(self, expr) -> str:
        ea, name = self._call_target(expr)
        site = int(expr.ea) if expr.ea != idaapi.BADADDR else -1
        if site < 0:
            object_id = id(expr)
            marker = self._call_ids_by_object.get(object_id)
            if marker is None:
                self._badaddr_counter += 1
                marker = self._badaddr_counter
                self._call_ids_by_object[object_id] = marker
            site_text = f"bad{marker}"
        else:
            site_text = f"{site:X}"
        return f"{self.func_ea:X}:{site_text}:{ea:X}:{name}"

    def expr_deps(self, expr, depth: int = 0) -> Set[str]:
        if expr is None or depth > 40:
            return set()
        op = expr.op
        if op == hr.cot_var:
            return set(self.var_deps.get(int(expr.v.idx), set()))
        if op == hr.cot_obj:
            token = self._global_token(expr)
            return {token} if token else set()
        if op == hr.cot_call:
            return {f"callret:{self._call_id(expr)}"}
        pointer_ops = {
            getattr(hr, name)
            for name in ("cot_ptr", "cot_idx", "cot_memptr", "cot_memref")
            if hasattr(hr, name)
        }
        if op in pointer_ops:
            try:
                base = self.expr_deps(expr.x, depth + 1)
            except Exception:
                base = set()
            converted = {
                f"mem:{fact.split(':', 1)[1]}"
                for fact in base
                if fact.startswith("arg:")
            }
            return converted | {fact for fact in base if not fact.startswith("arg:")}
        deps: Set[str] = set()
        for field in ("x", "y", "z"):
            try:
                child = getattr(expr, field)
            except Exception:
                child = None
            if child is not None:
                deps |= self.expr_deps(child, depth + 1)
        try:
            for item in expr.a:
                deps |= self.expr_deps(item, depth + 1)
        except Exception:
            pass
        return deps

    def _memory_destinations(self, expr) -> Set[str]:
        if expr is None:
            return set()
        token = self._global_token(expr)
        if token:
            return {token}
        pointer_ops = {
            getattr(hr, name)
            for name in ("cot_ptr", "cot_idx", "cot_memptr", "cot_memref")
            if hasattr(hr, name)
        }
        if expr.op not in pointer_ops:
            return set()
        dependencies = self.expr_deps(expr)
        return {
            fact
            for fact in dependencies
            if fact.startswith(("mem:", "storage:"))
        }

    def _call_memory_destinations(self, expr) -> Set[str]:
        if expr is None:
            return set()
        token = self._global_token(expr)
        if token:
            return {token}
        result: Set[str] = set()
        for fact in self.expr_deps(expr):
            if fact.startswith("arg:"):
                result.add(f"mem:{fact.split(':', 1)[1]}")
            elif fact.startswith(("mem:", "storage:")):
                result.add(fact)
        return result

    @staticmethod
    def _as_argument_facts(values: Iterable[str]) -> Set[str]:
        result = set()
        for fact in values:
            if fact.startswith(("arg:", "mem:")):
                result.add(f"arg:{fact.split(':', 1)[1]}")
        return result

    def _apply_call_effects(self, expr) -> bool:
        _, name = self._call_target(expr)
        spec = COPY_OUTPUT_SOURCES.get(canonical_name(name).lower())
        if spec is None:
            return False
        destination_index, source_indexes = spec
        arguments = list(expr.a)
        if destination_index > len(arguments):
            return False
        destination_expr = arguments[destination_index - 1]
        destinations = self._call_memory_destinations(destination_expr)
        dependencies: Set[str] = set()
        for index in source_indexes:
            if index <= len(arguments):
                dependencies |= self.expr_deps(arguments[index - 1])
        changed = False
        for destination in destinations:
            target = (
                self.global_writes[destination]
                if destination.startswith("storage:")
                else self.mem_output_deps[destination]
            )
            before = len(target)
            target |= dependencies
            changed |= len(target) != before
        if any(value.startswith("storage:") for value in destinations):
            keys = self._as_argument_facts(self.expr_deps(destination_expr))
            before = len(self.global_write_keys)
            self.global_write_keys |= keys
            changed |= len(self.global_write_keys) != before
        return changed

    def _literal(self, expr) -> Optional[str]:
        if expr is None:
            return None
        while expr.op == hr.cot_cast:
            expr = expr.x
        if expr.op == hr.cot_str:
            try:
                return str(expr.string)
            except Exception:
                return "<string>"
        if expr.op == hr.cot_obj:
            try:
                raw = idc.get_strlit_contents(int(expr.obj_ea))
                if raw:
                    return raw.decode("utf-8", errors="replace")
            except Exception:
                pass
        if expr.op == hr.cot_num:
            try:
                return str(int(expr.n._value))
            except Exception:
                return "<number>"
        return None

    def _register_call(self, expr) -> None:
        callee_ea, callee_name = self._call_target(expr)
        if not callee_name and callee_ea == idaapi.BADADDR:
            return
        call_id = self._call_id(expr)
        args = list(expr.a)
        record = self.calls.setdefault(
            call_id,
            {
                "id": call_id,
                "callee_ea": callee_ea,
                "callee_name": callee_name,
                "callsite": _addr(expr.ea) if expr.ea != idaapi.BADADDR else "",
                "args": [],
            },
        )
        record["args"] = [
            {
                "deps": sorted(self.expr_deps(arg)),
                "literal": self._literal(arg),
            }
            for arg in args
        ]

    def solve(self) -> None:
        analyzer = self

        class PassVisitor(hr.ctree_visitor_t):
            def __init__(self):
                super().__init__(hr.CV_FAST)
                self.changed = False

            def visit_expr(self, expr):
                if expr.op == hr.cot_asg:
                    deps = analyzer.expr_deps(expr.y)
                    if expr.x.op == hr.cot_var:
                        target = analyzer.var_deps[int(expr.x.v.idx)]
                        before = len(target)
                        target |= deps
                        self.changed |= len(target) != before
                    destinations = analyzer._memory_destinations(expr.x)
                    for destination in destinations:
                        target = (
                            analyzer.global_writes[destination]
                            if destination.startswith("storage:")
                            else analyzer.mem_output_deps[destination]
                        )
                        before = len(target)
                        target |= deps
                        self.changed |= len(target) != before
                    if any(value.startswith("storage:") for value in destinations):
                        before = len(analyzer.global_write_keys)
                        analyzer.global_write_keys |= analyzer._as_argument_facts(
                            analyzer.expr_deps(expr.x)
                        )
                        self.changed |= len(analyzer.global_write_keys) != before
                if expr.op == hr.cot_call:
                    analyzer._register_call(expr)
                    self.changed |= analyzer._apply_call_effects(expr)
                return 0

            def visit_insn(self, insn):
                if insn.op == hr.cit_return and insn.creturn.expr is not None:
                    before = len(analyzer.return_deps)
                    analyzer.return_deps |= analyzer.expr_deps(insn.creturn.expr)
                    self.changed |= len(analyzer.return_deps) != before
                return 0

        for _ in range(max(4, len(self.cfunc.get_lvars()) + 2)):
            visitor = PassVisitor()
            visitor.apply_to(self.cfunc.body, None)
            if not visitor.changed:
                break
        final = PassVisitor()
        final.apply_to(self.cfunc.body, None)
        for dependencies in [self.return_deps, *self.mem_output_deps.values()]:
            self.global_sources |= {d for d in dependencies if d.startswith("storage:")}

    def _boundary_deps(self, values: Iterable[str]) -> Set[str]:
        return {
            value
            for value in values
            if value.startswith(("arg:", "mem:"))
        }

    def _pointer_facts(self) -> Set[str]:
        facts = {f"arg:{slot}" for slot in self.pointer_params}
        facts |= {f"mem:{slot}" for slot in self.pointer_params}
        if facts:
            return facts
        facts = {fact for fact in self.boundary_facts() if fact.startswith(("arg:", "mem:"))}
        if facts:
            return facts
        return {f"arg:{index}" for index in range(1, self.param_count + 1)}

    def _modeled_syscall(self, name: str) -> str:
        return syscall_name(name)

    def function_terminals(
        self, internal_addrs: Set[int]
    ) -> Tuple[Dict[str, List[str]], Dict[str, List[str]]]:
        get_terms: Dict[str, Set[str]] = defaultdict(set)
        set_terms: Dict[str, Set[str]] = defaultdict(set)
        outputs = {"ret": self.return_deps, **self.mem_output_deps}

        for output, dependencies in outputs.items():
            if dependencies & self.global_sources:
                get_terms["result"].add(output)
                key_dependencies = self._as_argument_facts(dependencies)
                if output.startswith("mem:"):
                    key_dependencies.discard(f"arg:{output.split(':', 1)[1]}")
                get_terms["key"] |= key_dependencies
        for dependencies in self.global_writes.values():
            set_terms["value"] |= self._boundary_deps(dependencies)
        if self.global_writes and not set_terms["value"]:
            set_terms["value"] |= self._pointer_facts()
        set_terms["key"] |= self.global_write_keys

        SOURCE_MAP = {}
        SETTER_MAP = {}

        read_names = {name.lower() for name in PERSISTENT_READ_FUNCS} | {
            name.lower() for name in SOURCE_MAP
        } | STRONG_READ
        write_names = {name.lower() for name in PERSISTENT_WRITE_FUNCS} | {
            name.lower() for name in SETTER_MAP
        } | STRONG_WRITE | STDIO_WRITE
        called: Set[str] = set()
        char_device = False
        for call_id, call in self.calls.items():
            name = call["callee_name"]
            lower = self._modeled_syscall(name)
            called.add(lower)
            args = call["args"]
            is_syscall = lower in (read_names | write_names | FILE_OPEN | CHAR_MAP)
            is_internal = int(call["callee_ea"]) in internal_addrs and not is_syscall
            for argument in args:
                if is_char_device_path(str(argument.get("literal") or "")):
                    char_device = True
            if lower in read_names and not is_internal:
                cfg = SOURCE_MAP.get(name)
                is_config_read = cfg is not None or lower in LOWER_NVRAM_GET_FUNCS
                if is_config_read and getattr(cfg, "buf_fill", False):
                    key_param = 0
                else:
                    key_param = int(getattr(cfg, "key_param", 1) or 1) if is_config_read else 0
                if 0 < key_param <= len(args) and is_config_read:
                    get_terms["key"] |= self._boundary_deps(args[key_param - 1]["deps"])
                fallback_out = GENERIC_READ_OUTPUTS.get(lower, 0)
                returns_value = bool(getattr(cfg, "returns_value", fallback_out == 0))
                out_param = int(getattr(cfg, "tainted_param", fallback_out) or 0)
                source_token = f"callret:{call_id}"
                if returns_value:
                    for output, dependencies in outputs.items():
                        if source_token in dependencies:
                            get_terms["result"].add(output)
                elif 0 < out_param <= len(args):
                    attached = self._boundary_deps(args[out_param - 1]["deps"])
                    if not attached:
                        attached = self._pointer_facts()
                    for fact in attached:
                        param = fact.split(":", 1)[1]
                        get_terms["result"].add(f"mem:{param}" if fact.startswith("arg:") else fact)
                    if source_token in self.return_deps:
                        get_terms["result"].add("ret")
            if lower in write_names and not is_internal:
                cfg = SETTER_MAP.get(name)
                is_config_write = cfg is not None or lower in LOWER_NVRAM_SET_FUNCS
                key_param = int(getattr(cfg, "key_param", 1) or 1) if is_config_write else 0
                value_param = int(
                    getattr(cfg, "value_param", GENERIC_WRITE_VALUES.get(lower, 2)) or 0
                )
                if value_param > len(args) > 0:
                    value_param = len(args)
                if 0 < key_param <= len(args) and is_config_write:
                    set_terms["key"] |= self._boundary_deps(args[key_param - 1]["deps"])
                if 0 < value_param <= len(args):
                    value_deps = set(args[value_param - 1]["deps"])
                    attached = self._boundary_deps(value_deps)
                    strong = lower in STRONG_WRITE or (
                        lower in STDIO_WRITE and bool(called & FILE_OPEN)
                    )
                    if not attached and (
                        strong
                        or any(dep.startswith("storage:") for dep in value_deps)
                        or char_device
                    ):
                        attached = self._pointer_facts()
                    set_terms["value"] |= attached

        file_write = bool(called & STDIO_WRITE) and bool(called & FILE_OPEN)
        mapped = bool(called & CHAR_MAP) and (
            bool(called & (FILE_OPEN | {"ioctl"})) or char_device
        )
        if (file_write or mapped or char_device) and not set_terms["value"]:
            set_terms["value"] |= self._pointer_facts()
        if (mapped or char_device or bool(called & STRONG_READ)) and not get_terms["result"]:
            if any(
                self._modeled_syscall(call["callee_name"]) in STRONG_READ
                for call in self.calls.values()
            ) and ("ret" in self.boundary_facts() or self.return_shape()[1]):
                get_terms["result"].add("ret")
            get_terms["result"] |= {
                fact for fact in self.boundary_facts() if fact.startswith("mem:")
            }

        return (
            {role: sorted(facts) for role, facts in get_terms.items()},
            {role: sorted(facts) for role, facts in set_terms.items()},
        )

    def _transfer_payload(self, call: Mapping[str, Any]) -> Tuple[set, set, set]:
        outputs = {"ret": self.return_deps, **self.mem_output_deps}
        down = set()
        up = set()
        constants = set()
        for index, arg in enumerate(call["args"], 1):
            callee_arg = f"arg:{index}"
            for fact in self._boundary_deps(arg["deps"]):
                down.add((fact, callee_arg))
                if fact.startswith("arg:"):
                    caller_param = fact.split(":", 1)[1]
                    down.add((f"mem:{caller_param}", f"mem:{index}"))
                    up.add((f"mem:{index}", f"mem:{caller_param}"))
            if arg.get("literal") is not None:
                constants.add((callee_arg, str(arg["literal"])))
        return_token = f"callret:{call['id']}"
        for output, dependencies in outputs.items():
            if return_token in dependencies:
                up.add(("ret", output))
        return down, up, constants

    def edge_records(
        self,
        complexity_by_addr: Mapping[int, int],
        addr_by_name: Mapping[str, int],
    ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
        records: List[Dict[str, Any]] = []
        external: List[Dict[str, Any]] = []
        for call_id, call in self.calls.items():
            raw_callee_ea = int(call["callee_ea"])
            callee_ea = raw_callee_ea
            callee_name = str(call.get("callee_name") or "")
            resolved_local = callee_ea in complexity_by_addr
            if not resolved_local:
                mapped = addr_by_name.get(canonical_name(callee_name))
                if mapped is not None and mapped in complexity_by_addr:
                    callee_ea = int(mapped)
                    resolved_local = True
            down, up, constants = self._transfer_payload(call)
            payload = {
                "callsite": call["callsite"],
                "down": [
                    {"caller": caller, "callee": callee}
                    for caller, callee in sorted(down)
                ],
                "up": [
                    {"callee": callee, "caller": caller}
                    for callee, caller in sorted(up)
                ],
                "constants": [
                    {"callee": callee, "value": value}
                    for callee, value in sorted(constants)
                ],
            }
            # Internal thunks (e.g. j_nvram_get in IDA 9.3) whose canonical
            # target resolves to a local definition in this binary must emit
            # a local call edge instead of an external_call boundary.
            local = resolved_local and (
                not looks_like_import_name(callee_name) or callee_ea != raw_callee_ea
            )
            if not local:
                external.append(
                    {
                        "id": call_id,
                        "callee_name": callee_name,
                        "callee_addr": _addr(int(call.get("callee_ea") or 0)),
                        **payload,
                    }
                )
                continue
            records.append(
                {
                    "id": call_id,
                    "caller": _addr(self.func_ea),
                    "callee": _addr(callee_ea),
                    "caller_complexity": int(complexity_by_addr.get(self.func_ea, 1)),
                    "callee_complexity": int(complexity_by_addr.get(callee_ea, 1)),
                    **payload,
                }
            )
        return records, external


class FlowSummaryExtractor:
    def __init__(self, output_dir: str):
        self.output_dir = Path(output_dir)

    def _callgraph(self) -> Dict[str, Any]:
        path = self.output_dir / "callgraph.json"
        return json.loads(path.read_text(encoding="utf-8"))

    def _atomic_tags(self) -> Dict[str, Dict[str, Any]]:
        path = self.output_dir / "atomic_tags.json"
        if not path.exists():
            return {}
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError, TypeError):
            return {}
        return {
            str(item.get("addr") or ""): item
            for item in document.get("functions", []) or []
            if isinstance(item, Mapping) and item.get("addr")
        }

    def extract_all(self) -> Dict[str, Any]:
        if not IDA_AVAILABLE:
            raise RuntimeError("FlowSummaryExtractor must run inside IDA")
        idaapi.auto_wait()
        callgraph = self._callgraph()
        tag_by_addr = self._atomic_tags()
        raw_by_addr = {
            int(str(item["addr"]), 16): item
            for item in callgraph.get("functions", []) or []
            if item.get("addr")
        }
        local_raw_by_addr = {
            ea: item
            for ea, item in raw_by_addr.items()
            if classify_from_record(item) == KIND_LOCAL
        }
        complexity_by_addr = {
            ea: max(1, int((item.get("complexity") or {}).get("cyclomatic", 1)))
            for ea, item in local_raw_by_addr.items()
        }
        addr_by_name = {
            _clean_name(str(item.get("name") or "")): ea
            for ea, item in local_raw_by_addr.items()
            if item.get("name")
        }
        functions: List[Dict[str, Any]] = []
        edges: List[Dict[str, Any]] = []
        failures: List[Dict[str, str]] = []
        for ea, raw in raw_by_addr.items():
            if classify_from_record(raw) != KIND_LOCAL:
                continue
            try:
                cfunc = hr.decompile(ea)
            except Exception as exc:
                cfunc = None
                failures.append({"addr": _addr(ea), "name": raw.get("name", ""), "error": str(exc)})
            if cfunc is None:
                tag = tag_by_addr.get(_addr(ea), {})
                functions.append(
                    {
                        "addr": _addr(ea),
                        "name": raw.get("name", _addr(ea)),
                        "complexity": raw.get("complexity", {}),
                        "boundary_facts": [],
                        "get_terminals": {},
                        "set_terminals": {},
                        "atomic_tag": tag.get("tag", ""),
                        "atomic_reason": tag.get("reason", ""),
                        "local_flows": {},
                        "decompiled": False,
                    }
                )
                continue
            analyzer = _FunctionAnalyzer(cfunc, ea)
            analyzer.solve()
            return_type, return_pointer = analyzer.return_shape()
            tag = tag_by_addr.get(_addr(ea), {})
            get_terminals, set_terminals = analyzer.function_terminals(
                set(complexity_by_addr)
            )
            store_calls = []
            for call in analyzer.calls.values():
                lower = syscall_name(call.get("callee_name") or "")
                if lower not in (STRONG_READ | STRONG_WRITE | STDIO_WRITE | FILE_OPEN | CHAR_MAP):
                    continue
                store_calls.append(
                    {
                        "callee_name": call.get("callee_name") or "",
                        "callee_ea": _addr(int(call.get("callee_ea") or 0)),
                        "args": call.get("args") or [],
                    }
                )
            record = {
                "addr": _addr(ea),
                "name": raw.get("name", _addr(ea)),
                "complexity": raw.get("complexity", {}),
                "boundary_facts": sorted(analyzer.boundary_facts()),
                "get_terminals": get_terminals,
                "set_terminals": set_terminals,
                "atomic_tag": tag.get("tag", ""),
                "atomic_reason": tag.get("reason", ""),
                "local_flows": {
                    "param_count": analyzer.param_count,
                    "pointer_params": sorted(analyzer.pointer_params),
                    "return_type": return_type,
                    "return_pointer": return_pointer,
                    "return_deps": sorted(analyzer.return_deps),
                    "memory_outputs": {
                        output: sorted(dependencies)
                        for output, dependencies in analyzer.mem_output_deps.items()
                    },
                    "global_writes": {
                        storage: sorted(dependencies)
                        for storage, dependencies in analyzer.global_writes.items()
                    },
                    "global_write_keys": sorted(analyzer.global_write_keys),
                    "store_calls": store_calls,
                },
                "decompiled": True,
            }
            local_edges, external_calls = analyzer.edge_records(
                complexity_by_addr, addr_by_name
            )
            record["external_calls"] = external_calls
            apply_store_terminals(record)
            functions.append(record)
            edges.extend(local_edges)

        document = {
            "schema_version": "1.0",
            "binary_name": callgraph.get("binary_name", idc.get_root_filename()),
            "binary_path": callgraph.get("binary_path", ida_nalt.get_input_file_path()),
            "summary_kind": "threshold_independent_boundary_flow",
            "functions": functions,
            "edges": edges,
            "decompiler_failures": failures,
            "statistics": {
                "functions": len(functions),
                "edges": len(edges),
                "decompiler_failures": len(failures),
            },
        }
        path = self.output_dir / "fblg_flow_summaries.json"
        path.write_text(json.dumps(document, indent=2, ensure_ascii=False), encoding="utf-8")
        return document
