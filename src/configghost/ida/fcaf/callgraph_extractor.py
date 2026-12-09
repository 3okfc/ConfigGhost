#!/usr/bin/env python3
"""CAF Identifier Stage 3 (FBLG): extracts resolved call graphs and McCabe cyclomatic complexity kappa(f) in IDA Pro."""

import json
import os
import sys
from datetime import datetime
from collections import OrderedDict
from typing import Dict, List, Set, Optional

_script_dir = os.path.dirname(os.path.abspath(__file__))
_src_dir = os.path.dirname(_script_dir)
if _src_dir not in sys.path:
    sys.path.insert(0, _src_dir)

try:
    from configghost.ida.utils import ensure_dir, format_addr, print_info, print_warning
    from configghost.ida.constants import FEATURE_ORDER
    from configghost.fblg.import_boundary import (
        KIND_IMPORT,
        KIND_LOCAL,
        KIND_THUNK,
        canonical_name,
        is_plt_segment,
        is_stdlib_name,
        looks_like_import_name,
    )
except ImportError:
    FEATURE_ORDER = [
        'basic_block_count', 'has_loops', 'parameter_count', 'library_call_count',
        'param_controls_loop', 'param_controls_branch', 'param_to_behavior_funcs',
        'param_contains_string', 'network_funcs_count', 'file_funcs_count',
        'memory_funcs_count', 'string_funcs_count', 'cyclomatic_complexity',
        'local_var_count', 'global_var_count', 'const_ref_count'
    ]

    def ensure_dir(dirpath):
        if dirpath:
            os.makedirs(dirpath, exist_ok=True)
        return True

    def format_addr(addr, width=8):
        return f"0x{addr:0{width}X}"

    def print_info(msg):
        print(f"[INFO] {msg}")

    def print_warning(msg):
        print(f"[WARNING] {msg}")

    KIND_IMPORT = "external_import"
    KIND_LOCAL = "local_definition"
    KIND_THUNK = "internal_thunk"

    def canonical_name(name):
        value = str(name or "").split("@", 1)[0]
        for prefix in (".plt.", "j_", "imp_"):
            if value.startswith(prefix):
                value = value[len(prefix):]
        return value.lstrip(".")

    def is_plt_segment(seg_name):
        return str(seg_name or "") in {
            ".plt", ".plt.got", ".plt.sec", ".MIPS.stubs", "extern", ".extern", ".idata"
        } or str(seg_name or "").lower().startswith(".plt")

    def is_stdlib_name(name):
        return canonical_name(name).lower().lstrip("_") in {
            "printf", "sprintf", "snprintf", "fprintf", "memcmp", "memcpy", "memset",
            "strcpy", "strncpy", "strlen", "strcmp", "strncmp", "strcat", "strncat",
            "sscanf", "malloc", "free", "realloc", "ferror", "strchr", "strtok",
        }

    def looks_like_import_name(name):
        raw = str(name or "")
        return raw.startswith((".", "j_", "imp_", ".plt."))

try:
    import idaapi
    import idautils
    import idc
    import ida_funcs
    import ida_gdl
    import ida_segment
    import ida_nalt
    import ida_name
    import ida_auto
    import ida_xref
    import ida_ida
    IDA_AVAILABLE = True
except ImportError:
    IDA_AVAILABLE = False


class CallGraphExtractor:

    def __init__(self, output_dir: Optional[str] = None):
        self.output_dir = output_dir
        self.binary_name = ""
        self.binary_path = ""
        self.architecture = ""
        self.output_data = {}
        self.func_addr_map = {}
        self.addr_func_map = {}
        self._initialized = False

    def initialize(self) -> bool:
        if not IDA_AVAILABLE:
            print("[ERROR] IDA Pro modules not available")
            return False

        if self._initialized:
            return True

        ida_auto.auto_wait()

        self.binary_path = ida_nalt.get_input_file_path()
        self.binary_name = os.path.basename(self.binary_path)

        self.architecture = self._get_architecture()

        for func_ea in idautils.Functions():
            func_name = self.get_function_name(func_ea)
            self.func_addr_map[func_name] = func_ea
            self.addr_func_map[func_ea] = func_name

        print_info(f"Binary: {self.binary_name}")
        print_info(f"Architecture: {self.architecture}")
        print_info(f"Total functions in map: {len(self.func_addr_map)}")

        self._initialized = True
        return True

    def _get_architecture(self) -> str:
        try:
            proc_name = None
            try:
                proc_name = ida_ida.inf_get_procname()
            except (AttributeError, TypeError):
                try:
                    proc_name = idaapi.cvar.inf.procname
                except (AttributeError, TypeError):
                    try:
                        info = idaapi.get_inf_structure()
                        proc_name = info.procname
                    except (AttributeError, TypeError):
                        try:
                            proc_name = idc.get_inf_attr(idc.INF_PROCNAME)
                        except (AttributeError, TypeError):
                            pass

            if proc_name:
                return proc_name.lower()
        except Exception:
            pass
        return "unknown"

    def load_features(self, output_dir: str) -> bool:
        output_path = os.path.join(output_dir, "output.json")
        if os.path.exists(output_path):
            with open(output_path, 'r', encoding='utf-8') as f:
                self.output_data = json.load(f)
            print_info(f"Loaded features from {output_path}")
            return True
        self.output_data = {}
        print_info("Skipping features (output.json absent; sibling similarity disabled)")
        return False

    def get_function_name(self, func_ea: int) -> str:
        name = ida_funcs.get_func_name(func_ea)
        if not name:
            name = ida_name.get_name(func_ea)
        if not name:
            name = f"sub_{func_ea:X}"
        return name

    def classify_function(self, func_ea: int) -> str:
        func_name = self.get_function_name(func_ea)
        seg = ida_segment.getseg(func_ea)
        seg_name = ida_segment.get_segm_name(seg) if seg else ""
        if is_plt_segment(seg_name) or looks_like_import_name(func_name):
            target = self.resolve_thunk(func_ea)
            if target != func_ea:
                target_name = self.get_function_name(target)
                target_seg = ida_segment.getseg(target)
                target_seg_name = ida_segment.get_segm_name(target_seg) if target_seg else ""
                if not is_plt_segment(target_seg_name) and not looks_like_import_name(target_name):
                    if "nvram" in target_name.lower() or not is_stdlib_name(target_name):
                        return KIND_THUNK
            return KIND_IMPORT
        if is_stdlib_name(func_name) and "nvram" not in func_name.lower():
            func = ida_funcs.get_func(func_ea)
            if func and (func.flags & idaapi.FUNC_LIB):
                return KIND_IMPORT
        func = ida_funcs.get_func(func_ea)
        if func and (func.flags & idaapi.FUNC_THUNK):
            target = self.resolve_thunk(func_ea)
            if target != func_ea and target != idaapi.BADADDR:
                target_name = self.get_function_name(target)
                target_seg = ida_segment.getseg(target)
                target_seg_name = ida_segment.get_segm_name(target_seg) if target_seg else ""
                if is_plt_segment(target_seg_name) or looks_like_import_name(target_name):
                    return KIND_IMPORT
                return KIND_THUNK
        return KIND_LOCAL

    def is_library_function(self, func_ea: int) -> bool:
        return self.classify_function(func_ea) == KIND_IMPORT

    def should_skip_function(self, func_ea: int) -> bool:
        if self.classify_function(func_ea) != KIND_LOCAL:
            return True

        func = ida_funcs.get_func(func_ea)
        if func:
            size = func.end_ea - func.start_ea
            if size < 2:
                return True
            if func.start_ea == func.end_ea:
                return True

        return False

    def get_basic_blocks(self, func_ea: int) -> List:
        func = ida_funcs.get_func(func_ea)
        if not func:
            return []
        try:
            flow_chart = ida_gdl.FlowChart(func)
            return list(flow_chart)
        except Exception:
            return []

    def count_instructions(self, func_ea: int) -> int:
        count = 0
        func = ida_funcs.get_func(func_ea)
        if func:
            for head in idautils.Heads(func.start_ea, func.end_ea):
                if idc.is_code(idc.get_full_flags(head)):
                    count += 1
        return count

    def calculate_complexity(self, func_ea: int) -> Dict:
        blocks = self.get_basic_blocks(func_ea)

        basic_blocks = len(blocks)
        instructions = self.count_instructions(func_ea)

        nodes = basic_blocks
        edges = 0
        adjacency = {int(bb.start_ea): set() for bb in blocks}
        for bb in blocks:
            source = int(bb.start_ea)
            for successor in bb.succs():
                target = int(successor.start_ea)
                edges += 1
                adjacency.setdefault(source, set()).add(target)
                adjacency.setdefault(target, set()).add(source)

        components = 0
        unseen = set(adjacency)
        while unseen:
            components += 1
            work = [unseen.pop()]
            while work:
                current = work.pop()
                for neighbor in adjacency.get(current, set()):
                    if neighbor in unseen:
                        unseen.remove(neighbor)
                        work.append(neighbor)
        cyclomatic = max(1, edges - nodes + 2 * components)

        return {
            "basic_blocks": basic_blocks,
            "instructions": instructions,
            "components": components,
            "cyclomatic": cyclomatic
        }

    def get_callers(self, func_ea: int) -> List[int]:
        return self._get_callers_recursive(func_ea, set())

    def _get_callers_recursive(self, func_ea: int, visited: Set[int]) -> List[int]:
        if func_ea in visited:
            return []
        visited.add(func_ea)

        callers = set()

        for xref in idautils.XrefsTo(func_ea, 0):
            if xref.type in [ida_xref.fl_CN, ida_xref.fl_CF, ida_xref.fl_JN, ida_xref.fl_JF]:
                caller_func = ida_funcs.get_func(xref.frm)
                caller_ea = None

                if caller_func:
                    caller_ea = caller_func.start_ea
                else:
                    for func_ea_check in idautils.Functions():
                        func_check = ida_funcs.get_func(func_ea_check)
                        if func_check and func_check.start_ea <= xref.frm < func_check.end_ea:
                            caller_ea = func_ea_check
                            break

                if caller_ea:
                    resolved_target = self.resolve_thunk(caller_ea)
                    if resolved_target == func_ea and caller_ea != func_ea:
                         thunk_callers = self._get_callers_recursive(caller_ea, visited)
                         callers.update(set(thunk_callers))
                    else:
                        if not self.is_library_function(caller_ea):
                            callers.add(caller_ea)

        return list(callers)

    def resolve_thunk(self, ea: int) -> int:
        try:
            mnem = idc.print_insn_mnem(ea).lower()
            if mnem in ['b', 'b.w', 'jmp', 'j', 'br']: 
                if idc.get_operand_type(ea, 0) in [idc.o_near, idc.o_mem]:
                    target = idc.get_operand_value(ea, 0)
                    if ida_segment.getseg(target):
                        return target

            func = ida_funcs.get_func(ea)
            if func and (func.flags & idaapi.FUNC_THUNK):
                 for head in idautils.Heads(func.start_ea, func.end_ea):
                     if idc.is_code(idc.get_full_flags(head)):
                         for xref in idautils.XrefsFrom(head, 0):
                             if xref.type in [ida_xref.fl_CN, ida_xref.fl_CF, ida_xref.fl_JN, ida_xref.fl_JF]:
                                 target_func = ida_funcs.get_func(xref.to)
                                 if target_func and target_func.start_ea != func.start_ea:
                                     return target_func.start_ea

        except:
            pass
        return ea

    def get_callees(self, func_ea: int) -> List[int]:
        callees = set()
        func = ida_funcs.get_func(func_ea)
        if not func:
            return list(callees)

        for head in idautils.Heads(func.start_ea, func.end_ea):
            if idc.is_code(idc.get_full_flags(head)):
                for xref in idautils.XrefsFrom(head, 0):
                    if xref.type in [ida_xref.fl_CN, ida_xref.fl_CF, ida_xref.fl_JN, ida_xref.fl_JF]:
                        callee_func = ida_funcs.get_func(xref.to)
                        callee_ea = None

                        if callee_func:
                            callee_ea = callee_func.start_ea
                        else:
                            if xref.to in self.addr_func_map:
                                callee_ea = xref.to
                            else:
                                for func_ea_check in idautils.Functions():
                                    if func_ea_check == xref.to:
                                        callee_ea = xref.to
                                        break

                        if callee_ea:
                            resolved_ea = self.resolve_thunk(callee_ea)

                            if not self.is_library_function(resolved_ea):
                                callees.add(resolved_ea)

        return list(callees)

    def get_features_for_function(self, func_name: str) -> Optional[List]:
        key = f"{func_name}@{self.binary_name}"
        if key in self.output_data:
            return self.output_data[key]
        return None

    def extract_all(self, output_dir: Optional[str] = None) -> Dict:
        if not self.initialize():
            return {}

        if output_dir is None:
            output_dir = self.output_dir
        if output_dir is None:
            output_dir = os.path.join(os.path.dirname(os.path.dirname(_script_dir)), 'outputs')

        ensure_dir(output_dir)


        self.load_features(output_dir)

        callgraph_data = {
            "binary_name": self.binary_name,
            "binary_path": self.binary_path,
            "extraction_time": datetime.now().isoformat(),
            "architecture": self.architecture,
            "tool": "IDA Pro",
            "extraction_method": "XrefsTo/XrefsFrom",
            "feature_order": list(FEATURE_ORDER),
            "functions": []
        }

        functions = list(idautils.Functions())
        total_funcs = len(functions)
        processed = 0
        skipped = 0

        print_info(f"Total functions: {total_funcs}")
        print_info("Starting callgraph extraction...")

        for i, func_ea in enumerate(functions):
            if self.should_skip_function(func_ea):
                skipped += 1
                continue

            func_name = self.get_function_name(func_ea)

            try:
                complexity = self.calculate_complexity(func_ea)

                callers = self.get_callers(func_ea)
                callees = self.get_callees(func_ea)

                features = self.get_features_for_function(func_name)

                kind = self.classify_function(func_ea)
                func_info = OrderedDict([
                    ("addr", f"0x{func_ea:08X}"),
                    ("name", func_name),
                    ("kind", kind),
                    ("is_thunk", kind == KIND_THUNK),
                    ("is_external", kind == KIND_IMPORT),
                    ("is_import", kind == KIND_IMPORT),
                    ("complexity", OrderedDict([
                        ("basic_blocks", complexity["basic_blocks"]),
                        ("instructions", complexity["instructions"]),
                        ("components", complexity["components"]),
                        ("cyclomatic", complexity["cyclomatic"])
                    ])),
                    ("features", features),
                    ("callers", [f"0x{addr:08X}" for addr in callers]),
                    ("callees", [f"0x{addr:08X}" for addr in callees])
                ])

                callgraph_data["functions"].append(func_info)
                processed += 1

                if (i + 1) % 100 == 0:
                    print_info(f"Processed {i + 1}/{total_funcs} functions...")

            except Exception as e:
                print_warning(f"Failed to process {func_name}: {e}")
                skipped += 1

        callgraph_data["statistics"] = {
            "total_functions": total_funcs,
            "processed_functions": processed,
            "skipped_functions": skipped
        }

        callgraph_path = os.path.join(output_dir, "callgraph.json")

        try:
            with open(callgraph_path, 'w', encoding='utf-8') as f:
                json.dump(callgraph_data, f, indent=2, ensure_ascii=False)
            print_info(f"Saved callgraph.json to {callgraph_path}")
        except Exception as e:
            print_warning(f"Error saving callgraph.json: {e}")
            raise

        print_info(f"Callgraph extraction completed! Processed: {processed}, Skipped: {skipped}")

        return callgraph_data


def main():
    if not IDA_AVAILABLE:
        print("[ERROR] This script must be run within IDA Pro")
        return

    output_dir = os.environ.get('FCI_OUTPUT_DIR')
    if not output_dir:
        script_dir = os.path.dirname(os.path.abspath(__file__))
        project_dir = os.path.dirname(os.path.dirname(script_dir))
        output_dir = os.path.join(project_dir, "outputs")
    ensure_dir(output_dir)

    extractor = CallGraphExtractor(output_dir)
    extractor.extract_all()

    try:
        if hasattr(idaapi, 'cvar') and idaapi.cvar.batch:
            idc.qexit(0)
    except Exception:
        pass


if __name__ == "__main__":
    main()
