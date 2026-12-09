#!/usr/bin/env python3
"""CAF Identifier Stage 3 (FBLG): tags functions with atomic read/write storage behaviors (Get-Tag, Set-Tag, Null-Tag)."""

import os
import sys
from datetime import datetime
from typing import Dict, List, Set, Optional, Tuple

_script_dir = os.path.dirname(os.path.abspath(__file__))
_src_dir = os.path.dirname(_script_dir)
if _src_dir not in sys.path:
    sys.path.insert(0, _src_dir)

try:
    from configghost.ida.utils import (
        save_json, ensure_dir, format_addr,
        print_info, print_warning, print_success
    )
    from configghost.ida.constants import (
        PERSISTENT_WRITE_FUNCS, PERSISTENT_READ_FUNCS, LOG_FUNCS,
        NETWORK_FUNCS, FILE_FUNCS, MEMORY_FUNCS
    )
except ImportError:
    PERSISTENT_WRITE_FUNCS = {
        'nvram_set', 'nvram_bufset', 'nvram_commit', 'nvram_safe_set',
        'setenv', 'putenv', 'config_set', 'cfg_set', 'write_config',
        'write', 'fwrite', 'fputs', 'fputc', 'fprintf',
        'send', 'sendto', 'sendmsg', 'ioctl'
    }
    PERSISTENT_READ_FUNCS = {
        'nvram_get', 'nvram_bufget', 'nvram_safe_get', 'nvram_get_int',
        'getenv', 'config_get', 'cfg_get', 'read_config',
        'read', 'fread', 'fgets', 'fgetc', 'fscanf',
        'recv', 'recvfrom', 'recvmsg'
    }
    LOG_FUNCS = {
        'printf', 'puts', 'putchar', 'perror',
        'syslog', 'openlog', 'closelog', 'debug', 'log'
    }
    NETWORK_FUNCS = {'socket', 'bind', 'listen', 'accept', 'connect', 'send', 'recv'}
    FILE_FUNCS = {'open', 'close', 'read', 'write', 'fopen', 'fclose'}
    MEMORY_FUNCS = {'malloc', 'free', 'memcpy', 'memset'}

    def save_json(data, filepath, indent=2, ensure_ascii=False, encoding='utf-8'):
        import json
        os.makedirs(os.path.dirname(filepath) or '.', exist_ok=True)
        with open(filepath, 'w', encoding=encoding) as f:
            json.dump(data, f, indent=indent, ensure_ascii=ensure_ascii)
        return True

    def ensure_dir(dirpath):
        if dirpath:
            os.makedirs(dirpath, exist_ok=True)
        return True

    def format_addr(addr, width=8):
        return f"0x{addr:0{width}X}"

    def print_info(msg):
        print(f"[*] {msg}")

    def print_warning(msg):
        print(f"[!] {msg}")

    def print_success(msg):
        print(f"[+] {msg}")

try:
    import idaapi
    import idautils
    import idc
    import ida_funcs
    import ida_segment
    import ida_nalt
    import ida_name
    import ida_auto
    import ida_xref
    import ida_hexrays
    import ida_typeinf
    IDA_AVAILABLE = True
except ImportError:
    IDA_AVAILABLE = False


class TaintAnalyzer:

    def __init__(self, cfunc, config_funcs_helper):
        self.cfunc = cfunc
        self.config_funcs = config_funcs_helper
        self.tainted_vars: Set[str] = set()
        self.storage_tainted_vars: Set[str] = set()
        self.param_to_storage = False
        self.storage_to_return = False

        for arg in cfunc.arguments:
            if arg.name:
                self.tainted_vars.add(arg.name)

    def analyze(self) -> Tuple[bool, bool]:
        if not IDA_AVAILABLE:
            return False, False

        try:
            visitor = TaintVisitor(self)
            visitor.apply_to(self.cfunc.body, None)
        except Exception:
            pass

        return self.param_to_storage, self.storage_to_return


class TaintVisitor(ida_hexrays.ctree_visitor_t):

    def __init__(self, analyzer: TaintAnalyzer):
        ida_hexrays.ctree_visitor_t.__init__(self, ida_hexrays.CV_FAST)
        self.analyzer = analyzer

    def _get_var_name(self, expr) -> Optional[str]:
        if expr.op == ida_hexrays.cot_var and expr.v:
            return str(expr.v.getv().name)
        return None

    def _is_persistent_storage_ref(self, expr) -> bool:
        if expr.op == ida_hexrays.cot_obj:
            seg = ida_segment.getseg(expr.obj_ea)
            if seg:
                seg_name = ida_segment.get_segm_name(seg)
                if seg_name in ['.data', '.bss', 'data', 'bss', '.rodata', 'rodata', 'const']:
                    return True
        elif expr.op == ida_hexrays.cot_ptr:
            return True
        return False

    def visit_expr(self, expr) -> int:
        if expr.op == ida_hexrays.cot_asg:
            self._handle_assignment(expr)
        elif expr.op == ida_hexrays.cot_call:
            self._handle_call(expr)

        return 0

    def _handle_assignment(self, expr):
        dest_name = self._get_var_name(expr.x)
        src_name = self._get_var_name(expr.y)

        if src_name and src_name in self.analyzer.tainted_vars and dest_name:
            self.analyzer.tainted_vars.add(dest_name)

        if src_name and src_name in self.analyzer.storage_tainted_vars and dest_name:
            self.analyzer.storage_tainted_vars.add(dest_name)

        if self._is_persistent_storage_ref(expr.x):
            if src_name and src_name in self.analyzer.tainted_vars:
                self.analyzer.param_to_storage = True
        elif expr.x.op == ida_hexrays.cot_ptr:
            if src_name and src_name in self.analyzer.tainted_vars:
                self.analyzer.param_to_storage = True

    def _handle_call(self, expr):
        callee_ea = idaapi.BADADDR
        if expr.x and expr.x.op == ida_hexrays.cot_obj:
            callee_ea = expr.x.obj_ea

        callee_name = self.analyzer.config_funcs.get_function_name(callee_ea).lower()

        lower_write_funcs = {f.lower() for f in PERSISTENT_WRITE_FUNCS}
        if callee_name in lower_write_funcs:
            if expr.a:
                for arg_expr in expr.a:
                    arg_name = self._get_var_name(arg_expr)
                    if arg_name and arg_name in self.analyzer.tainted_vars:
                        self.analyzer.param_to_storage = True
                        break

        lower_read_funcs = {f.lower() for f in PERSISTENT_READ_FUNCS}
        if callee_name in lower_read_funcs:
            pass

    def visit_insn(self, ins) -> int:
        if ins.op == ida_hexrays.cit_return:
            ret_expr = ins.creturn.expr
            if ret_expr:
                if self._is_persistent_storage_ref(ret_expr):
                    self.analyzer.storage_to_return = True

                ret_var_name = self._get_var_name(ret_expr)
                if ret_var_name and ret_var_name in self.analyzer.storage_tainted_vars:
                    self.analyzer.storage_to_return = True

                if ret_expr.op == ida_hexrays.cot_call:
                    callee_ea = idaapi.BADADDR
                    if ret_expr.x and ret_expr.x.op == ida_hexrays.cot_obj:
                        callee_ea = ret_expr.x.obj_ea
                    callee_name = self.analyzer.config_funcs.get_function_name(callee_ea).lower()
                    lower_read_funcs = {f.lower() for f in PERSISTENT_READ_FUNCS}
                    if callee_name in lower_read_funcs:
                        self.analyzer.storage_to_return = True

        return 0


class AtomicBehaviorTagger:

    def __init__(self, output_dir: Optional[str] = None,
                 use_dataflow_analysis: bool = True):
        self.output_dir = output_dir
        self.use_dataflow_analysis = use_dataflow_analysis
        self.binary_name = ""
        self.binary_path = ""
        self.decompiler_available = False
        self._initialized = False

        self._library_funcs: Set[int] = set()
        self._func_names: Dict[int, str] = {}

    def initialize(self) -> bool:
        if not IDA_AVAILABLE:
            print("[ERROR] IDA Pro modules not available")
            return False

        if self._initialized:
            return True

        ida_auto.auto_wait()

        self.binary_path = ida_nalt.get_input_file_path()
        self.binary_name = os.path.basename(self.binary_path)

        try:
            if ida_hexrays.init_hexrays_plugin():
                self.decompiler_available = True
        except Exception:
            pass

        self._identify_library_functions()

        print_info(f"Binary: {self.binary_name}")
        print_info(f"Decompiler: {'Available' if self.decompiler_available else 'Not Available'}")
        print_info(f"Dataflow analysis: {'Enabled' if self.use_dataflow_analysis else 'Disabled'}")

        self._initialized = True
        return True

    def _identify_library_functions(self):
        self._library_funcs.clear()

        for func_ea in idautils.Functions():
            func = ida_funcs.get_func(func_ea)
            if not func:
                continue

            if func.flags & idaapi.FUNC_THUNK:
                self._library_funcs.add(func_ea)
                continue

            seg = ida_segment.getseg(func_ea)
            if seg:
                seg_name = ida_segment.get_segm_name(seg)
                if seg_name in ['.plt', '.plt.got', '.plt.sec', 'extern', '.idata']:
                    self._library_funcs.add(func_ea)

    def is_library_function(self, func_ea: int) -> bool:
        return func_ea in self._library_funcs

    def get_function_name(self, func_ea: int) -> str:
        if func_ea in self._func_names:
            return self._func_names[func_ea]

        name = ida_funcs.get_func_name(func_ea)
        if not name:
            name = ida_name.get_name(func_ea)
        if not name:
            name = f"sub_{func_ea:X}"

        self._func_names[func_ea] = name
        return name

    def get_parameter_count(self, func_ea: int) -> int:
        tinfo = ida_typeinf.tinfo_t()
        if ida_nalt.get_tinfo(tinfo, func_ea):
            if tinfo.is_func():
                func_data = ida_typeinf.func_type_data_t()
                if tinfo.get_func_details(func_data):
                    return func_data.size()

        if self.decompiler_available:
            try:
                cfunc = ida_hexrays.decompile(func_ea)
                if cfunc:
                    return len(cfunc.arguments)
            except Exception:
                pass

        return 0

    def get_callees(self, func_ea: int) -> List[int]:
        callees = []
        func = ida_funcs.get_func(func_ea)
        if not func:
            return callees

        for head in idautils.Heads(func.start_ea, func.end_ea):
            if idc.is_code(idc.get_full_flags(head)):
                for xref in idautils.XrefsFrom(head, 0):
                    if xref.type in [ida_xref.fl_CN, ida_xref.fl_CF]:
                        callees.append(xref.to)
        return list(set(callees))

    def has_behavior_functions(self, func_ea: int) -> bool:
        callee_names = []
        for callee in self.get_callees(func_ea):
            name = self.get_function_name(callee).lower()
            callee_names.append(name)

        behavior_funcs = NETWORK_FUNCS | FILE_FUNCS | MEMORY_FUNCS
        lower_behavior = {f.lower() for f in behavior_funcs}

        for name in callee_names:
            if name in lower_behavior:
                return True

        return False

    def tag_function(self, func_ea: int) -> Tuple[str, str, Dict]:
        func_name = self.get_function_name(func_ea)
        details = {}

        name_lower = func_name.lower()
        if ('get' in name_lower or 'read' in name_lower) and 'set' not in name_lower:
            return "Get-Tag", "name_contains_get", details
        if 'set' in name_lower and 'get' not in name_lower:
            return "Set-Tag", "name_contains_set", details
        if name_lower.lstrip("_").startswith("encode"):
            return "Null-Tag", "encoding_helper", details

        param_count = self.get_parameter_count(func_ea)
        details['parameter_count'] = param_count

        if param_count == 0:
            return "Null-Tag", "no_parameters", details

        if not self.has_behavior_functions(func_ea):
            return "Null-Tag", "no_behavior_functions", details

        single_param = (param_count == 1)

        tinfo = ida_typeinf.tinfo_t()
        if ida_nalt.get_tinfo(tinfo, func_ea):
            if tinfo.is_func():
                func_data = ida_typeinf.func_type_data_t()
                if tinfo.get_func_details(func_data):
                    ret_type = str(func_data.rettype)
                    details['return_type'] = ret_type

                    if param_count > 0 and ('char *' in ret_type or 'char*' in ret_type):
                        return "Get-Tag", "returns_char_pointer_with_params", details

        if self.use_dataflow_analysis and self.decompiler_available:
            try:
                cfunc = ida_hexrays.decompile(func_ea)
                if cfunc:
                    analyzer = TaintAnalyzer(cfunc, self)
                    param_to_storage, storage_to_return = analyzer.analyze()

                    details['taint_param_to_storage'] = param_to_storage
                    details['taint_storage_to_return'] = storage_to_return

                    if param_to_storage and not single_param:
                        return "Set-Tag", "dataflow_param_to_storage", details

                    if storage_to_return:
                        return "Get-Tag", "dataflow_storage_to_return", details
            except Exception:
                pass

        return "Null-Tag", "default", details

    def extract_all(self, output_dir: Optional[str] = None) -> Dict:
        if not self.initialize():
            return {}

        if output_dir is None:
            output_dir = self.output_dir
        if output_dir is None:
            output_dir = os.path.join(os.path.dirname(os.path.dirname(_script_dir)), 'outputs')

        ensure_dir(output_dir)

        functions = list(idautils.Functions())
        total = len(functions)

        print_info(f"Total functions: {total}")
        print_info("Starting atomic behavior tagging...")

        try:
            import ida_ida
            architecture = ida_ida.inf_get_procname().lower()
        except Exception:
            architecture = "unknown"

        tag_data = {
            "binary_name": self.binary_name,
            "binary_path": self.binary_path,
            "extraction_time": datetime.now().isoformat(),
            "architecture": architecture,
            "tool": "IDA Pro",
            "decompiler_used": self.decompiler_available,
            "tag_definitions": {
                "Set-Tag": "parameter flow reaches a memory write or persistent store",
                "Get-Tag": "return value or out-parameter comes from storage or global state",
                "Null-Tag": "no useful parameter passing or explicit data-flow interaction"
            },
            "statistics": {},
            "functions": []
        }

        set_count = 0
        get_count = 0
        null_count = 0

        for i, func_ea in enumerate(functions):
            if self.is_library_function(func_ea):
                continue

            func_name = self.get_function_name(func_ea)

            try:
                tag, reason, details = self.tag_function(func_ea)

                tag_data["functions"].append({
                    "addr": format_addr(func_ea),
                    "name": func_name,
                    "tag": tag,
                    "reason": reason,
                    "details": details
                })

                if tag == "Set-Tag":
                    set_count += 1
                elif tag == "Get-Tag":
                    get_count += 1
                else:
                    null_count += 1

            except Exception as e:
                print_warning(f"Failed to tag {func_name}: {e}")

            if (i + 1) % 100 == 0:
                print_info(f"Processed {i + 1}/{total} functions...")

        processed = set_count + get_count + null_count
        skipped = total - processed
        tag_data["statistics"] = {
            "total_functions": total,
            "processed_functions": processed,
            "skipped_functions": skipped,
            "set_tag_count": set_count,
            "get_tag_count": get_count,
            "null_tag_count": null_count
        }

        tag_path = os.path.join(output_dir, "atomic_tags.json")
        save_json(tag_data, tag_path)
        print_success(f"Saved atomic_tags.json to {tag_path}")

        print_info(f"Tagging completed! Set: {set_count}, Get: {get_count}, Null: {null_count}")

        return tag_data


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

    tagger = AtomicBehaviorTagger(output_dir, use_dataflow_analysis=True)
    tagger.extract_all()

    try:
        if hasattr(idaapi, 'cvar') and idaapi.cvar.batch:
            idc.qexit(0)
    except Exception:
        pass


if __name__ == "__main__":
    main()
