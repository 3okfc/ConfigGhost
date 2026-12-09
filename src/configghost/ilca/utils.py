"""IDA Pro decompilation and call-argument helpers for BGPC."""

import ida_funcs
import ida_name
import ida_segment
import idaapi
import idc


def log(msg: str, level: str = "INFO"):
    print(f"[ILCA][{level}] {msg}")


def get_func_by_name(name: str):
    ea = ida_name.get_name_ea(idaapi.BADADDR, name)
    if ea == idaapi.BADADDR:
        return None
    return ida_funcs.get_func(ea)


def is_in_rodata(ea: int) -> bool:
    seg = ida_segment.getseg(ea)
    if not seg:
        return False
    seg_name = ida_segment.get_segm_name(seg).lower()
    if any(x in seg_name for x in [".rodata", ".rdata", ".const", "rodata"]):
        return True
    return (seg.perm & ida_segment.SEGPERM_WRITE) == 0


def get_string_at(ea: int):
    str_type = idc.get_str_type(ea)
    if str_type is not None and str_type >= 0:
        return idc.get_strlit_contents(ea, -1, str_type)

    if is_in_rodata(ea):
        first_byte = idc.get_wide_byte(ea)
        if 0x20 <= first_byte < 0x7F:
            chars = []
            for i in range(256):
                b = idc.get_wide_byte(ea + i)
                if b == 0:
                    break
                if b < 0x20 or b >= 0x7F:
                    return None
                chars.append(b)
            if chars:
                return bytes(chars)
    return None


def decode_string(raw) -> str:
    if raw is None:
        return ""
    if isinstance(raw, bytes):
        return raw.decode("utf-8", errors="replace")
    return str(raw)
