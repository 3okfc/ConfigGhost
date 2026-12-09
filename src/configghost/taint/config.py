"""Exploitable LCA Analyzer Stage 2 (SGEC): read-side CAF sources, memory-corruption/command-injection sinks, and sanitizers."""

from dataclasses import dataclass
from typing import List, Set, Dict
from enum import Enum


class VulnType(Enum):
    COMMAND_INJECTION = "command_injection"
    STACK_BUFFER_OVERFLOW = "stack_buffer_overflow"


@dataclass(frozen=True)
class SourceConfig:
    name: str
    returns_value: bool = True
    tainted_param: int = 0
    key_param: int = 1
    key_constant: str = ""
    buf_fill: bool = False


@dataclass(frozen=True)
class SinkConfig:
    name: str
    vulnerable_params: tuple
    vuln_type: VulnType


@dataclass(frozen=True)
class BoundedSourceConfig:
    name: str
    key_param: int
    tainted_param: int
    bound_param: int


def _builtin_source_functions() -> List[SourceConfig]:
    return [
    SourceConfig("nvram_get"),
    SourceConfig("nvram_safe_get"),
    SourceConfig("acosNvramConfig_get"),
    SourceConfig("bcm_nvram_get"),
    SourceConfig("envram_get"),
    SourceConfig("wlcsm_nvram_get"),
    SourceConfig("dni_nvram_get"),
    SourceConfig("PTI_nvram_get"),
    SourceConfig("config_get"),
    SourceConfig("nv_get"),
    SourceConfig("uci_get"),
    SourceConfig("acosNvramConfig_read", False, 2),
    SourceConfig("acosNvramConfig_bget", False, 2),
    SourceConfig("nvram_get_r", False, 2),
    SourceConfig("apmib_get", False, 2),
    SourceConfig("apmib_getDef", False, 2),
    SourceConfig("sobj_get_string", False, 2),
    SourceConfig("xmldbc_get_wb", False, 2),
    SourceConfig("GetValue", False, 2),
    SourceConfig("GetIntValue", False, 2),
    SourceConfig("Ini_Conf_Get_Field_Int", False, 4),
    SourceConfig("GetPrivateProfileInteger", True, 0),
    ]


def _merge_source_functions(
    primary: List[SourceConfig],
    fallback: List[SourceConfig],
) -> List[SourceConfig]:
    merged = list(primary)
    seen = {s.name for s in merged}
    for item in fallback:
        if item.name not in seen:
            merged.append(item)
            seen.add(item.name)
    return merged


def _load_source_functions_from_excel() -> List[SourceConfig]:
    builtins = _builtin_source_functions()
    builtin_map = {s.name: s for s in builtins}
    try:
        from .xlsx_config_loader import load_source_functions
        loaded = load_source_functions()
    except Exception as exc:
        print(f"[ConfigGhost][WARN] failed to load source Excel config: {exc}")
        loaded = []

    if not loaded:
        return builtins

    excel_sources = []
    for item in loaded:
        builtin_cfg = builtin_map.get(item.name)
        item_sig = (item.returns_value, item.tainted_param)
        builtin_sig = (builtin_cfg.returns_value, builtin_cfg.tainted_param) if builtin_cfg else None
        if builtin_cfg is not None and not item.matched and item_sig != builtin_sig:
            print(f"[ConfigGhost][WARN] ignoring unmatched Excel override for "
                  f"'{item.name}' (excel={item_sig} vs builtin={builtin_sig}); "
                  f"using built-in definition")
            continue
        excel_sources.append(
            SourceConfig(
                item.name,
                item.returns_value,
                item.tainted_param,
                item.key_param or 0,
                buf_fill=bool(getattr(item, "buf_fill", False)),
            )
        )
    return _merge_source_functions(excel_sources, builtins)


SOURCE_FUNCTIONS: List[SourceConfig] = _load_source_functions_from_excel()

BOUNDED_SOURCE_FUNCTIONS: List[BoundedSourceConfig] = [
    BoundedSourceConfig("xml_get_str", key_param=1, bound_param=2, tainted_param=3),
    BoundedSourceConfig("def_xml_get_str", key_param=1, bound_param=2, tainted_param=3),
    BoundedSourceConfig("CFG_Get", key_param=2, tainted_param=3, bound_param=4),
    BoundedSourceConfig("wlink_uci_get_value", key_param=3, tainted_param=4, bound_param=5),
]
BOUNDED_SOURCE_MAP: Dict[str, BoundedSourceConfig] = {
    s.name: s for s in BOUNDED_SOURCE_FUNCTIONS
}

_bounded_source_names = set(BOUNDED_SOURCE_MAP)
SOURCE_FUNCTIONS = [
    s for s in SOURCE_FUNCTIONS
    if s.name not in _bounded_source_names
]
for _bounded_source in BOUNDED_SOURCE_FUNCTIONS:
    SOURCE_FUNCTIONS.append(SourceConfig(
        _bounded_source.name,
        returns_value=False,
        tainted_param=_bounded_source.tainted_param,
        key_param=_bounded_source.key_param,
    ))

SOURCE_NAMES: Set[str] = {s.name for s in SOURCE_FUNCTIONS}
SOURCE_MAP: Dict[str, SourceConfig] = {s.name: s for s in SOURCE_FUNCTIONS}

INTEGER_SOURCE_FUNCTIONS: Set[str] = {
    "nvram_get_int",
    "xml_get_int",
    "GetIntValue",
    "Ini_Conf_Get_Field_Int",
    "GetPrivateProfileInteger",
    "Get_Private_Profile_Int",
}

CMDI_SINKS: List[SinkConfig] = [
    SinkConfig("system", (1,), VulnType.COMMAND_INJECTION),
    SinkConfig("system2", (1,), VulnType.COMMAND_INJECTION),
    SinkConfig("system3", (1,), VulnType.COMMAND_INJECTION),
    SinkConfig("popen", (1,), VulnType.COMMAND_INJECTION),
    SinkConfig("execve", (1,), VulnType.COMMAND_INJECTION),
    SinkConfig("execv", (1,), VulnType.COMMAND_INJECTION),
    SinkConfig("execvp", (1,), VulnType.COMMAND_INJECTION),
    SinkConfig("execl", (1,), VulnType.COMMAND_INJECTION),
    SinkConfig("execlp", (1,), VulnType.COMMAND_INJECTION),
    SinkConfig("execle", (1,), VulnType.COMMAND_INJECTION),
    SinkConfig("do_system", (1,), VulnType.COMMAND_INJECTION),
    SinkConfig("twsystem", (1,), VulnType.COMMAND_INJECTION),
    SinkConfig("exec_cmd", (1,), VulnType.COMMAND_INJECTION),
    SinkConfig("doSystem", (1,), VulnType.COMMAND_INJECTION),
    SinkConfig("do_cmd", (1,), VulnType.COMMAND_INJECTION),
    SinkConfig("exec_command", (1,), VulnType.COMMAND_INJECTION),
    SinkConfig("do_cmd2", (1,), VulnType.COMMAND_INJECTION),
    SinkConfig("___system", (1,), VulnType.COMMAND_INJECTION),
    SinkConfig("bstar_system", (1,), VulnType.COMMAND_INJECTION),
    SinkConfig("doSystemCmd", (1,), VulnType.COMMAND_INJECTION),
    SinkConfig("doShell", (1,), VulnType.COMMAND_INJECTION),
    SinkConfig("CsteSystem", (1,), VulnType.COMMAND_INJECTION),
    SinkConfig("ExeCmd", (1,), VulnType.COMMAND_INJECTION),
    SinkConfig("ExecShell", (1,), VulnType.COMMAND_INJECTION),
    SinkConfig("exec_shell_popen", (1,), VulnType.COMMAND_INJECTION),
    SinkConfig("tp_systemEx", (1,), VulnType.COMMAND_INJECTION),
    SinkConfig("bl_do_system", (1,), VulnType.COMMAND_INJECTION),
    SinkConfig("jhl_system", (1,), VulnType.COMMAND_INJECTION),
]

OVERFLOW_SINKS: List[SinkConfig] = [
    SinkConfig("strcpy", (2,), VulnType.STACK_BUFFER_OVERFLOW),
    SinkConfig("strcat", (2,), VulnType.STACK_BUFFER_OVERFLOW),
    SinkConfig("gets", (1,), VulnType.STACK_BUFFER_OVERFLOW),
    SinkConfig("sprintf", (3,), VulnType.STACK_BUFFER_OVERFLOW),
    SinkConfig("safe_strncpy", (2,), VulnType.STACK_BUFFER_OVERFLOW),
    SinkConfig("my_strncpy", (2,), VulnType.STACK_BUFFER_OVERFLOW),
    SinkConfig("overlapping_strcpy", (2,), VulnType.STACK_BUFFER_OVERFLOW),
    SinkConfig("strncpy_IFNAMSIZ", (2,), VulnType.STACK_BUFFER_OVERFLOW),
    SinkConfig("mDNSPlatformMemCopy", (2,), VulnType.STACK_BUFFER_OVERFLOW),
]

ALL_SINKS = CMDI_SINKS + OVERFLOW_SINKS
SINK_NAMES: Set[str] = {s.name for s in ALL_SINKS}
SINK_MAP: Dict[str, SinkConfig] = {s.name: s for s in ALL_SINKS}

PROPAGATION_FUNCTIONS: Set[str] = {
    "sprintf", "snprintf", "vsprintf", "vsnprintf",
    "safe_snprintf", "my_safe_snprintf", "my_snprintf", "dni_snprintf",
    "strcpy", "strncpy", "strcat", "strncat",
    "strlcpy", "strlcat",
    "memcpy", "memmove",
}

BOUNDED_COPY_FUNCTIONS: Set[str] = {
    "strncpy", "strncat", "snprintf", "vsnprintf",
    "safe_snprintf", "my_safe_snprintf", "my_snprintf", "dni_snprintf",
    "strlcpy", "strlcat",
}

INTEGER_CONVERSION_FUNCTIONS: Set[str] = {
    "atoi", "atol", "atoll",
    "strtol", "strtoul", "strtoll", "strtoull",
    "strtod", "strtof",
}

SANITIZER_FUNCTIONS: Set[str] = {
    "inet_ntoa",
    "inet_ntop",
    "cgi_escapeshellarg",
    "escapeshellarg",
}
