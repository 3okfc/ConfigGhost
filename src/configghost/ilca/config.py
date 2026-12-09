"""Exploitable LCA Analyzer Stage 1 (BGPC): write-side CAF signatures and CFG/interprocedural parameters."""

from dataclasses import dataclass


@dataclass(frozen=True)
class SetterConfig:
    name: str
    key_param: int = 1
    value_param: int = 2
    key_constant: str = ""


def _builtin_setter_configs():
    return [
        SetterConfig(name)
        for name in [
    "nvram_set", "nvram_safe_set", "acosNvramConfig_set", "bcm_nvram_set",
    "envram_set", "wlcsm_nvram_set", "dni_nvram_set", "PTI_nvram_set",
    "config_set", "acosNvramConfig_write", "acosNvramConfig_bset",
    "nvram_set_r", "apmib_set", "apmib_setDef", "sobj_set_string",
    "xmldbc_set_wb", "SetValue", "SetIntValue", "nv_set", "uci_set",
        ]
    ]


def _merge_setter_configs(primary, fallback):
    merged = list(primary)
    seen = {cfg.name for cfg in merged}
    for cfg in fallback:
        if cfg.name not in seen:
            merged.append(cfg)
            seen.add(cfg.name)
    return merged


def _load_setter_configs():
    builtins = _builtin_setter_configs()
    try:
        from ..taint.xlsx_config_loader import load_setter_functions
        loaded = load_setter_functions()
    except Exception as exc:
        print(f"[ILCA][WARN] failed to load setter Excel config: {exc}")
        loaded = []

    if not loaded:
        return builtins

    excel_setters = [
        SetterConfig(item.name, item.key_param, item.value_param)
        for item in loaded
    ]
    return _merge_setter_configs(excel_setters, builtins)


SETTER_CONFIGS = _load_setter_configs()
SETTER_APIS = [cfg.name for cfg in SETTER_CONFIGS]
SETTER_MAP = {cfg.name: cfg for cfg in SETTER_CONFIGS}

NORETURN_FUNCTIONS = {
    "exit", "_exit", "abort", "_Exit",
    "__assert_fail", "__stack_chk_fail",
    "err", "errx", "longjmp", "_longjmp",
}

ENTRY_POINT_NAMES = {
    "main", "_start", "start", "__libc_start_main",
}

MAX_INTERPROC_DEPTH = 40

POSTDOM_ITERATION_FACTOR = 3
