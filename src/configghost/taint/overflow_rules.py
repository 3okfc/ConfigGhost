"""Exploitable LCA Analyzer Stage 2 (SGEC): format-string, buffer-fill, and length-bound safety rules for memory-corruption sinks."""

from __future__ import annotations

import re
from typing import List, Sequence

UNBOUNDED_BUFFER_SOURCE_CAPS = {
    "GetValue": 1500,
}

UNBOUNDED_SOURCE_SMALL_DEST = 16
UNBOUNDED_SOURCE_MIN_DEST = 5

SELF_OVERFLOW_SKIP_KEY_PARTS = frozenset({
    "enable", "disable", "enabled", "disabled",
    "flag", "mode", "type", "status", "state", "en",
    "max", "min", "manual",
})
_ENABLE_SUFFIX_KEEP = frozenset({
    "token", "listen", "open", "when", "then", "len", "hidden",
})

_SSCANF_CONV = re.compile(
    r"%(?:%|(?P<width>\d+)?(?P<flags>[lLh]*?)(?P<spec>s|c|\[(?:\^)?[^\]]*\]|[diouxXeEfFgGpn]))"
)
_SPRINTF_SPEC = re.compile(
    r"%[-+0 #]*\d*\.?\d*(?:l{0,2}|h{1,2}|z|j|t)?([diouxXeEfFgGaAcspn%])"
)
_INTEGER_SPECS = frozenset("diouxX")


def unbounded_sscanf_dest_indexes(fmt: str) -> List[int]:
    if not fmt:
        return []
    dest_idx = 0
    unbounded: List[int] = []
    for match in _SSCANF_CONV.finditer(fmt):
        if match.group(0) == "%%":
            continue
        spec = match.group("spec") or ""
        width = match.group("width")
        is_string = spec == "s" or spec.startswith("[")
        if is_string and not width:
            unbounded.append(dest_idx)
        dest_idx += 1
    return unbounded


def sprintf_specs(fmt: str) -> List[str]:
    if not fmt:
        return []
    return [spec for spec in _SPRINTF_SPEC.findall(fmt) if spec != "%"]


def sprintf_tainted_args_are_integer(fmt: str, tainted_vararg_indexes: Sequence[int]) -> bool:
    specs = sprintf_specs(fmt)
    if not specs or not tainted_vararg_indexes:
        return False
    for index in tainted_vararg_indexes:
        if index < 0 or index >= len(specs):
            return False
        if specs[index] not in _INTEGER_SPECS:
            return False
    return True


def integer_use_suppresses_unbounded_overflow(is_buf_fill: bool, is_integer: bool) -> bool:
    if is_buf_fill:
        return False
    return is_integer


def buf_fill_reports_overflow(
    has_length: bool,
    is_fixed_stack_array: bool,
    dest_size: int,
) -> bool:
    return (not has_length) and is_fixed_stack_array and dest_size > 0


def is_unbounded_source_self_overflow(
    source_func: str,
    dest_size: int,
    source_key: str = "",
    is_array: bool = True,
) -> bool:
    if source_func not in UNBOUNDED_BUFFER_SOURCE_CAPS:
        return False
    if not is_array:
        return False
    if dest_size < UNBOUNDED_SOURCE_MIN_DEST:
        return False
    cap = UNBOUNDED_BUFFER_SOURCE_CAPS[source_func]
    if dest_size >= UNBOUNDED_SOURCE_SMALL_DEST or dest_size >= cap:
        return False
    if source_key and _self_overflow_skip_key(source_key):
        return False
    return True


def looks_like_config_key_format(fmt: str) -> bool:
    if not fmt or len(fmt) > 128:
        return False
    if any(ch.isspace() or ch in "/\\" for ch in fmt):
        return False
    stripped = _SPRINTF_SPEC.sub("", fmt)
    if not any(ch.isalpha() for ch in stripped):
        return False
    if re.search(r"%[-+0 #]*\d*\.?\d*[lLh]*[sc]", fmt):
        return False
    return bool(re.match(r"^[A-Za-z][A-Za-z0-9_%.\\-]*$", fmt))


def _self_overflow_skip_key(key: str) -> bool:
    parts = set(key.lower().replace("-", "_").split("_"))
    parts.update(key.lower().split("."))
    if parts & SELF_OVERFLOW_SKIP_KEY_PARTS:
        return True
    last = key.lower().rsplit(".", 1)[-1]
    last_tokens = set(last.replace("-", "_").split("_"))
    if last.endswith("enable") or last.endswith("enabled"):
        return True
    if last.endswith("en") and last not in _ENABLE_SUFFIX_KEEP:
        return True
    if last.endswith("type") or last.endswith("mode"):
        return True
    if last.startswith("max") or last.startswith("min") or last.endswith("max") or last.endswith("min"):
        return True
    if any(tok.startswith("max") or tok.startswith("min") for tok in last_tokens):
        return True
    if "control" in last_tokens or "hide" in last_tokens:
        return True
    return False


def sprintf_builds_config_key(fmt: str) -> bool:
    if not fmt or any(ch.isspace() or ch in "/\\," for ch in fmt):
        return False
    if "." not in fmt:
        return False
    if re.match(r"^[A-Za-z][A-Za-z0-9_%.\\-]*$", fmt):
        return True
    return bool(re.match(r"^%(?:\d+)?s(?:\.%(?:\d+)?s)+$", fmt))


def nearest_sources_before(sources, sink_addr: int):
    items = list(sources)
    if not items:
        return []
    preceding = [item for item in items if item[2] and sink_addr and item[2] < sink_addr]
    pool = preceding if preceding else items
    best = max(item[2] or 0 for item in pool)
    return [item for item in pool if (item[2] or 0) == best]


def nearest_source_before(sources, sink_addr: int):
    items = nearest_sources_before(sources, sink_addr)
    return items[0] if items else None


def merge_sprintf_into_strcpy(vulns) -> tuple:
    strcpy_at = {}
    for vuln in vulns:
        if (
            vuln.is_vulnerable
            and vuln.vuln_type == "stack_buffer_overflow"
            and vuln.sink_func.split("/")[0] == "strcpy"
        ):
            strcpy_at.setdefault(vuln.func_addr, {})[vuln.sink_addr] = vuln

    folded = set()
    merged = 0
    for vuln in vulns:
        if id(vuln) in folded or not vuln.is_vulnerable:
            continue
        if vuln.vuln_type != "stack_buffer_overflow" or vuln.sink_func != "sprintf":
            continue
        sites = strcpy_at.get(vuln.func_addr)
        if not sites:
            continue
        strcpy_vuln = _strcpy_reached_by_sprintf(vuln.path, sites)
        if strcpy_vuln is None:
            continue
        _fold_sprintf_into_strcpy(strcpy_vuln, vuln)
        folded.add(id(vuln))
        merged += 1
    return [vuln for vuln in vulns if id(vuln) not in folded], merged


def _strcpy_reached_by_sprintf(path, strcpy_at):
    for step in path:
        if getattr(step, "step_type", "") != "Propagation":
            continue
        if step.address not in strcpy_at:
            continue
        if "via strcpy" in (step.description or ""):
            return strcpy_at[step.address]
    return None


def _fold_sprintf_into_strcpy(strcpy_vuln, sprintf_vuln):
    if "sprintf" not in strcpy_vuln.sink_func.split("/"):
        strcpy_vuln.sink_func = f"{strcpy_vuln.sink_func}/sprintf"
    strcpy_vuln.source_key = _join_source_keys(strcpy_vuln.source_key, sprintf_vuln.source_key)
    seen = {(step.address, step.step_type) for step in strcpy_vuln.path}
    for step in sprintf_vuln.path:
        if step.step_type == "Propagation" and step.address == strcpy_vuln.sink_addr:
            continue
        key = (step.address, step.step_type)
        if key in seen:
            continue
        strcpy_vuln.path.append(step)
        seen.add(key)


def _join_source_keys(left, right) -> str:
    keys = []
    for part in ((left or "").split("/") + (right or "").split("/")):
        if part and part not in keys:
            keys.append(part)
    return "/".join(keys)
