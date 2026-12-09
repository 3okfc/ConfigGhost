"""Exploitable LCA Analyzer Stage 1 (BGPC): combines BootMust(w) and IsImmutable(x) to classify non-surviving attributes N."""

from __future__ import annotations

from .startup_keys import is_startup_hardcoded_key


def include_in_step2(record: dict) -> bool:
    key = record.get("key")
    if key in (None, "", "unknown"):
        return False
    return bool(record.get("step1_passed"))


def is_config_getter_name(name: str) -> bool:
    leaf = str(name or "").strip().lower()
    if "(" in leaf:
        leaf = leaf.split("(", 1)[0].strip()
    leaf = leaf.split(".")[-1]
    if leaf.startswith("j_"):
        leaf = leaf[2:]
    return "get" in leaf or "read" in leaf


def config_keys_equal(left, right) -> bool:
    first = str(left or "").strip().lower()
    second = str(right or "").strip().lower()
    if not first or not second or first == "unknown" or second == "unknown":
        return False
    return first == second


def step2_value_rejected(records, caller_ea, key) -> bool:
    for record in records:
        if record.get("caller_ea") != caller_ea or record.get("key") != key:
            continue
        if record.get("step1_detail") == "self_readback":
            continue
        if not record.get("step1_passed"):
            return True
    return False


def step3_skip_reason(record: dict) -> str:
    if not record.get("step1_passed"):
        return "skipped_due_to_step1_fail"
    step2 = record.get("step2_passed")
    if not isinstance(step2, bool) or not step2:
        return "skipped_due_to_step2_fail"
    return ""


def apply_startup_key_shortcut(record: dict, *, startup: bool) -> bool:
    if not startup or not record.get("step1_passed"):
        return False
    if not is_startup_hardcoded_key(str(record.get("key") or "")):
        return False
    record["step2_passed"] = True
    record["step2_detail"] = "startup_hardcoded_key"
    record["step3_passed"] = True
    record["step3_detail"] = "startup_hardcoded_key"
    return True


def is_confirmed_volatile(record: dict) -> bool:
    step2 = record.get("step2_passed") if isinstance(record.get("step2_passed"), bool) else False
    return bool(record.get("step1_passed") and step2 and record.get("step3_passed"))
