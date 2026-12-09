"""CAF Identifier Stage 2 (SAI): orchestrates symbol extraction and LLM semantic-anchor identification across candidate binaries."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Sequence

from ..core.config import LLMConfig
from ..firmware.constants import is_non_config_library, library_stem
from ..firmware.elf import needed_libraries
from ..report.candidates_xlsx import load as load_candidates
from .config_apis import ConfigApiRegistry, imported_config_apis
from .llm import LlmCall, identify_pairs
from .pairs import anchors_from_pairs, merge_anchors
from .symbols import (
    defined_symbol_names,
    extract_function_symbols,
    imported_symbol_names,
    llm_symbol_names,
)

IncludeFn = Callable[[Mapping[str, Any]], bool]
LlmFn = Callable[[Mapping[str, Any], Sequence[str]], bool]


def is_library_component(component: Mapping[str, Any]) -> bool:
    category = str(component.get("category") or "")
    name = str(
        component.get("name")
        or component.get("binary")
        or component.get("rel_path")
        or ""
    )
    return category == "library" or name.endswith(".so") or ".so." in name or bool(
        component.get("is_config_lib")
    )


def needed_library_names(
    component: Mapping[str, Any],
    dependencies: Sequence[Mapping[str, Any]] | None = None,
) -> List[str]:
    path = str(component.get("path") or "")
    names: List[str] = []
    for edge in dependencies or []:
        if str(edge.get("from") or "") != path:
            continue
        if edge.get("excluded"):
            continue
        needed = str(edge.get("needed") or "")
        if needed:
            names.append(needed)
        resolved = str(edge.get("resolved") or "")
        if resolved:
            names.append(Path(resolved).name)
    if names:
        return names
    if path and Path(path).is_file():
        try:
            return list(needed_libraries(Path(path)))
        except Exception:
            return []
    return []


def uses_fblg_library(needed: Iterable[str], fblg_libraries: Iterable[str]) -> bool:
    stems = {library_stem(name) for name in fblg_libraries if name}
    for name in needed:
        if library_stem(name) in stems:
            return True
    return False


def should_llm_analyze(
    component: Mapping[str, Any],
    needed: Sequence[str],
    fblg_libraries: Iterable[str],
) -> bool:
    if is_library_component(component):
        return True
    if not needed:
        return True
    return not uses_fblg_library(needed, fblg_libraries)


def merge_identify_documents(*documents: Mapping[str, Any]) -> Dict[str, Any]:
    merged: Dict[str, Any] = {
        "schema_version": "0.2",
        "stage": "identify",
        "status": "ok",
        "candidates_xlsx": "",
        "filesystem_root": "",
        "model": "",
        "config_pairs": [],
        "config_anchors": [],
        "imported_config_apis": [],
        "binaries": [],
    }
    for document in documents:
        if not document:
            continue
        merged["candidates_xlsx"] = str(document.get("candidates_xlsx") or merged["candidates_xlsx"])
        merged["filesystem_root"] = str(document.get("filesystem_root") or merged["filesystem_root"])
        merged["model"] = str(document.get("model") or merged["model"])
        for key in ("config_pairs", "config_anchors", "imported_config_apis", "binaries"):
            merged[key].extend(list(document.get(key) or []))
    binaries = list(merged["binaries"])
    merged["stats"] = {
        "binaries": len(binaries),
        "with_symbols": sum(1 for item in binaries if item.get("symbol_count", 0) > 0),
        "analyzed": sum(1 for item in binaries if item.get("llm_analyzed")),
        "pair_count": len(merged["config_pairs"]),
        "anchor_count": len(merged["config_anchors"]),
        "imported_api_count": len(merged["imported_config_apis"]),
        "skipped_no_symbols": sum(1 for item in binaries if item.get("error") == "no_function_symbols"),
        "skipped_no_key": sum(1 for item in binaries if item.get("error") == "missing_api_key"),
        "skipped_no_model": sum(1 for item in binaries if item.get("error") == "missing_model"),
        "skipped_blacklisted": sum(1 for item in binaries if item.get("error") == "blacklisted_library"),
        "skipped_uses_fblg_lib": sum(
            1 for item in binaries if item.get("error") == "uses_fblg_library"
        ),
        "salvaged_binaries": sum(1 for item in binaries if item.get("salvaged")),
    }
    return merged


def identify_from_candidates(
    candidates_xlsx: str | Path,
    llm: LLMConfig,
    *,
    llm_call: LlmCall | None = None,
    include_component: IncludeFn | None = None,
    llm_predicate: LlmFn | None = None,
    registry: ConfigApiRegistry | None = None,
    extra_components: Sequence[Mapping[str, Any]] | None = None,
) -> Dict[str, Any]:
    """Run Stage 2 Semantic Anchor Identification across candidate binaries."""
    candidates = load_candidates(candidates_xlsx)
    components: List[Mapping[str, Any]] = list(candidates.get("components") or [])
    if extra_components:
        seen_paths = {str(item.get("path") or "") for item in components if item.get("path")}
        for item in extra_components:
            item_path = str(item.get("path") or "")
            if item_path and item_path in seen_paths:
                continue
            if item_path:
                seen_paths.add(item_path)
            components.append(item)
    binaries: List[Dict[str, Any]] = []
    pairs: List[Dict[str, Any]] = []
    anchors: List[Dict[str, Any]] = []
    imported: List[Dict[str, Any]] = []
    registry = registry or ConfigApiRegistry.builtins()
    pending: List[Dict[str, Any]] = []

    for component in components:
        path = str(component.get("path") or "")
        name = str(component.get("name") or Path(path).name)
        entry: Dict[str, Any] = {
            "binary": name,
            "path": path,
            "rel_path": component.get("rel_path") or "",
            "category": component.get("category") or "",
            "origin": component.get("origin") or "",
            "symbol_count": 0,
            "defined_count": 0,
            "imported_count": 0,
            "llm_analyzed": False,
            "pair_count": 0,
            "anchor_count": 0,
            "imported_api_count": 0,
            "salvaged": False,
            "error": "",
        }
        if include_component is not None and not include_component(component):
            continue
        if is_library_component(component) and is_non_config_library(name):
            entry["error"] = "blacklisted_library"
            binaries.append(entry)
            continue
        if not path or not Path(path).is_file():
            entry["error"] = "missing_file"
            binaries.append(entry)
            continue
        symbols = extract_function_symbols(path)
        defined = defined_symbol_names(symbols)
        imports = imported_symbol_names(symbols)
        entry["symbol_count"] = len(defined)
        entry["defined_count"] = len(defined)
        entry["imported_count"] = len(imports)
        if not defined and not imports:
            entry["error"] = "no_function_symbols"
            binaries.append(entry)
            continue
        named = llm_symbol_names(defined)
        send_llm = True if llm_predicate is None else llm_predicate(component, named)
        pending.append(
            {
                "entry": entry,
                "symbols": symbols,
                "path": path,
                "named": named,
                "send_llm": bool(named and send_llm),
                "skip_fblg": bool(defined and not send_llm),
            }
        )
        binaries.append(entry)

    has_model = bool(str(getattr(llm, "model", "") or "").strip())
    llm_ready = llm_call is not None or (
        has_model and (llm.api_key or llm.allow_unauthenticated)
    )
    llm_jobs = [
        item
        for item in pending
        if item["send_llm"] and llm_ready
    ]
    for item in pending:
        if item["send_llm"] and llm_call is None and not llm.api_key and not llm.allow_unauthenticated:
            item["entry"]["error"] = "missing_api_key"
        elif item["send_llm"] and llm_call is None and not has_model:
            item["entry"]["error"] = "missing_model"
        elif item["skip_fblg"] and not item["send_llm"]:
            item["entry"]["error"] = "uses_fblg_library"

    def _one(item: Dict[str, Any]) -> Dict[str, Any]:
        return identify_pairs(
            item["named"],
            model=llm.model,
            base_url=llm.resolved_base_url,
            api_key=llm.api_key,
            provider=llm.canonical_provider,
            timeout_seconds=llm.timeout_seconds,
            llm_call=llm_call,
            thinking=str(getattr(llm, "thinking", "enabled") or "enabled"),
            reasoning_effort=str(getattr(llm, "reasoning_effort", "high") or ""),
            require_pairs=bool(getattr(llm, "require_pairs", True)),
        )

    outcomes: Dict[int, Dict[str, Any]] = {}
    workers = max(1, int(getattr(llm, "concurrency", 1) or 1))
    if llm_jobs and workers == 1:
        for item in llm_jobs:
            outcomes[id(item)] = _one(item)
    elif llm_jobs:
        with ThreadPoolExecutor(max_workers=min(workers, len(llm_jobs))) as pool:
            futures = {pool.submit(_one, item): item for item in llm_jobs}
            for future in as_completed(futures):
                outcomes[id(futures[future])] = future.result()

    for item in pending:
        entry = item["entry"]
        path = item["path"]
        accepted: List[Dict[str, str]] = []
        local_anchors: List[Dict[str, Any]] = []
        outcome = outcomes.get(id(item))
        if outcome is not None:
            accepted = list(outcome.get("pairs") or [])
            local_anchors = list(outcome.get("anchors") or [])
            entry["llm_analyzed"] = outcome.get("error") is None
            entry["salvaged"] = bool(outcome.get("salvaged"))
            entry["error"] = outcome.get("error") or ""
            local_anchors = merge_anchors(
                local_anchors,
                anchors_from_pairs(accepted, origin="pair"),
            )
        entry["pair_count"] = len(accepted)
        entry["anchor_count"] = len(local_anchors)
        for pair in accepted:
            pairs.append(
                {
                    "binary": entry["binary"],
                    "path": path,
                    "rel_path": entry["rel_path"],
                    "category": entry["category"],
                    "origin": entry["origin"],
                    "get": pair["get"],
                    "set": pair["set"],
                }
            )
        for anchor in local_anchors:
            anchors.append(
                {
                    "binary": entry["binary"],
                    "path": path,
                    "rel_path": entry["rel_path"],
                    "category": entry["category"],
                    "origin": entry["origin"],
                    "name": anchor["name"],
                    "operation": anchor["operation"],
                    "anchor_origin": anchor.get("origin") or "",
                    "defined": True,
                    "confidence": anchor.get("confidence") or "",
                }
            )
            if anchor.get("defined", True):
                registry.publish_from_tree(
                    name=anchor["name"],
                    operation=anchor["operation"],
                    provider=entry["binary"],
                    exported=True,
                )

    for item in pending:
        entry = item["entry"]
        matched = imported_config_apis(item["symbols"], registry)
        entry["imported_api_count"] = len(matched)
        for api in matched:
            imported.append(
                {
                    "binary": entry["binary"],
                    "path": item["path"],
                    "rel_path": entry["rel_path"],
                    "category": entry["category"],
                    "name": api["name"],
                    "operation": api["operation"],
                    "provider": api.get("provider") or "",
                    "key_param": api.get("key_param") or 0,
                    "value_param": api.get("value_param") or 0,
                    "result_channel": api.get("result_channel") or "",
                    "budget": api.get("budget") or 0,
                }
            )

    analyzed = sum(1 for item in binaries if item["llm_analyzed"])
    return {
        "schema_version": "0.2",
        "stage": "identify",
        "status": "ok",
        "candidates_xlsx": str(Path(candidates_xlsx).resolve()),
        "filesystem_root": candidates.get("filesystem_root") or "",
        "model": llm.model,
        "config_pairs": pairs,
        "config_anchors": anchors,
        "imported_config_apis": imported,
        "binaries": binaries,
        "stats": {
            "binaries": len(binaries),
            "with_symbols": sum(1 for item in binaries if item["symbol_count"] > 0),
            "analyzed": analyzed,
            "pair_count": len(pairs),
            "anchor_count": len(anchors),
            "imported_api_count": len(imported),
            "skipped_no_symbols": sum(
                1 for item in binaries if item["error"] == "no_function_symbols"
            ),
            "skipped_no_key": sum(
                1 for item in binaries if item["error"] == "missing_api_key"
            ),
            "skipped_no_model": sum(
                1 for item in binaries if item["error"] == "missing_model"
            ),
            "skipped_blacklisted": sum(
                1 for item in binaries if item["error"] == "blacklisted_library"
            ),
            "skipped_uses_fblg_lib": sum(
                1 for item in binaries if item["error"] == "uses_fblg_library"
            ),
            "salvaged_binaries": sum(1 for item in binaries if item["salvaged"]),
        },
    }
