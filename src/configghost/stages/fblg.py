"""Stage wrapper for CAF Identifier Stage 3 (FBLG): phased library-first recovery and cross-binary export propagation."""

from __future__ import annotations

import json
import os
import re
from collections import defaultdict
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from ..fcaf.config_apis import ConfigApiRegistry, imported_config_apis
from ..fcaf.identify import (
    identify_from_candidates,
    is_library_component,
    merge_identify_documents,
    needed_library_names,
    should_llm_analyze,
)
from ..fcaf.llm import LlmCall
from ..fcaf.symbols import extract_function_symbols
from ..core.artifacts import save_json
from ..core.config import AppConfig
from ..core.timing import Stopwatch
from ..fblg.service import (
    DOWNWARD_RULE,
    publish_confirmed_exports,
    recover_for_binary,
    recover_from_summary,
    upward_rule_description,
)
from ..firmware.boot_model import normalize, resolve_firmware_link
from ..firmware.candidates import is_library_name
from ..firmware.constants import SKIP_DIRS, is_busybox_name, is_non_config_library
from ..firmware.elf import is_elf
from ..ida.runner import analyze_binary, find_ida
from ..report import fblg_xlsx, pairs_xlsx
from ..report.candidates_xlsx import load as load_candidates
from ..report.pairs_xlsx import load as load_pairs

IncludeFn = Callable[[Mapping[str, Any]], bool]

_QNAP_EXCLUDED_FBLG_LIBRARIES = frozenset(
    {
        "libulinux_ini.so",
        "libulinux_storage.so.0.0",
    }
)


def _safe_name(name: str, rel_path: str) -> str:
    raw = rel_path or name or "binary"
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", raw).strip("_")
    return cleaned or "binary"


def _is_library(component: Mapping[str, Any]) -> bool:
    return is_library_component(component)


def _is_qnap_firmware(candidates: Mapping[str, Any]) -> bool:
    for field in ("model", "firmware", "input", "filesystem_root"):
        value = str(candidates.get(field) or "").strip()
        if not value:
            continue
        if value.lower() == "qnap":
            return True
        if any(part.lower() == "qnap" for part in Path(value).parts):
            return True
    return False


def _component_basename(component: Mapping[str, Any]) -> str:
    value = str(
        component.get("name")
        or component.get("binary")
        or component.get("path")
        or component.get("rel_path")
        or ""
    )
    return Path(value).name.lower()


def _component_filter_for_firmware(candidates: Mapping[str, Any]) -> IncludeFn:
    if not _is_qnap_firmware(candidates):
        return lambda _component: True

    def include_qnap_library(component: Mapping[str, Any]) -> bool:
        return (
            _is_library(component)
            and _component_basename(component) not in _QNAP_EXCLUDED_FBLG_LIBRARIES
        )

    return include_qnap_library


def supplement_fblg_cgi_components(candidates: Mapping[str, Any]) -> List[Dict[str, Any]]:
    """Find additional ELF binaries whose filename ends with 'cgi' (e.g. net-cgi) for FBLG only.

    Keeping this supplemental scan inside FBLG avoids changing candidates.xlsx or
    affecting BGPC/SGEC vulnerability-mining targets.
    """
    raw_root = str(candidates.get("filesystem_root") or "").strip()
    if not raw_root:
        return []
    root = Path(raw_root)
    if not root.is_dir():
        return []
    try:
        root_resolved = root.resolve()
    except OSError:
        root_resolved = root

    seen_paths: set[str] = set()
    for comp in candidates.get("components") or []:
        raw = str(comp.get("path") or "").strip()
        if not raw:
            continue
        seen_paths.add(raw)
        try:
            seen_paths.add(str(normalize(Path(raw))))
        except OSError:
            pass

    extras: List[Dict[str, Any]] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(name for name in dirnames if name not in SKIP_DIRS)
        base_dir = Path(dirpath)
        for filename in sorted(filenames):
            lowered = filename.lower()
            if not lowered.endswith("cgi") or is_library_name(filename):
                continue
            path = base_dir / filename
            target = resolve_firmware_link(path, root) if path.is_symlink() else path
            try:
                target = normalize(target)
            except OSError:
                continue
            if is_busybox_name(target) or not target.is_file() or not is_elf(target):
                continue
            key = str(target)
            if key in seen_paths:
                continue
            seen_paths.add(key)
            try:
                rel = str(target.relative_to(root_resolved))
            except ValueError:
                try:
                    rel = str(target.relative_to(root))
                except ValueError:
                    rel = target.name
            extras.append(
                {
                    "rel_path": rel,
                    "name": target.name,
                    "category": "cgi",
                    "origin": "fblg_cgi_supplement",
                    "alias": filename if filename != target.name else "",
                    "path": key,
                }
            )
    return extras


def _index_rows(
    rows: Sequence[Mapping[str, Any]],
) -> Tuple[Dict[str, List[Dict[str, Any]]], Dict[str, List[Dict[str, Any]]], Dict[str, List[Dict[str, Any]]]]:
    by_path: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    by_rel: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    by_name: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for row in rows:
        if row.get("path"):
            by_path[str(row["path"])].append(dict(row))
        if row.get("rel_path"):
            by_rel[str(row["rel_path"])].append(dict(row))
        key = str(row.get("binary") or row.get("name") or "")
        if key:
            by_name[key].append(dict(row))
    return by_path, by_rel, by_name


def _rows_for_component(
    component: Mapping[str, Any],
    by_path: Mapping[str, List[Dict[str, Any]]],
    by_rel: Mapping[str, List[Dict[str, Any]]],
    by_name: Mapping[str, List[Dict[str, Any]]],
) -> List[Dict[str, Any]]:
    path = str(component.get("path") or "")
    rel = str(component.get("rel_path") or "")
    name = str(component.get("name") or "")
    if path and by_path.get(path):
        return list(by_path[path])
    if rel and by_rel.get(rel):
        return list(by_rel[rel])
    if name and by_name.get(name):
        return list(by_name[name])
    return []


def _component_rank(
    component: Mapping[str, Any], local_seeds: Sequence[Mapping[str, Any]]
) -> Tuple[int, str]:
    name = str(component.get("name") or "")
    if _is_library(component) and local_seeds:
        return (0, name)
    if _is_library(component):
        return (1, name)
    return (2, name)


def _discover_imported_apis(
    component: Mapping[str, Any],
    listed: Sequence[Mapping[str, Any]],
    registry: ConfigApiRegistry,
) -> List[Dict[str, Any]]:
    if listed:
        return [dict(item) for item in listed]
    path = str(component.get("path") or "")
    if not path or not Path(path).is_file():
        return []
    try:
        symbols = extract_function_symbols(path)
    except Exception:
        return []
    return imported_config_apis(symbols, registry)


def _confirmed_library_names(
    binaries: Sequence[Mapping[str, Any]],
    trees: Sequence[Mapping[str, Any]],
) -> List[str]:
    confirmed = {
        str(tree.get("binary") or "")
        for tree in trees
        if tree.get("implementation_confirmed")
    }
    names: List[str] = []
    for entry in binaries:
        name = str(entry.get("binary") or "")
        if name and name in confirmed and _is_library(entry):
            names.append(name)
    return names


def frozen_registry_from_document(document: Mapping[str, Any]) -> ConfigApiRegistry:
    binaries = list(document.get("binaries") or [])
    library_keys = {
        (
            str(item.get("binary") or ""),
            str(item.get("rel_path") or ""),
            str(item.get("path") or ""),
        )
        for item in binaries
        if _is_library(item)
    }
    registry = ConfigApiRegistry.builtins()
    for tree in document.get("trees") or []:
        marker = (
            str(tree.get("binary") or ""),
            str(tree.get("rel_path") or ""),
            str(tree.get("path") or ""),
        )
        if marker not in library_keys:
            continue
        publish_confirmed_exports(
            registry,
            {"trees": [tree]},
            provider=str(tree.get("binary") or ""),
        )
    return registry


def _analyze_binaries(
    components: Sequence[Mapping[str, Any]],
    pairs_doc: Mapping[str, Any],
    *,
    config: AppConfig,
    registry: ConfigApiRegistry,
    work_root: Path,
    summaries_by_binary: Optional[Mapping[str, Mapping[str, Any]]] = None,
    include_component: IncludeFn | None = None,
    publish_exports: bool = True,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], Dict[str, int], Dict[str, float]]:
    pair_idx = _index_rows(list(pairs_doc.get("config_pairs") or []))
    anchor_idx = _index_rows(list(pairs_doc.get("config_anchors") or []))
    imported_idx = _index_rows(list(pairs_doc.get("imported_config_apis") or []))

    ida_available = find_ida(config.ida_path) is not None
    binaries: List[Dict[str, Any]] = []
    trees: List[Dict[str, Any]] = []
    analyzed = 0
    skipped_no_pairs = 0
    skipped_no_file = 0
    skipped_no_ida = 0
    skipped_blacklisted = 0
    ida_seconds = 0.0
    fblg_seconds = 0.0

    prepared: List[Dict[str, Any]] = []
    for component in components:
        if include_component is not None and not include_component(component):
            continue
        name = str(component.get("name") or Path(str(component.get("path") or "")).name)
        local_pairs = _rows_for_component(component, *pair_idx)
        local_anchors = _rows_for_component(component, *anchor_idx)
        imported = _discover_imported_apis(
            component, _rows_for_component(component, *imported_idx), registry
        )
        prepared.append(
            {
                "component": component,
                "name": name,
                "pairs": local_pairs,
                "anchors": local_anchors,
                "imported": imported,
            }
        )
    prepared.sort(key=lambda item: _component_rank(item["component"], item["anchors"] or item["pairs"]))

    for item in prepared:
        component = item["component"]
        name = item["name"]
        rel = str(component.get("rel_path") or "")
        path = str(component.get("path") or "")
        component_pairs = item["pairs"]
        component_anchors = item["anchors"]
        imported = item["imported"]
        entry: Dict[str, Any] = {
            "binary": name,
            "rel_path": rel,
            "category": component.get("category") or "",
            "pair_count": len(component_pairs),
            "anchor_count": len(component_anchors),
            "imported_api_count": len(imported),
            "tree_count": 0,
            "status": "skipped",
            "error": "",
            "path": path,
        }
        if _is_library(component) and is_non_config_library(name):
            entry["error"] = "blacklisted_library"
            skipped_blacklisted += 1
            binaries.append(entry)
            continue
        if not component_pairs and not component_anchors and not imported:
            entry["error"] = "no_anchors"
            skipped_no_pairs += 1
            binaries.append(entry)
            continue
        if not path or not Path(path).is_file():
            if summaries_by_binary is None or name not in summaries_by_binary:
                entry["error"] = "missing_file"
                skipped_no_file += 1
                binaries.append(entry)
                continue

        work = work_root / _safe_name(name, rel)
        work.mkdir(parents=True, exist_ok=True)
        try:
            if summaries_by_binary and name in summaries_by_binary:
                with Stopwatch() as watch:
                    document = recover_from_summary(
                        summaries_by_binary[name],
                        component_pairs,
                        tag_assist=config.fblg.tag_assist,
                        registry=registry,
                        extra_anchors=component_anchors,
                        upward_rule=config.fblg.upward_rule,
                        max_upward_kappa=config.fblg.max_upward_kappa,
                    )
                    save_json(work / "fblg.json", document)
                fblg_seconds += watch.elapsed
            else:
                if not ida_available:
                    entry["error"] = "ida_not_found"
                    skipped_no_ida += 1
                    binaries.append(entry)
                    continue
                with Stopwatch() as watch:
                    analyze_binary(path, work, ida_path=config.ida_path)
                ida_seconds += watch.elapsed
                with Stopwatch() as watch:
                    recovered = recover_for_binary(
                        work,
                        component_pairs,
                        tag_assist=config.fblg.tag_assist,
                        registry=registry,
                        extra_anchors=component_anchors,
                        upward_rule=config.fblg.upward_rule,
                        max_upward_kappa=config.fblg.max_upward_kappa,
                    )
                fblg_seconds += watch.elapsed
                if recovered is None:
                    entry["error"] = "missing_summaries"
                    binaries.append(entry)
                    continue
                document = json.loads(recovered.read_text(encoding="utf-8"))
        except FileNotFoundError:
            entry["error"] = "ida_not_found"
            skipped_no_ida += 1
            binaries.append(entry)
            continue
        except Exception as exc:
            entry["error"] = str(exc)
            entry["status"] = "error"
            binaries.append(entry)
            continue

        analyzed += 1
        entry["status"] = "ok"
        local_trees = list(document.get("trees") or [])
        for tree in local_trees:
            tree["binary"] = name
            tree["rel_path"] = rel
            tree["path"] = path
        trees.extend(local_trees)
        entry["tree_count"] = len(local_trees)
        binaries.append(entry)
        if publish_exports and _is_library(component):
            publish_confirmed_exports(registry, document, provider=name)

    counters = {
        "analyzed": analyzed,
        "skipped_no_pairs": skipped_no_pairs,
        "skipped_no_file": skipped_no_file,
        "skipped_no_ida": skipped_no_ida,
        "skipped_blacklisted": skipped_blacklisted,
    }
    return binaries, trees, counters, {
        "ida_seconds": ida_seconds,
        "fblg_seconds": fblg_seconds,
    }


def _write_fblg_document(
    *,
    output: Path,
    candidates_xlsx: str | Path,
    pairs_xlsx_path: str | Path,
    candidates: Mapping[str, Any],
    config: AppConfig,
    binaries: Sequence[Mapping[str, Any]],
    trees: Sequence[Mapping[str, Any]],
    counters: Mapping[str, int],
    timing: Mapping[str, float] | None = None,
) -> Path:
    stats = {
        "binaries": len(binaries),
        "with_pairs": sum(1 for item in binaries if item.get("pair_count", 0) > 0),
        "with_anchors": sum(
            1
            for item in binaries
            if item.get("pair_count", 0) or item.get("anchor_count", 0) or item.get("imported_api_count", 0)
        ),
        "analyzed": counters.get("analyzed", 0),
        "trees": len(trees),
        "confirmed_trees": sum(1 for tree in trees if tree.get("implementation_confirmed")),
        "members": sum(int(tree.get("size", 0)) for tree in trees),
        "downward_edges": sum(len(tree.get("downward_edges") or []) for tree in trees),
        "upward_edges": sum(len(tree.get("upward_edges") or []) for tree in trees),
        "skipped_no_pairs": counters.get("skipped_no_pairs", 0),
        "skipped_no_file": counters.get("skipped_no_file", 0),
        "skipped_no_ida": counters.get("skipped_no_ida", 0),
        "skipped_blacklisted": counters.get("skipped_blacklisted", 0),
    }
    document = {
        "schema_version": "0.2",
        "stage": "fblg",
        "status": "ok",
        "candidates_xlsx": str(Path(candidates_xlsx).resolve()),
        "pairs_xlsx": str(Path(pairs_xlsx_path).resolve()),
        "filesystem_root": candidates.get("filesystem_root") or "",
        "upward_rule": upward_rule_description(config.fblg.upward_rule),
        "max_upward_kappa": int(config.fblg.max_upward_kappa or 0),
        "downward_rule": DOWNWARD_RULE,
        "tag_assist": config.fblg.tag_assist,
        "trees": list(trees),
        "binaries": list(binaries),
        "stats": stats,
        "timing": {
            "identify_seconds": float((timing or {}).get("identify_seconds") or 0.0),
            "ida_seconds": float((timing or {}).get("ida_seconds") or 0.0),
            "fblg_seconds": float((timing or {}).get("fblg_seconds") or 0.0),
        },
    }
    save_json(output / "fblg.json", document)
    return fblg_xlsx.write(output / "fblg.xlsx", document)


def run(
    candidates_xlsx: str | Path,
    pairs_xlsx: str | Path,
    output_dir: str | Path,
    config: AppConfig,
    *,
    summaries_by_binary: Optional[Mapping[str, Mapping[str, Any]]] = None,
    registry: ConfigApiRegistry | None = None,
    publish_exports: bool = True,
) -> Path:
    candidates = load_candidates(candidates_xlsx)
    pairs_doc = load_pairs(pairs_xlsx)
    output = Path(output_dir).resolve()
    output.mkdir(parents=True, exist_ok=True)
    work_root = output / "fblg"
    work_root.mkdir(parents=True, exist_ok=True)
    registry = registry if registry is not None else ConfigApiRegistry.builtins()
    include_component = _component_filter_for_firmware(candidates)
    components = list(candidates.get("components") or []) + supplement_fblg_cgi_components(
        candidates
    )
    binaries, trees, counters, stage_times = _analyze_binaries(
        components,
        pairs_doc,
        config=config,
        registry=registry,
        work_root=work_root,
        summaries_by_binary=summaries_by_binary,
        include_component=include_component,
        publish_exports=publish_exports,
    )
    return _write_fblg_document(
        output=output,
        candidates_xlsx=candidates_xlsx,
        pairs_xlsx_path=pairs_xlsx,
        candidates=candidates,
        config=config,
        binaries=binaries,
        trees=trees,
        counters=counters,
        timing=stage_times,
    )


def run_phased(
    candidates_xlsx: str | Path,
    output_dir: str | Path,
    config: AppConfig,
    *,
    summaries_by_binary: Optional[Mapping[str, Mapping[str, Any]]] = None,
    llm_call: LlmCall | None = None,
) -> Tuple[Path, Path]:
    candidates = load_candidates(candidates_xlsx)
    output = Path(output_dir).resolve()
    output.mkdir(parents=True, exist_ok=True)
    work_root = output / "fblg"
    work_root.mkdir(parents=True, exist_ok=True)
    registry = ConfigApiRegistry.builtins()
    edges = list(candidates.get("dependencies") or [])
    include_component = _component_filter_for_firmware(candidates)
    extra_cgi = supplement_fblg_cgi_components(candidates)
    all_components = list(candidates.get("components") or []) + extra_cgi

    def include_library(component: Mapping[str, Any]) -> bool:
        return include_component(component) and is_library_component(component)

    def include_executable(component: Mapping[str, Any]) -> bool:
        return include_component(component) and not is_library_component(component)

    with Stopwatch() as watch:
        library_pairs = identify_from_candidates(
            candidates_xlsx,
            config.llm,
            llm_call=llm_call,
            include_component=include_library,
            registry=registry,
        )
    identify_seconds = watch.elapsed
    lib_binaries, lib_trees, lib_counters, lib_times = _analyze_binaries(
        list(candidates.get("components") or []),
        library_pairs,
        config=config,
        registry=registry,
        work_root=work_root,
        summaries_by_binary=summaries_by_binary,
        include_component=include_library,
    )
    fblg_libraries = _confirmed_library_names(lib_binaries, lib_trees)

    def exe_llm(component: Mapping[str, Any], _defined: Sequence[str]) -> bool:
        needed = needed_library_names(component, edges)
        return should_llm_analyze(component, needed, fblg_libraries)

    with Stopwatch() as watch:
        executable_pairs = identify_from_candidates(
            candidates_xlsx,
            config.llm,
            llm_call=llm_call,
            include_component=include_executable,
            llm_predicate=exe_llm,
            registry=registry,
            extra_components=extra_cgi,
        )
    identify_seconds += watch.elapsed
    merged_pairs = merge_identify_documents(library_pairs, executable_pairs)
    pairs_path = pairs_xlsx.write(output / "config_pairs.xlsx", merged_pairs)

    exe_binaries, exe_trees, exe_counters, exe_times = _analyze_binaries(
        all_components,
        merged_pairs,
        config=config,
        registry=registry,
        work_root=work_root,
        summaries_by_binary=summaries_by_binary,
        include_component=include_executable,
    )
    binaries = list(lib_binaries) + list(exe_binaries)
    trees = list(lib_trees) + list(exe_trees)
    counters = {
        key: int(lib_counters.get(key, 0)) + int(exe_counters.get(key, 0))
        for key in {
            "analyzed",
            "skipped_no_pairs",
            "skipped_no_file",
            "skipped_no_ida",
            "skipped_blacklisted",
        }
    }
    fblg_path = _write_fblg_document(
        output=output,
        candidates_xlsx=candidates_xlsx,
        pairs_xlsx_path=pairs_path,
        candidates=candidates,
        config=config,
        binaries=binaries,
        trees=trees,
        counters=counters,
        timing={
            "identify_seconds": identify_seconds,
            "ida_seconds": float(lib_times.get("ida_seconds") or 0.0)
            + float(exe_times.get("ida_seconds") or 0.0),
            "fblg_seconds": float(lib_times.get("fblg_seconds") or 0.0)
            + float(exe_times.get("fblg_seconds") or 0.0),
        },
    )
    return pairs_path, fblg_path
