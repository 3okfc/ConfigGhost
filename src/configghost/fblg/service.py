"""CAF Identifier Stage 3 (FBLG): runs per-binary FBLG recovery and publishes confirmed library exports for cross-binary wrapper recovery."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from ..fcaf.config_apis import ConfigApiRegistry
from ..core.artifacts import save_json
from .engine import FBLGEngine, RecoveryResult
from .import_boundary import is_member_eligible

ALGORITHM_VERSION = "3.1"
SUMMARY_FILE = "fblg_flow_summaries.json"
UPWARD_RULE = "kappa(u) <= B(v)"
UNBOUNDED_UPWARD_RULE = "no complexity constraint"
DOWNWARD_RULE = "fact-aligned DownTransfer; no complexity prune"


def upward_rule_description(rule: str) -> str:
    normalized = str(rule or "budget").strip().lower().replace("-", "_")
    if normalized in {"none", "unbounded", "no_complexity"}:
        return UNBOUNDED_UPWARD_RULE
    return UPWARD_RULE


def anchors_from_pairs(pairs: Sequence[Mapping[str, Any]]) -> List[Tuple[str, str]]:
    anchors: List[Tuple[str, str]] = []
    seen = set()
    for pair in pairs:
        if not isinstance(pair, Mapping):
            continue
        for operation in ("get", "set"):
            name = str(pair.get(operation) or "")
            if name and (name, operation) not in seen:
                seen.add((name, operation))
                anchors.append((name, operation))
    return anchors


def anchors_from_records(records: Sequence[Mapping[str, Any]]) -> List[Tuple[str, str]]:
    anchors: List[Tuple[str, str]] = []
    seen = set()
    for item in records:
        if not isinstance(item, Mapping):
            continue
        name = str(item.get("name") or "")
        operation = str(item.get("operation") or "").lower()
        if name and operation in {"get", "set"} and (name, operation) not in seen:
            seen.add((name, operation))
            anchors.append((name, operation))
    return anchors


def _edge_record(
    engine: FBLGEngine, result: RecoveryResult, edge_id: str, phase: str
) -> Dict[str, Any]:
    edge = engine.edges[edge_id]
    return {
        "id": edge.edge_id,
        "caller_addr": edge.caller,
        "caller_name": engine.functions[edge.caller].name,
        "callee_addr": edge.callee,
        "callee_name": engine.functions[edge.callee].name,
        "callsite": edge.callsite,
        "phase": phase,
        "caller_complexity": edge.caller_complexity,
        "callee_complexity": edge.callee_complexity,
        "inherited_kappa": result.node_budget.get(edge.caller, result.inherited_kappa),
        "down": [{"caller": caller, "callee": callee} for caller, callee in edge.down],
        "up": [{"callee": callee, "caller": caller} for callee, caller in edge.up],
    }


def tree_from_result(
    engine: FBLGEngine, result: RecoveryResult, tree_id: int
) -> Dict[str, Any]:
    members: List[Dict[str, Any]] = []
    inherited_tag = "Get-Tag" if result.operation == "get" else "Set-Tag"
    for addr in sorted(result.nodes, key=lambda value: engine.functions[value].name):
        if not engine.is_local_definition(addr):
            continue
        summary = engine.functions[addr]
        if not is_member_eligible(summary.name, kind=summary.kind, is_import=summary.is_import):
            result.invariant_violations.append(f"refused member {summary.name}")
            continue
        own_tag = summary.atomic_tag
        budget = result.node_budget.get(addr, result.inherited_kappa)
        members.append(
            {
                "addr": addr,
                "name": summary.name,
                "kind": (
                    "seed"
                    if addr == result.anchor
                    else (
                        "implementation"
                        if addr in result.downward_nodes
                        else "wrapper"
                    )
                ),
                "is_seed": addr == result.anchor,
                "is_root": addr == result.implementation_root,
                "is_implementation": addr in result.downward_nodes,
                "is_wrapper": addr in result.upward_nodes,
                "atomic_tag": own_tag,
                "inherited_tag": inherited_tag
                if (not own_tag or own_tag == "Null-Tag")
                else own_tag,
                "kappa": summary.complexity,
                "budget": budget,
                "inherited_kappa": budget,
                "confirmed_role": result.roles.get(addr, {}),
            }
        )
    downward = [
        _edge_record(engine, result, edge_id, "down")
        for edge_id in sorted(result.downward_edges)
        if edge_id in engine.edges
    ]
    upward = [
        _edge_record(engine, result, edge_id, "up")
        for edge_id in sorted(result.upward_edges)
        if edge_id in engine.edges
    ]
    if result.implementation_root not in engine.functions:
        raise ValueError("implementation root missing after member filter")
    root = engine.functions[result.implementation_root]
    if not engine.is_local_definition(result.implementation_root):
        raise ValueError(f"import/thunk cannot be implementation root: {root.name}")
    anchor = engine.functions[result.anchor]
    return {
        "tree_id": tree_id,
        "operation": result.operation,
        "tree_tag": inherited_tag,
        "anchor_addr": result.anchor,
        "anchor_name": anchor.name,
        "root_addr": result.implementation_root,
        "root_name": root.name,
        "inherited_kappa": result.inherited_kappa,
        "implementation_confirmed": result.implementation_confirmed,
        "size": len(members),
        "members": members,
        "edges": downward + upward,
        "downward_edges": downward,
        "upward_edges": upward,
        "invariant_violations": list(result.invariant_violations),
        "rejections": {
            "tag": sorted(result.tag_rejected),
            "complexity": sorted(result.complexity_rejected),
            "no_flow": sorted(result.no_flow_rejected),
            "constant_key": sorted(result.constant_key_rejected),
        },
    }


def _export_member_budget(tree: Mapping[str, Any], member: Mapping[str, Any]) -> int:
    own = int(member.get("budget") or member.get("inherited_kappa") or 0)
    name = str(member.get("name") or "")
    if member.get("is_seed") or name == str(tree.get("anchor_name") or ""):
        return max(own, int(tree.get("inherited_kappa") or 0))
    return own


def publish_confirmed_exports(
    registry: ConfigApiRegistry,
    document: Mapping[str, Any],
    *,
    provider: str,
) -> None:
    """Publish confirmed library CAF exports and their structural budgets across dynamic-linking boundaries."""
    for tree in document.get("trees") or []:
        if not tree.get("implementation_confirmed"):
            continue
        operation = str(tree.get("operation") or "")
        for member in tree.get("members") or []:
            name = str(member.get("name") or "")
            role = member.get("confirmed_role") or {}
            registry.publish_from_tree(
                name=name,
                operation=operation,
                role=role,
                budget=_export_member_budget(tree, member),
                provider=provider,
                exported=True,
            )


def recover_from_summary(
    summary_doc: Mapping[str, Any],
    pairs: Sequence[Mapping[str, Any]],
    *,
    tag_assist: bool = True,
    registry: Optional[ConfigApiRegistry] = None,
    extra_anchors: Sequence[Mapping[str, Any]] | None = None,
    upward_rule: str = "budget",
    max_upward_kappa: int = 0,
) -> Dict[str, Any]:
    """Run Algorithm 1 over a binary's extracted Hex-Rays flow summary."""
    engine = FBLGEngine(
        summary_doc,
        tag_assist=tag_assist,
        registry=registry,
        upward_rule=upward_rule,
        max_upward_kappa=max_upward_kappa,
    )
    seeds = anchors_from_pairs(pairs)
    if extra_anchors:
        seeds.extend(anchors_from_records(extra_anchors))
    seeds.extend(engine.virtual_wrapper_anchors())
    trees: List[Dict[str, Any]] = []
    missing: List[str] = []
    seen: set[Tuple[str, str]] = set()
    for anchor, operation in seeds:
        marker = (str(anchor), operation)
        if marker in seen:
            continue
        seen.add(marker)
        try:
            result = engine.recover(anchor, operation)
        except KeyError:
            missing.append(f"{operation}:{anchor}")
            continue
        except ValueError as error:
            missing.append(f"{operation}:{anchor}:{error}")
            continue
        trees.append(tree_from_result(engine, result, len(trees)))
    return {
        "schema_version": ALGORITHM_VERSION,
        "algorithm": "fcaf_fblg_budget_virtual_boundary",
        "binary_name": summary_doc.get("binary_name", ""),
        "binary_path": summary_doc.get("binary_path", ""),
        "tag_assist": tag_assist,
        "upward_rule": upward_rule_description(upward_rule),
        "max_upward_kappa": int(max_upward_kappa or 0),
        "downward_rule": DOWNWARD_RULE,
        "config_pairs": list(pairs),
        "missing_anchors": missing,
        "stats": {
            "total_pairs": len(pairs),
            "total_trees": len(trees),
            "confirmed_trees": sum(1 for tree in trees if tree.get("implementation_confirmed")),
            "total_members": sum(int(tree.get("size", 0)) for tree in trees),
            "downward_edges": sum(len(tree.get("downward_edges") or []) for tree in trees),
            "upward_edges": sum(len(tree.get("upward_edges") or []) for tree in trees),
            "total_functions": len(summary_doc.get("functions") or []),
        },
        "trees": trees,
    }


def recover_for_binary(
    binary_output_dir: str | Path,
    pairs: Sequence[Mapping[str, Any]],
    *,
    tag_assist: bool = True,
    registry: Optional[ConfigApiRegistry] = None,
    extra_anchors: Sequence[Mapping[str, Any]] | None = None,
    upward_rule: str = "budget",
    max_upward_kappa: int = 0,
) -> Optional[Path]:
    output = Path(binary_output_dir)
    summary_path = output / SUMMARY_FILE
    if not summary_path.is_file():
        return None
    import json

    summary_doc = json.loads(summary_path.read_text(encoding="utf-8"))
    document = recover_from_summary(
        summary_doc,
        pairs,
        tag_assist=tag_assist,
        registry=registry,
        extra_anchors=extra_anchors,
        upward_rule=upward_rule,
        max_upward_kappa=max_upward_kappa,
    )
    return save_json(output / "fblg.json", document)
