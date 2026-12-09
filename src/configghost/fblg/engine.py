"""CAF Identifier Stage 3 (FBLG): implements Algorithm 1 — Witness-Guided Semantic Confirmation and Structure-Guided Wrapper Recovery (Eq. 1-5)."""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Mapping, MutableMapping, Optional, Set, Tuple

from ..fcaf.config_apis import ConfigApiRegistry
from .import_boundary import (
    KIND_IMPORT,
    KIND_LOCAL,
    KIND_THUNK,
    canonical_name,
    classify_from_record,
    is_import_trampoline,
    looks_like_import_name,
)
from .terminals import (
    FORMAT_ONLY_CALLEES,
    callret_callee,
    collect_store_literals,
    complete_store_terminals,
    is_char_device_path,
    is_import_stub,
    is_persist_function,
    is_runtime_only_store,
    is_stripped_name,
    syscall_name,
)

UNRESOLVED_MEGA_UPWARD_LIMIT = 30
FORMAT_ONLY_MAX_KAPPA = 2

State = Tuple[str, str]


def fact_param(fact: str) -> int:
    if not isinstance(fact, str) or ":" not in fact:
        return 0
    prefix, _, raw = fact.partition(":")
    if prefix not in {"arg", "mem"}:
        return 0
    try:
        value = int(raw)
    except ValueError:
        return 0
    return value if value > 0 else 0


def normalize_name(name: str) -> str:
    return canonical_name(name)


def _pairs(raw: Mapping[str, Any], key: str, left: str, right: str) -> Tuple[Tuple[str, str], ...]:
    values: List[Tuple[str, str]] = []
    for item in raw.get(key, []) or []:
        if not isinstance(item, Mapping):
            continue
        a, b = str(item.get(left) or ""), str(item.get(right) or "")
        if a and b:
            values.append((a, b))
    return tuple(values)


@dataclass(frozen=True)
class FlowEdge:
    edge_id: str
    caller: str
    callee: str
    caller_complexity: int
    callee_complexity: int
    down: Tuple[Tuple[str, str], ...] = ()
    up: Tuple[Tuple[str, str], ...] = ()
    callsite: str = ""
    constants: Tuple[Tuple[str, str], ...] = ()

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "FlowEdge":
        return cls(
            edge_id=str(raw.get("id") or raw.get("edge_id") or ""),
            caller=str(raw.get("caller") or ""),
            callee=str(raw.get("callee") or ""),
            caller_complexity=max(1, int(raw.get("caller_complexity") or 1)),
            callee_complexity=max(1, int(raw.get("callee_complexity") or 1)),
            down=_pairs(raw, "down", "caller", "callee"),
            up=_pairs(raw, "up", "callee", "caller"),
            callsite=str(raw.get("callsite") or ""),
            constants=_pairs(raw, "constants", "callee", "value"),
        )


@dataclass(frozen=True)
class ExternalCall:
    caller: str
    callee_name: str
    callee_addr: str = ""
    down: Tuple[Tuple[str, str], ...] = ()
    up: Tuple[Tuple[str, str], ...] = ()
    constants: Tuple[Tuple[str, str], ...] = ()
    callsite: str = ""

    @classmethod
    def from_mapping(cls, caller: str, raw: Mapping[str, Any]) -> "ExternalCall":
        return cls(
            caller=caller,
            callee_name=str(raw.get("callee_name") or raw.get("callee") or raw.get("name") or ""),
            callee_addr=str(raw.get("callee_addr") or raw.get("callee_ea") or ""),
            down=_pairs(raw, "down", "caller", "callee"),
            up=_pairs(raw, "up", "callee", "caller"),
            constants=_pairs(raw, "constants", "callee", "value"),
            callsite=str(raw.get("callsite") or ""),
        )


@dataclass
class FunctionSummary:
    addr: str
    name: str
    complexity: int = 1
    boundary_facts: Set[str] = field(default_factory=set)
    get_terminals: Dict[str, Set[str]] = field(default_factory=dict)
    set_terminals: Dict[str, Set[str]] = field(default_factory=dict)
    atomic_tag: str = ""
    atomic_reason: str = ""
    param_count: int = 0
    pointer_params: Set[int] = field(default_factory=set)
    return_deps: Set[str] = field(default_factory=set)
    memory_outputs: Dict[str, Set[str]] = field(default_factory=dict)
    return_pointer: bool = False
    kind: str = KIND_LOCAL
    is_import: bool = False
    is_external: bool = False
    is_thunk: bool = False
    virtual_get: bool = False
    virtual_set: bool = False
    provider_budget: int = 0
    external_calls: List[ExternalCall] = field(default_factory=list)

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "FunctionSummary":
        complexity = raw.get("complexity", 1)
        if isinstance(complexity, Mapping):
            complexity = complexity.get("cyclomatic", 1)
        local = raw.get("local_flows", {}) or {}
        memory_outputs = local.get("memory_outputs", {}) or {}
        get_terms, set_terms = complete_store_terminals(raw)
        name = str(raw.get("name") or raw.get("addr") or "")
        kind = classify_from_record(raw, name=name)
        calls = [
            ExternalCall.from_mapping(str(raw.get("addr") or ""), item)
            for item in raw.get("external_calls", []) or []
            if isinstance(item, Mapping)
        ]
        return cls(
            addr=str(raw.get("addr") or ""),
            name=name,
            complexity=max(1, int(complexity or 1)),
            boundary_facts={str(v) for v in raw.get("boundary_facts", []) or [] if v},
            get_terminals=get_terms,
            set_terminals=set_terms,
            atomic_tag=str(raw.get("atomic_tag") or ""),
            atomic_reason=str(raw.get("atomic_reason") or ""),
            param_count=max(0, int(local.get("param_count") or 0)),
            pointer_params={
                int(value)
                for value in local.get("pointer_params", []) or []
                if str(value).isdigit() and int(value) > 0
            },
            return_deps={str(value) for value in local.get("return_deps", []) or []},
            memory_outputs={
                str(output): {str(value) for value in dependencies or []}
                for output, dependencies in memory_outputs.items()
            }
            if isinstance(memory_outputs, Mapping)
            else {},
            return_pointer=bool(local.get("return_pointer")),
            kind=kind,
            is_import=kind == KIND_IMPORT or bool(raw.get("is_import") or raw.get("imported")),
            is_external=kind == KIND_IMPORT or bool(raw.get("is_external")),
            is_thunk=kind == KIND_THUNK or bool(raw.get("is_thunk")),
            external_calls=calls,
        )


@dataclass
class RecoveryResult:
    anchor: str
    operation: str
    nodes: Set[str] = field(default_factory=set)
    edges: Set[str] = field(default_factory=set)
    downward_nodes: Set[str] = field(default_factory=set)
    downward_edges: Set[str] = field(default_factory=set)
    upward_nodes: Set[str] = field(default_factory=set)
    upward_edges: Set[str] = field(default_factory=set)
    roles: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    roots: Set[str] = field(default_factory=set)
    terminal_states: Set[State] = field(default_factory=set)
    implementation_root: str = ""
    inherited_kappa: int = 1
    implementation_confirmed: bool = False
    tag_rejected: Set[str] = field(default_factory=set)
    complexity_rejected: Set[str] = field(default_factory=set)
    no_flow_rejected: Set[str] = field(default_factory=set)
    constant_key_rejected: Set[str] = field(default_factory=set)
    node_budget: Dict[str, int] = field(default_factory=dict)
    invariant_violations: List[str] = field(default_factory=list)


class FBLGEngine:

    """Constructs read/write Function Behavior Lineage Graphs via Algorithm 1."""
    def __init__(
        self,
        document: Mapping[str, Any],
        *,
        tag_assist: bool = True,
        registry: Optional[ConfigApiRegistry] = None,
        upward_rule: str = "budget",
        max_upward_kappa: int = 0,
    ):
        self.tag_assist = bool(tag_assist)
        self.registry = registry or ConfigApiRegistry.builtins()
        self.max_upward_kappa = max(0, int(max_upward_kappa or 0))
        normalized_rule = str(upward_rule or "budget").strip().lower().replace("-", "_")
        if normalized_rule in {"none", "unbounded", "no_complexity"}:
            self.upward_rule = "none"
        elif normalized_rule in {"budget", "root"}:
            self.upward_rule = "budget"
        else:
            raise ValueError(f"unsupported upward_rule: {upward_rule}")
        self.functions: Dict[str, FunctionSummary] = {}
        self.name_to_addr: Dict[str, str] = {}
        for raw in document.get("functions", []) or []:
            if not isinstance(raw, Mapping):
                continue
            summary = FunctionSummary.from_dict(raw)
            if not summary.addr:
                continue
            self.functions[summary.addr] = summary
            self.name_to_addr.setdefault(summary.name, summary.addr)
            cleaned = normalize_name(summary.name)
            if cleaned and self.is_local_definition(summary.addr):
                self.name_to_addr[cleaned] = summary.addr
            elif cleaned:
                self.name_to_addr.setdefault(cleaned, summary.addr)

        self._mark_internal_thunks()
        self._mark_import_trampolines(document)
        for addr, summary in self.functions.items():
            if not self.is_local_definition(addr):
                continue
            self.name_to_addr[summary.name] = addr
            cleaned = normalize_name(summary.name)
            if cleaned:
                self.name_to_addr[cleaned] = addr

        self.edges: Dict[str, FlowEdge] = {}
        self.outgoing: Dict[str, List[FlowEdge]] = defaultdict(list)
        self.incoming: Dict[str, List[FlowEdge]] = defaultdict(list)
        self.external_by_caller: Dict[str, List[ExternalCall]] = defaultdict(list)
        for addr, summary in self.functions.items():
            for call in summary.external_calls:
                self.external_by_caller[addr].append(call)

        for index, raw in enumerate(document.get("edges", []) or []):
            if not isinstance(raw, Mapping):
                continue
            edge = FlowEdge.from_dict(raw)
            if not edge.caller or not edge.callee:
                continue
            if not edge.edge_id:
                edge = FlowEdge(
                    edge_id=f"{edge.caller}->{edge.callee}@{index}",
                    caller=edge.caller,
                    callee=edge.callee,
                    caller_complexity=edge.caller_complexity,
                    callee_complexity=edge.callee_complexity,
                    down=edge.down,
                    up=edge.up,
                    callsite=edge.callsite,
                    constants=edge.constants,
                )
            caller_import = self.is_import(edge.caller)
            callee_import = self.is_import(edge.callee) or edge.callee not in self.functions
            if caller_import and callee_import:
                continue
            if callee_import:
                callee_name = (
                    self.functions[edge.callee].name if edge.callee in self.functions else edge.callee
                )
                self.external_by_caller[edge.caller].append(
                    ExternalCall(
                        caller=edge.caller,
                        callee_name=callee_name,
                        callee_addr=edge.callee,
                        down=edge.down,
                        up=edge.up,
                        constants=edge.constants,
                        callsite=edge.callsite,
                    )
                )
                continue
            if caller_import:
                continue
            self.edges[edge.edge_id] = edge
            self.outgoing[edge.caller].append(edge)
            self.incoming[edge.callee].append(edge)

        self._apply_virtual_boundaries()
        self._complete_store_terminals()

    def _mark_import_trampolines(self, document: Mapping[str, Any]) -> None:
        outgoing_names: Dict[str, Set[str]] = defaultdict(set)
        for raw in document.get("edges", []) or []:
            if not isinstance(raw, Mapping):
                continue
            caller = str(raw.get("caller") or "")
            callee = str(raw.get("callee") or "")
            if caller and callee in self.functions:
                outgoing_names[caller].add(self.functions[callee].name)
        for raw in document.get("functions", []) or []:
            if not isinstance(raw, Mapping):
                continue
            addr = str(raw.get("addr") or "")
            summary = self.functions.get(addr)
            if summary is None or not self.is_local_definition(addr):
                continue
            if is_import_trampoline(raw, outgoing_names=outgoing_names.get(addr, ())):
                summary.kind = KIND_IMPORT
                summary.is_import = True
                summary.is_external = True
                summary.is_thunk = False

    def _mark_internal_thunks(self) -> None:
        locals_by_name = {
            normalize_name(summary.name): addr
            for addr, summary in self.functions.items()
            if self.is_local_definition(addr)
        }
        for addr, summary in self.functions.items():
            if not looks_like_import_name(summary.name):
                continue
            target = locals_by_name.get(normalize_name(summary.name))
            if target and target != addr:
                summary.kind = KIND_THUNK
                summary.is_thunk = True
                summary.is_import = False
                summary.is_external = False

    def is_import(self, addr: str) -> bool:
        summary = self.functions.get(addr)
        if summary is None:
            return True
        if summary.kind == KIND_THUNK:
            return False
        return (
            summary.kind == KIND_IMPORT
            or summary.is_import
            or summary.is_external
            or looks_like_import_name(summary.name)
        )

    def is_local_definition(self, addr: str) -> bool:
        summary = self.functions.get(addr)
        if summary is None or self.is_import(addr):
            return False
        return summary.kind != KIND_THUNK and not summary.is_thunk

    def is_thunk(self, addr: str) -> bool:
        summary = self.functions.get(addr)
        return bool(summary and (summary.kind == KIND_THUNK or summary.is_thunk))

    def _collapse_callee(self, addr: str) -> Optional[str]:
        if self.is_local_definition(addr):
            return addr
        if not self.is_thunk(addr):
            return None
        cleaned = normalize_name(self.functions[addr].name)
        target = self.name_to_addr.get(cleaned)
        if target and target != addr and self.is_local_definition(target):
            return target
        for other_addr, summary in self.functions.items():
            if other_addr != addr and self.is_local_definition(other_addr):
                if normalize_name(summary.name) == cleaned:
                    return other_addr
        return None

    def _summary_raw(self, summary: FunctionSummary) -> Dict[str, Any]:
        return {
            "name": summary.name,
            "atomic_tag": summary.atomic_tag,
            "boundary_facts": sorted(summary.boundary_facts),
            "get_terminals": {
                role: sorted(facts) for role, facts in summary.get_terminals.items()
            },
            "set_terminals": {
                role: sorted(facts) for role, facts in summary.set_terminals.items()
            },
            "local_flows": {
                "param_count": summary.param_count,
                "pointer_params": sorted(summary.pointer_params),
                "return_pointer": summary.return_pointer,
                "return_deps": sorted(summary.return_deps),
                "memory_outputs": {
                    output: sorted(deps)
                    for output, deps in summary.memory_outputs.items()
                },
            },
        }

    def _function_path_literals(self, addr: str) -> List[str]:
        values: List[str] = []
        for call in self.external_by_caller.get(addr, []):
            for _slot, value in call.constants:
                if value not in ("", None):
                    values.append(str(value))
        for edge in self.outgoing.get(addr, []):
            for _slot, value in edge.constants:
                if value not in ("", None):
                    values.append(str(value))
        return values

    def _complete_store_terminals(self) -> None:
        extra_callees: Dict[str, Set[str]] = defaultdict(set)
        extra_literals: Dict[str, List[str]] = defaultdict(list)
        char_callers: Set[str] = set()
        for caller, calls in self.external_by_caller.items():
            for call in calls:
                extra_callees[caller].add(syscall_name(call.callee_name))
                for _fact, value in call.constants:
                    if value not in ("", None):
                        extra_literals[caller].append(str(value))
                    if is_char_device_path(value):
                        char_callers.add(caller)
        for edge in self.edges.values():
            if edge.callee not in self.functions:
                continue
            callee = self.functions[edge.callee]
            if is_import_stub(callee.name) or syscall_name(callee.name) in {"setsockopt"}:
                extra_callees[edge.caller].add(syscall_name(callee.name))
            for _fact, value in edge.constants:
                if value not in ("", None):
                    extra_literals[edge.caller].append(str(value))
                if is_char_device_path(value):
                    char_callers.add(edge.caller)
        one_hop: Dict[str, Set[str]] = defaultdict(set)
        for addr, names in extra_callees.items():
            one_hop[addr] |= names
        for edge in self.edges.values():
            one_hop[edge.caller] |= extra_callees.get(edge.callee, set())
        for addr, summary in self.functions.items():
            if not self.is_local_definition(addr):
                continue
            raw = self._summary_raw(summary)
            literals = extra_literals.get(addr, [])
            runtime_only = is_runtime_only_store(collect_store_literals(raw, literals))
            get_terms, set_terms = complete_store_terminals(
                raw,
                extra_callees=one_hop.get(addr, ()),
                extra_literals=literals,
                char_device=addr in char_callers,
            )
            if runtime_only:
                summary.virtual_get = False
                summary.virtual_set = False
            else:
                if summary.virtual_get and summary.get_terminals.get("result"):
                    get_terms.setdefault("result", set()).update(summary.get_terminals["result"])
                    get_terms.setdefault("key", set()).update(summary.get_terminals.get("key") or ())
                if summary.virtual_set and summary.set_terminals.get("value"):
                    set_terms.setdefault("value", set()).update(summary.set_terminals["value"])
                    set_terms.setdefault("key", set()).update(summary.set_terminals.get("key") or ())
            summary.get_terminals = get_terms
            summary.set_terminals = set_terms

    def _apply_virtual_boundaries(self) -> None:
        for caller, calls in self.external_by_caller.items():
            if caller not in self.functions or not self.is_local_definition(caller):
                continue
            summary = self.functions[caller]
            for call in calls:
                self._apply_one_virtual(summary, call)

    def _apply_one_virtual(self, summary: FunctionSummary, call: ExternalCall) -> None:
        if is_runtime_only_store(self._function_path_literals(summary.addr)):
            return
        for operation in self.registry.operations(call.callee_name) or []:
            api = self.registry.lookup(call.callee_name, operation)
            if api is None or not api.is_boundary:
                continue
            if self._is_constant_key_import(call, api):
                continue
            if operation == "get":
                results = self._virtual_get_outputs(call, api)
                if not results:
                    continue
                summary.get_terminals.setdefault("result", set()).update(results)
                keys = {caller for caller, callee in call.down if callee == f"arg:{api.key_param}"}
                if keys:
                    summary.get_terminals.setdefault("key", set()).update(keys)
                summary.virtual_get = True
                summary.provider_budget = max(
                    summary.provider_budget,
                    self.registry.budget_for(call.callee_name, operation),
                )
            else:
                values = self._virtual_set_inputs(call, api)
                if not values:
                    continue
                summary.set_terminals.setdefault("value", set()).update(values)
                keys = {
                    caller
                    for caller, callee in call.down
                    if api.key_param and callee == f"arg:{api.key_param}"
                }
                if keys:
                    summary.set_terminals.setdefault("key", set()).update(keys)
                summary.virtual_set = True
                summary.provider_budget = max(
                    summary.provider_budget,
                    self.registry.budget_for(call.callee_name, operation),
                )

    @staticmethod
    def _virtual_get_outputs(call: ExternalCall, api) -> Set[str]:
        wanted = {"ret"}
        if api.out_param:
            wanted.add(f"mem:{api.out_param}")
        outputs: Set[str] = set()
        for callee_fact, caller_fact in call.up:
            if callee_fact in wanted and (caller_fact == "ret" or caller_fact.startswith("mem:")):
                outputs.add(caller_fact)
        if not outputs and not api.out_param:
            for callee_fact, caller_fact in call.up:
                if callee_fact == "ret" and (caller_fact == "ret" or caller_fact.startswith("mem:")):
                    outputs.add(caller_fact)
        return outputs

    @staticmethod
    def _virtual_set_inputs(call: ExternalCall, api) -> Set[str]:
        wanted = set()
        if api.value_param:
            wanted.add(f"arg:{api.value_param}")
            wanted.add(f"mem:{api.value_param}")
        if not wanted:
            wanted = {"arg:2", "mem:2", "arg:1", "mem:1"}
        inputs: Set[str] = set()
        for caller_fact, callee_fact in call.down:
            if callee_fact in wanted and caller_fact.startswith(("arg:", "mem:")):
                inputs.add(caller_fact)
        return inputs

    def virtual_wrapper_anchors(self) -> List[Tuple[str, str]]:
        anchors: List[Tuple[str, str]] = []
        for addr, summary in self.functions.items():
            if not self.is_local_definition(addr):
                continue
            if summary.virtual_get and summary.get_terminals.get("result"):
                anchors.append((addr, "get"))
            if summary.virtual_set and summary.set_terminals.get("value"):
                anchors.append((addr, "set"))
        return anchors

    def resolve_anchor(self, anchor: str) -> Optional[str]:
        if anchor in self.functions:
            addr: Optional[str] = anchor
        else:
            addr = self.name_to_addr.get(anchor) or self.name_to_addr.get(
                normalize_name(anchor)
            )
        if not addr or addr not in self.functions:
            return None
        if self.is_local_definition(addr):
            return addr
        cleaned = normalize_name(self.functions[addr].name)
        for other_addr, summary in self.functions.items():
            if not self.is_local_definition(other_addr):
                continue
            if normalize_name(summary.name) == cleaned:
                return other_addr
        return None

    def _expected_tag(self, operation: str) -> str:
        return "Get-Tag" if operation == "get" else "Set-Tag"

    def _is_stripped(self, addr: str) -> bool:
        if not self.is_local_definition(addr):
            return False
        return normalize_name(self.functions[addr].name).lower().startswith("sub_")

    def _tag_relation(self, addr: str, operation: str) -> str:
        if addr not in self.functions:
            return "neutral"
        summary = self.functions[addr]
        expected = self._expected_tag(operation)
        opposite = "Set-Tag" if operation == "get" else "Get-Tag"
        if summary.atomic_tag == expected:
            return "match"
        if summary.atomic_tag == opposite:
            return "conflict"
        name = normalize_name(summary.name).lower()
        get_named = ("get" in name or "read" in name) and "set" not in name
        set_named = ("set" in name or "write" in name) and "get" not in name
        if operation == "get" and get_named:
            return "match"
        if operation == "set" and set_named:
            return "match"
        if operation == "get" and set_named:
            return "conflict"
        if operation == "set" and get_named:
            return "conflict"
        if self._is_stripped(addr):
            return "transparent"
        return "neutral"

    def _tag_admitted(self, addr: str, operation: str) -> bool:
        if not self.tag_assist:
            return True
        return self._tag_relation(addr, operation) in {"match", "transparent"}

    @staticmethod
    def _candidate_inputs(summary: FunctionSummary) -> Set[str]:
        return {fact for fact in summary.boundary_facts if fact.startswith(("arg:", "mem:"))}

    @staticmethod
    def _candidate_outputs(summary: FunctionSummary) -> Set[str]:
        return {fact for fact in summary.boundary_facts if fact == "ret" or fact.startswith("mem:")}

    @staticmethod
    def _trace_paths(
        terminals: Iterable[State],
        predecessors: Mapping[State, Set[Tuple[State, str]]],
    ) -> Tuple[Set[State], Set[str]]:
        states: Set[State] = set(terminals)
        edges: Set[str] = set()
        queue = deque(states)
        while queue:
            state = queue.popleft()
            for previous, edge_id in predecessors.get(state, set()):
                if edge_id:
                    edges.add(edge_id)
                if previous not in states:
                    states.add(previous)
                    queue.append(previous)
        return states, edges

    def _down_transfer(self, edge: FlowEdge, fact: str, operation: str) -> List[str]:
        downs = [callee for caller, callee in edge.down if caller == fact]
        if operation == "set":
            return downs
        ups = [callee for callee, caller in edge.up if caller == fact]
        transferred: List[str] = []
        for item in ups + downs:
            if item not in transferred:
                transferred.append(item)
        return transferred

    def _transfer_facts(
        self, edge: FlowEdge, dest: str, fact: str, operation: str
    ) -> List[str]:
        transferred = self._down_transfer(edge, fact, operation) if fact else []
        if transferred or not fact or edge.down:
            return transferred
        dest_summary = self.functions[dest]
        persist = is_persist_function(dest_summary.name)
        if operation != "set" or not (edge.up or persist):
            return []
        if not persist and not self._tag_admitted(dest, operation):
            return []
        if fact in self._candidate_inputs(dest_summary):
            return [fact]
        return []

    def _walk_down(
        self, anchor: str, operation: str, result: RecoveryResult
    ) -> Tuple[Set[State], Dict[str, Set[State]]]:
        """Algorithm 1 Phase I (TraceDown): follow anchor callees along data-flow dependencies to candidate witnesses."""
        summary = self.functions[anchor]
        if operation == "set":
            initial = {(anchor, fact) for fact in self._candidate_inputs(summary)}
        else:
            initial = {
                (anchor, fact)
                for fact in (self._candidate_outputs(summary) | self._candidate_inputs(summary))
            }
        if not initial:
            initial = {(anchor, "")}

        seen = set(initial)
        queue = deque(initial)
        predecessors: MutableMapping[State, Set[Tuple[State, str]]] = defaultdict(set)
        terminals: Dict[str, Set[State]] = defaultdict(set)
        hop: Dict[str, int] = {anchor: 0}
        examined: Set[str] = set()

        seed = self.functions[anchor]
        if operation == "set":
            for fact in seed.set_terminals.get("value") or ():
                terminals["value"].add((anchor, fact))
            for fact in seed.set_terminals.get("key") or ():
                terminals["key"].add((anchor, fact))
        else:
            for fact in seed.get_terminals.get("result") or ():
                terminals["result"].add((anchor, fact))
            for fact in seed.get_terminals.get("key") or ():
                terminals["key"].add((anchor, fact))

        seed_role_facts: Set[str] = set()
        if operation == "set":
            seed_role_facts |= set(seed.set_terminals.get("value") or ())
            seed_role_facts |= set(seed.set_terminals.get("key") or ())
        else:
            seed_role_facts |= set(seed.get_terminals.get("result") or ())
            seed_role_facts |= set(seed.get_terminals.get("key") or ())
        role_seen: Set[State] = {
            state for state in initial if seed_role_facts and state[1] in seed_role_facts
        }

        while queue:
            state = queue.popleft()
            func_addr, fact = state
            if not self.is_local_definition(func_addr):
                continue
            function = self.functions[func_addr]
            if operation == "set":
                for role, facts in function.set_terminals.items():
                    if fact and fact in facts:
                        terminals[role].add(state)
            else:
                if fact and fact in function.get_terminals.get("result", set()):
                    terminals["result"].add(state)
                if fact and fact in function.get_terminals.get("key", set()):
                    terminals["key"].add(state)

            for edge in self.outgoing.get(func_addr, []):
                examined.add(edge.edge_id)
                dest = self._collapse_callee(edge.callee)
                if not dest:
                    result.no_flow_rejected.add(edge.edge_id)
                    continue
                transferred = self._transfer_facts(edge, dest, fact, operation)
                if not transferred:
                    result.no_flow_rejected.add(edge.edge_id)
                    continue
                if not self._tag_admitted(dest, operation) and not is_persist_function(
                    self.functions[dest].name
                ):
                    result.tag_rejected.add(edge.edge_id)
                    continue
                next_hop = hop.get(func_addr, 0) + 1
                for callee_fact in transferred:
                    next_state = (dest, callee_fact)
                    predecessors[next_state].add((state, edge.edge_id))
                    hop[dest] = min(hop.get(dest, next_hop), next_hop)
                    if state in role_seen:
                        role_seen.add(next_state)
                    if next_state not in seen:
                        seen.add(next_state)
                        queue.append(next_state)

        if operation == "set":
            value_terminals = terminals.get("value", set())
            kept_states, kept_edges = self._trace_paths(value_terminals, predecessors)
            role_states = {"value": kept_states}
            if kept_states:
                allowed = {addr for addr, _ in kept_states}
                key_terminals = {
                    state for state in terminals.get("key", set()) if state[0] in allowed
                }
                key_states, _ = self._trace_paths(key_terminals, predecessors)
                role_states["key"] = {state for state in key_states if state[0] in allowed}
                result.terminal_states |= value_terminals | key_terminals
        else:
            result_terminals = terminals.get("result", set())
            kept_states, kept_edges = self._trace_paths(result_terminals, predecessors)
            role_states = {"result": kept_states}
            if kept_states:
                allowed = {addr for addr, _ in kept_states}
                key_terminals = {
                    state for state in terminals.get("key", set()) if state[0] in allowed
                }
                key_states, _ = self._trace_paths(key_terminals, predecessors)
                role_states["key"] = {state for state in key_states if state[0] in allowed}
                result.terminal_states |= result_terminals | key_terminals

        if result.terminal_states and seed_role_facts:
            role_kept = {
                state
                for state in role_seen
                if self.is_local_definition(state[0])
            }
            extra_edges = {
                edge_id
                for state, preds in predecessors.items()
                if state in role_kept
                for previous, edge_id in preds
                if edge_id and previous in role_kept
            }
            kept_states = kept_states | role_kept
            kept_edges = kept_edges | extra_edges

        result.downward_edges |= kept_edges
        result.no_flow_rejected |= examined - kept_edges - result.tag_rejected
        return kept_states, role_states

    def _role_from_states(
        self, operation: str, role_states: Mapping[str, Set[State]], nodes: Iterable[str]
    ) -> Dict[str, Dict[str, Any]]:
        roles: Dict[str, Dict[str, Any]] = {}
        for addr in nodes:
            if operation == "set":
                key = sorted(
                    {fact_param(fact) for a, fact in role_states.get("key", set()) if a == addr}
                    - {0}
                )
                value = sorted(
                    {fact_param(fact) for a, fact in role_states.get("value", set()) if a == addr}
                    - {0}
                )
                roles[addr] = {
                    "key_param": key[0] if len(key) == 1 else 0,
                    "value_param": value[0] if len(value) == 1 else 0,
                    "confirmed": len(key) == 1 and len(value) == 1,
                    "budget": 0,
                }
            else:
                key = sorted(
                    {fact_param(fact) for a, fact in role_states.get("key", set()) if a == addr}
                    - {0}
                )
                outputs = {fact for a, fact in role_states.get("result", set()) if a == addr}
                returns = "ret" in outputs
                out_params = sorted(
                    {fact_param(fact) for fact in outputs if fact.startswith("mem:")} - {0}
                )
                channel = (
                    "return"
                    if returns and not out_params
                    else ("out_param" if len(out_params) == 1 and not returns else "unresolved")
                )
                roles[addr] = {
                    "key_param": key[0] if len(key) == 1 else 0,
                    "result_channel": channel,
                    "out_param": out_params[0] if channel == "out_param" else 0,
                    "confirmed": len(key) == 1 and channel != "unresolved",
                    "budget": 0,
                }
        return roles

    def _node_weight(self, addr: str) -> int:
        summary = self.functions[addr]
        return max(summary.complexity, summary.provider_budget or 0, 1)

    def _budget_endpoints(
        self, edge: FlowEdge, nodes: Set[str]
    ) -> Optional[Tuple[str, str]]:
        src = edge.caller if edge.caller in nodes else self._collapse_callee(edge.caller)
        dst = edge.callee if edge.callee in nodes else self._collapse_callee(edge.callee)
        if src in nodes and dst in nodes and src != dst:
            return src, dst
        return None

    def _compute_budgets(self, result: RecoveryResult) -> None:
        """Compute structural budgets B(v) = max kappa(f) along confirmed downward paths (Eq. 3-4)."""
        nodes = {addr for addr in result.downward_nodes if self.is_local_definition(addr)}
        if not nodes:
            return
        successors: Dict[str, Set[str]] = defaultdict(set)
        predecessors: Dict[str, Set[str]] = defaultdict(set)
        for edge_id in result.downward_edges:
            edge = self.edges.get(edge_id)
            if edge is None:
                continue
            ends = self._budget_endpoints(edge, nodes)
            if ends is None:
                continue
            src, dst = ends
            successors[src].add(dst)
            predecessors[dst].add(src)
        terminals = {addr for addr, _ in result.terminal_states if addr in nodes} or set(nodes)
        sources = {addr for addr in nodes if not predecessors[addr]} or {result.anchor} & nodes
        if result.anchor in nodes:
            sources.add(result.anchor)

        forward = {addr: 0 for addr in nodes}
        queue: deque[str] = deque()
        for src in sources:
            forward[src] = self._node_weight(src)
            queue.append(src)
        while queue:
            addr = queue.popleft()
            for nxt in successors[addr]:
                cand = max(forward[addr], self._node_weight(nxt))
                if cand > forward[nxt]:
                    forward[nxt] = cand
                    queue.append(nxt)

        backward = {addr: 0 for addr in nodes}
        queue = deque()
        for terminal in terminals:
            backward[terminal] = self._node_weight(terminal)
            queue.append(terminal)
        while queue:
            addr = queue.popleft()
            for prev in predecessors[addr]:
                cand = max(backward[addr], self._node_weight(prev))
                if cand > backward[prev]:
                    backward[prev] = cand
                    queue.append(prev)

        for addr in nodes:
            result.node_budget[addr] = max(forward[addr], backward[addr], self._node_weight(addr))

    def _choose_root(self, result: RecoveryResult) -> str:
        terminals = {
            addr
            for addr, _ in result.terminal_states
            if self.is_local_definition(addr)
        }
        if terminals:
            return max(
                terminals,
                key=lambda addr: (self.functions[addr].complexity, addr),
            )
        return result.anchor

    def _up_transfer(
        self,
        edge: FlowEdge,
        callee_facts: Mapping[str, Set[str]],
        operation: str,
    ) -> Dict[str, Set[str]]:
        mapped: Dict[str, Set[str]] = defaultdict(set)
        if operation == "get":
            for callee_fact, caller_fact in edge.up:
                if callee_fact in callee_facts.get("result", set()) and (
                    caller_fact == "ret" or caller_fact.startswith("mem:")
                ):
                    mapped["result"].add(caller_fact)
            for caller_fact, callee_fact in edge.down:
                if callee_fact in callee_facts.get("key", set()) and caller_fact.startswith("arg:"):
                    mapped["key"].add(caller_fact)
        else:
            for caller_fact, callee_fact in edge.down:
                for role in ("key", "value"):
                    if callee_fact in callee_facts.get(role, set()) and caller_fact.startswith("arg:"):
                        mapped[role].add(caller_fact)
        return mapped

    @staticmethod
    def _is_constant_key_import(call: ExternalCall, api: Any) -> bool:
        key_param = int(getattr(api, "key_param", 0) or 0)
        if key_param <= 0:
            return False
        key_slot = f"arg:{key_param}"
        const_slots = {slot for slot, value in call.constants if value not in ("", None)}
        if key_slot not in const_slots:
            return False
        return not any(
            caller.startswith("arg:") and callee == key_slot for caller, callee in call.down
        )

    @staticmethod
    def _is_constant_key_client(
        edge: FlowEdge,
        callee_facts: Mapping[str, Set[str]],
        mapped: Mapping[str, Set[str]],
    ) -> bool:
        keys = set(callee_facts.get("key") or ())
        if not keys:
            return False
        const_slots = {slot for slot, value in edge.constants if value not in ("", None)}
        if not (keys & const_slots):
            return False
        return not bool(mapped.get("key"))

    def _grow_upward(self, result: RecoveryResult) -> None:
        """Algorithm 1 Phase II (UpTransfer): recover stripped callers guarded by Admit(u, v) iff kappa(u) <= B(v) (Eq. 5)."""
        facts: Dict[str, Dict[str, Set[str]]] = defaultdict(lambda: defaultdict(set))
        for addr, role in result.roles.items():
            if result.operation == "get":
                if role.get("result_channel") == "return":
                    facts[addr]["result"].add("ret")
                elif role.get("out_param"):
                    facts[addr]["result"].add(f"mem:{role['out_param']}")
                if role.get("key_param"):
                    facts[addr]["key"].add(f"arg:{role['key_param']}")
            else:
                for key in ("key", "value"):
                    param = int(role.get(f"{key}_param") or 0)
                    if param:
                        facts[addr][key].add(f"arg:{param}")

        for addr, fact in result.terminal_states:
            if result.operation == "get" and (fact == "ret" or fact.startswith("mem:")):
                facts[addr]["result"].add(fact)
            elif result.operation == "set" and fact.startswith(("arg:", "mem:")):
                facts[addr]["value"].add(fact)

        for addr in result.downward_nodes:
            if addr not in self.functions:
                continue
            summary = self.functions[addr]
            if result.operation == "get":
                facts[addr]["key"] |= set(summary.get_terminals.get("key") or ())
            else:
                facts[addr]["key"] |= set(summary.set_terminals.get("key") or ())

        queue = deque(sorted(addr for addr in result.downward_nodes if self.is_local_definition(addr)))
        queued = set(queue)
        while queue:
            callee_addr = queue.popleft()
            queued.discard(callee_addr)
            budget = result.node_budget.get(callee_addr, self._node_weight(callee_addr))
            for edge in self.incoming.get(callee_addr, []):
                if edge.caller in result.downward_nodes:
                    continue
                if not self.is_local_definition(edge.caller):
                    result.complexity_rejected.add(edge.edge_id)
                    continue
                caller_kappa = self.functions[edge.caller].complexity
                if self.upward_rule == "budget" and caller_kappa > budget:
                    result.complexity_rejected.add(edge.edge_id)
                    continue
                if self.max_upward_kappa and caller_kappa >= self.max_upward_kappa:
                    result.complexity_rejected.add(edge.edge_id)
                    continue
                if not self._tag_admitted(edge.caller, result.operation):
                    result.tag_rejected.add(edge.edge_id)
                    continue
                mapped = self._up_transfer(edge, facts[callee_addr], result.operation)
                if self._is_constant_key_client(edge, facts[callee_addr], mapped):
                    result.constant_key_rejected.add(edge.edge_id)
                    continue
                exposes = (
                    bool(mapped.get("result"))
                    if result.operation == "get"
                    else bool(mapped.get("value") or mapped.get("key"))
                )
                if not exposes:
                    result.no_flow_rejected.add(edge.edge_id)
                    continue
                changed = False
                for role, values in mapped.items():
                    before = len(facts[edge.caller][role])
                    facts[edge.caller][role] |= values
                    changed |= len(facts[edge.caller][role]) != before
                result.upward_nodes.add(edge.caller)
                result.upward_edges.add(edge.edge_id)
                result.node_budget[edge.caller] = max(
                    result.node_budget.get(edge.caller, 0), budget
                )
                if changed and edge.caller not in queued:
                    queue.append(edge.caller)
                    queued.add(edge.caller)

        for addr in result.upward_nodes:
            role_states = {
                role: {(addr, fact) for fact in values}
                for role, values in facts[addr].items()
            }
            result.roles[addr] = self._role_from_states(
                result.operation, role_states, [addr]
            )[addr]
            result.roles[addr]["budget"] = result.node_budget.get(addr, result.inherited_kappa)

    def _has_store_terminals(self, addr: str, operation: str) -> bool:
        if not self.is_local_definition(addr):
            return False
        summary = self.functions[addr]
        if operation == "set":
            return bool(summary.set_terminals.get("value"))
        return bool(summary.get_terminals.get("result"))

    def _has_persist_callee(self, addr: str) -> bool:
        for edge in self.outgoing.get(addr, []):
            dest = self._collapse_callee(edge.callee)
            if dest and is_persist_function(self.functions[dest].name):
                return True
        return any(
            is_persist_function(call.callee_name)
            for call in self.external_by_caller.get(addr, [])
        )

    def _walk_reachable_stores(
        self, anchor: str, operation: str, result: RecoveryResult
    ) -> None:
        if result.terminal_states and not self._has_persist_callee(anchor):
            return
        hop: Dict[str, int] = {anchor: 0}
        predecessors: Dict[str, Tuple[str, str]] = {}
        queue = deque([anchor])
        seen = {anchor}
        reached: Set[str] = set()
        while queue:
            addr = queue.popleft()
            next_hop = hop[addr] + 1
            summary = self.functions[addr]
            caller_facts = self._candidate_inputs(summary)
            if operation == "get":
                caller_facts |= self._candidate_outputs(summary)
            for edge in self.outgoing.get(addr, []):
                dest = self._collapse_callee(edge.callee)
                if not dest:
                    continue
                aligned = any(
                    self._transfer_facts(edge, dest, fact, operation) for fact in caller_facts
                )
                callee_name = self.functions[dest].name
                persist = is_persist_function(callee_name)
                if not aligned and not (persist and (edge.down or edge.up)):
                    continue
                if not self._tag_admitted(dest, operation) and not persist:
                    continue
                if dest not in seen:
                    seen.add(dest)
                    hop[dest] = next_hop
                    predecessors[dest] = (addr, edge.edge_id)
                    queue.append(dest)
                if persist or self._has_store_terminals(dest, operation):
                    if self._has_store_terminals(dest, operation):
                        reached.add(dest)
        if not reached:
            return
        store = max(
            reached,
            key=lambda addr: (
                is_persist_function(self.functions[addr].name),
                self.functions[addr].complexity,
                addr,
            ),
        )
        path_nodes = {store}
        path_edges: Set[str] = set()
        current = store
        while current in predecessors:
            parent, edge_id = predecessors[current]
            path_edges.add(edge_id)
            path_nodes.add(parent)
            current = parent
        result.downward_nodes |= {addr for addr in path_nodes if self.is_local_definition(addr)}
        result.downward_edges |= path_edges
        summary = self.functions[store]
        if operation == "set":
            for fact in summary.set_terminals.get("value") or ():
                result.terminal_states.add((store, fact))
            for fact in summary.set_terminals.get("key") or ():
                result.terminal_states.add((store, fact))
        else:
            for fact in summary.get_terminals.get("result") or ():
                result.terminal_states.add((store, fact))
            for fact in summary.get_terminals.get("key") or ():
                result.terminal_states.add((store, fact))

    def _known_callees(self, addr: str) -> Set[str]:
        names: Set[str] = set()
        for edge in self.outgoing.get(addr, []):
            if edge.callee in self.functions:
                names.add(syscall_name(self.functions[edge.callee].name))
            else:
                names.add(syscall_name(edge.callee))
        for call in self.external_by_caller.get(addr, []):
            names.add(syscall_name(call.callee_name))
        summary = self.functions.get(addr)
        if summary is not None:
            for token in summary.return_deps:
                callee = callret_callee(token)
                if callee:
                    names.add(callee)
        return {name for name in names if name}

    def _is_format_only_helper(self, addr: str, result: RecoveryResult) -> bool:
        if addr == result.anchor:
            return False
        if any(state[0] == addr for state in result.terminal_states):
            return False
        summary = self.functions.get(addr)
        if summary is None or summary.complexity > FORMAT_ONLY_MAX_KAPPA:
            return False
        if not is_stripped_name(summary.name):
            return False
        callees = self._known_callees(addr)
        if not callees:
            return False
        return callees <= FORMAT_ONLY_CALLEES

    def _drop_format_only_implementations(self, result: RecoveryResult) -> None:
        drop = {
            addr
            for addr in result.downward_nodes
            if self._is_format_only_helper(addr, result)
        }
        if not drop:
            return
        result.downward_nodes -= drop
        result.downward_edges = {
            edge_id
            for edge_id in result.downward_edges
            if edge_id in self.edges
            and self.edges[edge_id].caller not in drop
            and self.edges[edge_id].callee not in drop
        }
        for addr in drop:
            result.roles.pop(addr, None)
            result.node_budget.pop(addr, None)

    def _seed_role_unresolved(self, result: RecoveryResult) -> bool:
        role = result.roles.get(result.anchor) or {}
        if role.get("confirmed"):
            return False
        if int(role.get("key_param") or 0) != 0:
            return False
        if result.operation == "get":
            return str(role.get("result_channel") or "unresolved") == "unresolved"
        return int(role.get("value_param") or 0) == 0

    def _drop_unresolved_mega_upward(self, result: RecoveryResult) -> None:
        if not self._seed_role_unresolved(result):
            return
        local = {
            addr
            for addr in (result.downward_nodes | result.upward_nodes | {result.anchor})
            if self.is_local_definition(addr)
        }
        if len(local) < UNRESOLVED_MEGA_UPWARD_LIMIT:
            return
        dropped = set(result.upward_nodes)
        result.upward_nodes.clear()
        result.upward_edges.clear()
        for addr in dropped:
            if addr not in result.downward_nodes and addr != result.anchor:
                result.roles.pop(addr, None)

    def _drop_non_members(self, result: RecoveryResult) -> None:
        illegal = {
            addr
            for addr in set(result.nodes) | set(result.downward_nodes) | set(result.upward_nodes)
            if not self.is_local_definition(addr)
        }
        if not illegal:
            return
        names = [self.functions[addr].name if addr in self.functions else addr for addr in sorted(illegal)]
        result.invariant_violations.append(
            "import/thunk excluded from members: " + ", ".join(names)
        )
        result.nodes -= illegal
        result.downward_nodes -= illegal
        result.upward_nodes -= illegal
        result.roots -= illegal
        for addr in illegal:
            result.roles.pop(addr, None)
            result.node_budget.pop(addr, None)
        result.terminal_states = {
            state for state in result.terminal_states if state[0] not in illegal
        }

    def recover(self, anchor: str, operation: str) -> RecoveryResult:
        """Execute Phase I Witness-Guided Semantic Confirmation followed by Phase II Structure-Guided Wrapper Recovery."""
        operation = str(operation).lower()
        if operation not in {"get", "set"}:
            raise ValueError("operation must be 'get' or 'set'")
        anchor_addr = self.resolve_anchor(anchor)
        if not anchor_addr:
            raise KeyError(f"anchor not found: {anchor}")
        result = RecoveryResult(anchor=anchor_addr, operation=operation)
        states, role_states = self._walk_down(anchor_addr, operation, result)
        result.downward_nodes = {
            addr for addr, _ in states if self.is_local_definition(addr)
        } or ({anchor_addr} if self.is_local_definition(anchor_addr) else set())
        self._walk_reachable_stores(anchor_addr, operation, result)
        result.implementation_confirmed = bool(result.terminal_states)
        self._compute_budgets(result)
        result.implementation_root = self._choose_root(result)
        result.inherited_kappa = result.node_budget.get(
            result.implementation_root, self._node_weight(result.implementation_root)
        )
        result.roles = self._role_from_states(operation, role_states, result.downward_nodes)
        for addr, role in result.roles.items():
            role["budget"] = result.node_budget.get(addr, result.inherited_kappa)
        self._drop_format_only_implementations(result)
        self._grow_upward(result)
        self._drop_unresolved_mega_upward(result)
        result.nodes = {
            addr
            for addr in (result.downward_nodes | result.upward_nodes | {anchor_addr})
            if self.is_local_definition(addr)
        }
        result.edges = result.downward_edges | result.upward_edges
        for addr in result.nodes:
            if addr not in result.roles:
                result.roles[addr] = self._role_from_states(operation, {}, [addr])[addr]
            result.roles[addr]["budget"] = result.node_budget.get(
                addr, result.inherited_kappa
            )
        self._drop_non_members(result)
        if result.implementation_root not in result.nodes and result.nodes:
            result.implementation_root = self._choose_root(result)
            result.inherited_kappa = result.node_budget.get(
                result.implementation_root, self._node_weight(result.implementation_root)
            )
        indegree = {addr: 0 for addr in result.nodes}
        for edge_id in result.edges:
            edge = self.edges.get(edge_id)
            if edge is None:
                continue
            if edge.callee in indegree:
                indegree[edge.callee] += 1
        result.roots = {addr for addr, degree in indegree.items() if degree == 0} or {
            result.implementation_root
        }
        return result
