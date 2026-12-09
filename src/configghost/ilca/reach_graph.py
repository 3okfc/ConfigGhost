"""Exploitable LCA Analyzer Stage 1 (BGPC): CFG reachability and entry post-dominance primitives (Eq. 6-7)."""

def reachable_from(start, succs):
    seen = set()
    stack = [start]
    while stack:
        node = stack.pop()
        if node in seen:
            continue
        seen.add(node)
        stack.extend(succs.get(node, []))
    return seen


def reverse_reachable(targets, succs):
    reverse = {}
    for node, successors in succs.items():
        reverse.setdefault(node, [])
        for succ in successors:
            reverse.setdefault(succ, []).append(node)
    seen = set()
    stack = list(targets)
    while stack:
        node = stack.pop()
        if node in seen:
            continue
        seen.add(node)
        stack.extend(reverse.get(node, []))
    return seen


def _nodes_of(succs):
    nodes = set(succs)
    for successors in succs.values():
        nodes.update(successors)
    return nodes


def _all_exits(succs, exits):
    nodes = _nodes_of(succs)
    found = {exit_id for exit_id in exits if exit_id in nodes}
    for node in nodes:
        if not succs.get(node):
            found.add(node)
    return found


def postdominates(entry, succs, exits, target):
    if entry is None or target is None:
        return False
    nodes = _nodes_of(succs)
    if entry not in nodes or target not in nodes:
        return False
    exit_ids = _all_exits(succs, exits)
    if not exit_ids:
        return False

    pdom = {node: set(nodes) for node in nodes}
    for exit_id in exit_ids:
        pdom[exit_id] = {exit_id}

    changed = True
    while changed:
        changed = False
        for node in nodes:
            if node in exit_ids:
                continue
            successors = [succ for succ in succs.get(node, []) if succ in nodes]
            if not successors:
                updated = {node}
            else:
                updated = set(nodes)
                for succ in successors:
                    updated &= pdom[succ]
                updated.add(node)
            if updated != pdom[node]:
                pdom[node] = updated
                changed = True
    return target in pdom.get(entry, ())


def postdominates_ignoring_abnormal_exits(entry, succs, exits, call_block):
    if entry is None or call_block is None:
        return False
    nodes = _nodes_of(succs)
    if entry not in nodes or call_block not in nodes:
        return False
    filtered, exit_ids = _without_abnormal_exits(succs, exits, {call_block})
    return postdominates(entry, filtered, exit_ids, call_block)


def _without_abnormal_exits(succs, exits, targets):
    nodes = _nodes_of(succs)
    from_targets = set()
    for target in targets:
        from_targets |= reachable_from(target, succs)
    reaches_target = reverse_reachable(list(targets), succs)
    exit_ids = _all_exits(succs, exits)
    filtered = {}
    for node in nodes:
        kept = []
        upstream = node not in from_targets and node in reaches_target
        for succ in succs.get(node, []):
            leaves = succ not in targets and succ not in reaches_target
            if upstream and leaves and not _reaches_live_continuation(
                succ, succs, from_targets, exit_ids, targets
            ):
                continue
            kept.append(succ)
        filtered[node] = kept
    return filtered, exit_ids


def _reaches_live_continuation(start, succs, from_targets, exit_ids, targets):
    seen = set()
    stack = [start]
    while stack:
        node = stack.pop()
        if node in seen or node in targets:
            continue
        seen.add(node)
        if node in from_targets and node not in exit_ids:
            return True
        stack.extend(succs.get(node, []))
    return False


def closest_postdominator(candidates, pdom):
    chosen = []
    for candidate in candidates:
        if all(
            other == candidate or other in pdom.get(candidate, ())
            for other in candidates
        ):
            chosen.append(candidate)
    if len(chosen) == 1:
        return chosen[0]
    return None
