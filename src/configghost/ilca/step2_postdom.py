"""Exploitable LCA Analyzer Stage 1 (BGPC): intra-procedural post-dominance check PostDom(w, entry(f_w)) (Eq. 7)."""

import ida_gdl
import ida_name
import idautils
import idc
import idaapi

from .config import NORETURN_FUNCTIONS, POSTDOM_ITERATION_FACTOR


class PostDominanceTree:

    """Computes intra-procedural entry post-dominance PostDom(w, entry(f_w)) over a function CFG (Eq. 7)."""
    def __init__(self, func):
        self.func = func
        self._blocks = []
        self._block_id = {}
        self._entry_id = -1
        self._exit_ids = set()
        self._succs = {}
        self._pdom = {}
        self._VIRT_EXIT = -1
        self._valid = False
        self._build()

    @property
    def is_valid(self) -> bool:
        return self._valid

    def _build(self):
        try:
            fc = ida_gdl.FlowChart(self.func, flags=ida_gdl.FC_PREDS)
        except Exception:
            return

        for i, block in enumerate(fc):
            self._blocks.append(block)
            self._block_id[block.start_ea] = i
            if block.start_ea <= self.func.start_ea < block.end_ea:
                self._entry_id = i

        n = len(self._blocks)
        if n == 0 or self._entry_id < 0:
            return

        for i, block in enumerate(self._blocks):
            s = []
            for succ in block.succs():
                if succ.start_ea in self._block_id:
                    s.append(self._block_id[succ.start_ea])
            self._succs[i] = s

        self._find_exit_blocks(n)

        self._VIRT_EXIT = n

        self._compute(n)
        self._valid = True

    def _find_exit_blocks(self, n: int):
        for i in range(n):
            if not self._succs.get(i, []):
                self._exit_ids.add(i)

        for i, block in enumerate(self._blocks):
            ea = block.start_ea
            while ea != idaapi.BADADDR and ea < block.end_ea:
                mnem = idc.print_insn_mnem(ea).lower()
                if mnem in ("call", "jal", "jalr", "bal", "bl", "blx", "blr"):
                    for ref in idautils.CodeRefsFrom(ea, 0):
                        callee_name = ida_name.get_name(ref)
                        if callee_name in NORETURN_FUNCTIONS:
                            self._exit_ids.add(i)
                ea = idc.next_head(ea, block.end_ea)

        if not self._exit_ids:
            self._exit_ids.add(n - 1)

    def _compute(self, n: int):
        vx = self._VIRT_EXIT
        total = n + 1
        all_nodes = set(range(total))

        self._pdom = {}
        self._pdom[vx] = frozenset({vx})

        for i in range(n):
            self._pdom[i] = all_nodes.copy()

        max_iter = max(n * POSTDOM_ITERATION_FACTOR, 10)
        for _ in range(max_iter):
            changed = False
            for i in range(n):
                fwd_succs = list(self._succs.get(i, []))
                if i in self._exit_ids:
                    fwd_succs.append(vx)
                if not fwd_succs:
                    fwd_succs = [vx]

                new_pdom = all_nodes.copy()
                for s in fwd_succs:
                    s_pdom = self._pdom.get(s, all_nodes)
                    if isinstance(s_pdom, frozenset):
                        new_pdom &= s_pdom
                    else:
                        new_pdom &= s_pdom
                new_pdom.add(i)

                if new_pdom != self._pdom[i]:
                    self._pdom[i] = new_pdom
                    changed = True

            if not changed:
                break

    def does_postdominate_entry(self, ea: int) -> bool:
        if not self._valid or self._entry_id < 0:
            return False

        target_id = None
        for i, block in enumerate(self._blocks):
            if block.start_ea <= ea < block.end_ea:
                target_id = i
                break

        if target_id is None:
            return False

        entry_pdom = self._pdom.get(self._entry_id, set())
        return target_id in entry_pdom

    def get_block_id_for_ea(self, ea: int):
        for i, block in enumerate(self._blocks):
            if block.start_ea <= ea < block.end_ea:
                return i
        return None

    def do_blocks_cover_all_paths(self, block_ids: list) -> bool:
        if not self._valid or self._entry_id < 0:
            return False
        if not block_ids:
            return False

        blocked = set(block_ids)

        if self._entry_id in blocked:
            return True

        visited = set()
        queue = [self._entry_id]
        visited.add(self._entry_id)

        while queue:
            node = queue.pop()
            if node in self._exit_ids:
                return False

            for succ in self._succs.get(node, []):
                if succ not in visited and succ not in blocked:
                    visited.add(succ)
                    queue.append(succ)

        return True

    def get_block_count(self) -> int:
        return len(self._blocks)

    def get_exit_count(self) -> int:
        return len(self._exit_ids)
