#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use,protected-access
from __future__ import annotations

__package__ = __package__ or "tests.analyses.cfg"  # pylint:disable=redefined-builtin

import json
import os
import unittest

import angr
from angr.analyses.cfg.cfg_fast import CFGFast
from angr.analyses.cfg.indirect_jump_resolvers import ConstantResolver, MemoryLoadResolver
from angr.rustylib import ijr
from tests.common import bin_location, python_indirect_jump_resolvers

test_location = os.path.join(bin_location, "tests")


def _digest(cfg: CFGFast):
    nodes = sorted((n.addr, n.size, n.function_address) for n in cfg.graph.nodes())
    edges = sorted(
        (a.addr, a.size, b.addr, b.size, d.get("jumpkind"), d.get("stmt_idx"), d.get("ins_addr"))
        for a, b, d in cfg.graph.edges(data=True)
    )
    funcs = sorted((f.addr, f.name, tuple(sorted(f.block_addrs_set))) for f in cfg.kb.functions.values())
    ijs = sorted(
        (ij.addr, ij.ins_addr, ij.func_addr, ij.jumpkind, tuple(ij.resolved_targets or ()))
        for ij in cfg.kb.indirect_jumps.values()
    )
    return nodes, edges, funcs, ijs


def _cfg(proj: angr.Project, **kwargs) -> CFGFast:
    return proj.analyses.CFGFast(normalize=True, **kwargs)


class TestResolverChain(unittest.TestCase):
    def test_jumptable_block_local_bound(self):
        # the block of a setcc-indexed jump bounds the index itself
        path = os.path.join(
            test_location, "x86_64", "windows", "50e5f670700243535f8ff558831dbbc314b215092f523355aa7a1c26205ece37"
        )
        proj = angr.Project(path, auto_load_libs=False)
        ijr.jt_trace_addr(0x414247, 0x4144B0)
        try:
            cfg = _cfg(
                proj,
                function_starts=[0x40ED70],
                regions=[(0x40ED70, 0x415000)],
                symbols=False,
                function_prologues=False,
                start_at_entry=False,
                force_smart_scan=False,
                force_complete_scan=False,
            )
        finally:
            lines = ijr.jt_trace_take()
        verdicts = [json.loads(line.removeprefix("verdict ")) for line in lines if line.startswith("verdict ")]
        assert [(v["cls"], v["depth"], v["n"]) for v in verdicts] == [("resolved", 1, 1), ("resolved", 1, 2)]
        # xor ecx, ecx; cmp esi, eax; setb cl; jmp [ecx*4+0x441a70] with a comparison that always holds
        assert set(cfg.indirect_jumps[0x414247].resolved_targets) == {0x4144C1}
        assert not cfg.indirect_jumps[0x414247].jumptable
        # inc esi; xor eax, eax; cmp esi, [esp+0xc]; setb al; jmp [eax*4+0x441a70]
        assert set(cfg.indirect_jumps[0x4144B0].resolved_targets) == {0x414265, 0x4144C1}

    def test_jumptable_masked_index_with_a_check_in_the_predecessor(self):
        # `mov eax, r14d; and al, 0xf; cmp al, 0xc; ja default; mov eax, r14d; and eax, 0xf` goes before the table load
        proj = angr.Project(os.path.join(test_location, "x86_64", "langdetect_rust"), auto_load_libs=False)
        ijr.jt_trace_addr(0x43264B)
        try:
            cfg = _cfg(proj, function_starts=[0x432550], regions=[(0x432550, 0x433200)], start_at_entry=False)
        finally:
            lines = ijr.jt_trace_take()
            ijr.jt_trace_addr()
        verdicts = [json.loads(line.removeprefix("verdict ")) for line in lines if line.startswith("verdict ")]
        assert [(v["cls"], v.get("n")) for v in verdicts] == [("resolved", 13)]
        assert len(cfg.indirect_jumps[0x43264B].jumptable_entries) == 13

    def test_python_resolvers_keep_working(self):
        """
        Subclasses, opted-out instances and user resolvers run in Python, in their list positions.
        """
        calls: list[tuple[str, int]] = []

        class MyMemoryLoad(MemoryLoadResolver):
            def resolve(self, cfg, addr, func_addr, block, jumpkind, func_graph_complete=True, **kwargs):
                calls.append(("sub", addr))
                return super().resolve(cfg, addr, func_addr, block, jumpkind, **kwargs)

        class Spy(MemoryLoadResolver):
            def filter(self, cfg, addr, func_addr, block, jumpkind):
                calls.append(("spy", addr))
                assert block.statements is not None
                return False

        name = os.path.join(test_location, "x86_64/fauxware")
        base_cfg = _cfg(angr.Project(name, auto_load_libs=False))
        assert base_cfg._ijr_stats["MemoryLoadResolver:rust"] > 0
        assert base_cfg._ijr_stats["ConstantResolver:rust"] > 0
        base = _digest(base_cfg)

        proj = angr.Project(name, auto_load_libs=False)
        cfg = _cfg(proj, indirect_jump_resolvers=[Spy(proj), MyMemoryLoad(proj)])
        assert "MemoryLoadResolver:rust" not in cfg._ijr_stats
        assert {k for k, _ in calls} == {"spy", "sub"}
        # the subclass resolves exactly what the Rust MemoryLoadResolver would
        assert _digest(cfg)[3] == base[3]

        proj = angr.Project(name, auto_load_libs=False)
        resolvers = python_indirect_jump_resolvers(proj, MemoryLoadResolver, ConstantResolver)
        cfg = _cfg(proj, indirect_jump_resolvers=resolvers)
        assert "MemoryLoadResolver:rust" not in cfg._ijr_stats
        assert "ConstantResolver:rust" not in cfg._ijr_stats
        assert _digest(cfg) == base


if __name__ == "__main__":
    unittest.main()
