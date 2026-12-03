#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.reaching_definitions"  # pylint:disable=redefined-builtin

from unittest import TestCase, main

import networkx
import pyvex

import angr
from angr.code_location import CodeLocation
from angr.knowledge_plugins.cfg import CFGNode
from angr.knowledge_plugins.key_definitions.constants import OP_AFTER, OP_BEFORE

# mov rax, 1; add rax, rbx; cmp rax, 5; jne +2; xor ecx, ecx; ret
CODE = bytes.fromhex("48c7c001000000" "4801d8" "4883f805" "7502" "31c9" "c3")
ADDR = 0x400000


def _defined_registers(rd, proj) -> set[str]:
    return {
        proj.arch.register_names[d.atom.reg_offset]
        for d in rd.all_definitions
        if isinstance(d.codeloc, CodeLocation) and hasattr(d.atom, "reg_offset")
    }


class TestRDAStockNodes(TestCase):
    def test_block_without_irsb(self):
        proj = angr.load_shellcode(CODE, "amd64", load_address=ADDR)
        block = proj.factory.block(ADDR, size=10)
        assert block._vex is None

        rd = proj.analyses.ReachingDefinitions(block, observation_points=[("node", ADDR, OP_AFTER)])
        assert ("node", ADDR, OP_AFTER) in rd.observed_results
        assert "rax" in _defined_registers(rd, proj)

    def test_block_with_cached_irsb_is_lifted_again(self):
        proj = angr.load_shellcode(CODE, "amd64", load_address=ADDR)
        block = proj.factory.block(ADDR, size=10)
        # the rewrite of a cached IRSB does not reach the analysis
        block.vex.statements[:] = [s for s in block.vex.statements if isinstance(s, pyvex.stmt.IMark)]

        rd = proj.analyses.ReachingDefinitions(block)
        assert "rax" in _defined_registers(rd, proj)

    def test_block_with_given_irsb_is_not_lifted_again(self):
        proj = angr.load_shellcode(CODE, "amd64", load_address=ADDR)
        irsb = proj.factory.block(ADDR, size=10, opt_level=0).vex
        # only keep `mov rax, 1`
        second_insn = [i for i, s in enumerate(irsb.statements) if isinstance(s, pyvex.stmt.IMark)][1]
        irsb.statements[second_insn:] = []
        block = angr.Block(ADDR, project=proj, vex=irsb)

        rd = proj.analyses.ReachingDefinitions(block, observation_points=[("node", ADDR, OP_AFTER)])
        assert ("node", ADDR, OP_AFTER) in rd.observed_results
        regs = _defined_registers(rd, proj)
        assert "rax" in regs
        assert "cc_op" not in regs

    def test_cfgnode_graph_observation_keys(self):
        proj = angr.load_shellcode(CODE, "amd64", load_address=ADDR)
        cfg = proj.analyses.CFGFast(normalize=True)
        graph = networkx.DiGraph(cfg.graph.edges())
        assert all(type(n) is CFGNode for n in graph)  # pylint:disable=unidiomatic-typecheck

        points = [("node", ADDR, OP_BEFORE), ("node", ADDR, OP_AFTER)]
        rd = proj.analyses.ReachingDefinitions(
            cfg.kb.functions[ADDR], func_graph=graph, observation_points=points
        )
        assert set(rd.observed_results) == set(points)
        assert all(d.codeloc.block_id is None for d in rd.all_definitions if isinstance(d.codeloc, CodeLocation))


if __name__ == "__main__":
    main()
